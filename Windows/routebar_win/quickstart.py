"""Two steps: choose an application, then choose or import its exit."""
from collections import Counter
import os
from pathlib import Path

from PySide6.QtCore import QSignalBlocker, Qt
from PySide6.QtWidgets import (QCheckBox, QComboBox, QDialogButtonBox, QFileDialog, QGridLayout, QLineEdit,
                               QListWidget, QListWidgetItem)
from shiboken6 import isValid

from . import guard_ui, node_metrics, node_picker, quickbind, service
from .feed_ui import SubscriptionDialog
from .lane_ui import LaneDialog
from .widgets import ChoiceBox, Dialog, button, label, row, segmented_control


_SOURCE = Qt.ItemDataRole.UserRole + 2
_ROUTES = "local-routes"


def open_wizard(window, path=None):
    if window.busy or not window.data:
        window.notice("请等当前操作完成后再添加应用。", True)
        return
    if window.data.get("force", {}).get("locked"):
        window.notice("请先关闭强制分流，再添加应用。", True)
        return
    return Wizard(window, path).exec()


def drop_path(event):
    urls = event.mimeData().urls()
    if len(urls) == 1 and urls[0].isLocalFile() and not urls[0].host():
        path = Path(urls[0].toLocalFile())
        if path.is_absolute() and len(path.drive) == 2 and path.suffix.lower() == ".exe":
            return str(path)


class Wizard(Dialog):
    def __init__(self, window, path=None):
        super().__init__(window, "添加应用", "", "下一步")
        self.box.removeItem(self.form)
        self.setAcceptDrops(True)
        self.record = None
        self.generation = 0
        self.step = label("", "step", False)
        self.step.setFixedSize(30, 30)
        self.step.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.title = label("", "brand")
        self.back = button("重新选应用", self.app_page)
        self.box.insertLayout(0, row(self.step, self.title, None, self.back))
        self.note = label("", "dim")
        self.box.insertWidget(1, self.note)
        self.search = QLineEdit()
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.filter_items)
        self.source = ChoiceBox()
        self.source.setAccessibleName("按来源筛选")
        self.source.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.source.setMinimumContentsLength(17)
        self.source.currentIndexChanged.connect(lambda: self.filter_items(self.search.text()))
        self.metrics = node_metrics.for_window(window)
        self.test_all = node_metrics.TestAllButton(self.metrics)
        self.box.insertLayout(2, row(self.source, self.search, self.test_all))
        self.items = QListWidget()
        node_picker.setup_list(self.items, self.metrics)
        self.items.itemSelectionChanged.connect(self.selected)
        self.items.itemDoubleClicked.connect(self.advance)
        self.no_results = label("", "dim")
        self.no_results.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.no_results.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        listing = QGridLayout()
        listing.addWidget(self.items, 0, 0)
        listing.addWidget(self.no_results, 0, 0)
        self.box.insertLayout(3, listing, 1)
        self.pick = button("选择 .exe 文件…", self.pick_file)
        self.add_feed = button("导入节点…", lambda: self.add_source(False))
        self.add_feed.setToolTip("导入订阅、节点链接、二维码或配置文件")
        self.manual = button("高级设置…", lambda: self.add_source(True))
        self.manual.setToolTip("选择本机物理网卡、填写固定 IP 代理或设置中转")
        self.strict = QCheckBox("严格保护（推荐）")
        self.strict.toggled.connect(self.show_mode)
        self.box.insertLayout(4, row(self.pick, self.add_feed, self.manual, None, self.strict))
        self.summary = label("", "dim")
        self.box.insertWidget(5, self.summary)
        self.save = self.buttons.addButton("仅保存", QDialogButtonBox.ButtonRole.ActionRole)
        self.save.clicked.connect(lambda: self.submit(False))
        # The current tab is also the existing route picker. Only an explicit click
        # on either fixed-exit path opens the secondary dialog.
        self.catalog_tab = button("机场节点与已有线路", self.search.setFocus)
        self.catalog_tab.setCheckable(True)
        self.catalog_tab.setChecked(True)
        self.fixed_tab = button("固定 IP", lambda: self.add_fixed(False))
        self.chain_tab = button("机场中转 + 固定 IP", lambda: self.add_fixed(True))
        self.fixed_tab.setToolTip("直接使用购买的固定 IP 代理")
        self.chain_tab.setToolTip("先经过机场节点，再通过购买的固定 IP 连接网站")
        self.modes = segmented_control(self.catalog_tab, self.fixed_tab, self.chain_tab)
        self.box.insertWidget(2, self.modes)
        self.ok.setDefault(True)
        self.app_page(path)

    def dragEnterEvent(self, event):
        if not self.busy and not self.record and drop_path(event):
            event.setDropAction(Qt.DropAction.CopyAction)
            event.accept()

    def dropEvent(self, event):
        path = drop_path(event)
        if not self.busy and not self.record and path:
            event.setDropAction(Qt.DropAction.CopyAction)
            event.accept()
            self.choose(dict(path=path))

    def feedback(self, text=""):
        self.message.setText(text)
        self.message.setVisible(bool(text))

    def _size_page(self, width, height):
        # Keep the wider grid centered even when the dialog was moved to an edge.
        bounds = self.screen().availableGeometry()
        center = self.frameGeometry().center()
        self.resize(min(width, bounds.width() - 32), min(height, bounds.height() - 80))
        if self.isVisible():
            frame = self.frameGeometry()
            frame.moveCenter(center)
            self.move(max(bounds.left(), min(frame.left(), bounds.right() - frame.width() + 1)),
                      max(bounds.top(), min(frame.top(), bounds.bottom() - frame.height() + 1)))

    def _step(self, number, title, placeholder):
        self.matches = 0
        self.items.clear()
        self.no_results.hide()
        self.items.setAccessibleName("应用列表" if number == 1 else "可用代理")
        self.source.hide()
        self.test_all.hide()
        with QSignalBlocker(self.source):
            self.source.clear()
        self.step.setText(str(number))
        self.title.setText(title)
        self.pick.setVisible(number == 1)
        self.modes.setVisible(number == 2)
        self.strict.hide()
        for control in (self.manual, self.add_feed, self.back, self.save):
            control.setVisible(number == 2)
        self.ok.setVisible(True)
        self.ok.setText("下一步" if number == 1 else "核验并打开")
        self.feedback()
        self.search.show()
        self.items.show()
        self.search.clear()
        self.search.setPlaceholderText(placeholder)
        self.selected()
        self.search.setFocus()
        self.ok.setDefault(True)
        if number == 1:
            node_picker.set_grid(self.items, False)
            self._size_page(640, 540)

    def app_page(self, path=None):
        self.record = None
        self._step(1, "哪个应用需要代理？", "搜索应用名称或路径")
        self.note.setText("选择已安装的应用，或把本机 .exe 拖到这里。请先完全退出目标应用。")
        if path:
            self.choose(dict(path=str(path)))
        else:
            self.load_apps()

    def load_apps(self):
        self.generation += 1
        generation = self.generation
        self.summary.setText("正在查找应用，也可以直接选择本机文件。")

        def fill(targets, error):
            if not isValid(self) or generation != self.generation:
                return
            for target in targets or []:
                location = target.get("path") or target["aumid"]
                kind = "终端应用" if target.get("codexCLI") else "商店应用" if target.get("aumid") else "桌面应用"
                self.add_item(target, location, kind)
            self.filter_items(self.search.text())
            if error or not targets:
                self.summary.setText("未找到可选应用，请选择本机 .exe 文件。")
        self.window_.background(lambda: service.perform("candidates"), fill)

    def add_item(self, data, detail, status, tone="dim", source=None, extra=""):
        item = QListWidgetItem()
        node_picker.set_row(item, data["name"], detail, status, tone, extra=extra,
                            metrics=self.metrics, node_id=data.get("node"))
        item.setData(Qt.ItemDataRole.UserRole, data)
        item.setData(_SOURCE, source)
        self.items.addItem(item)
        return item

    def filter_items(self, text):
        query = text.casefold().split()
        source = self.source.currentData()
        self.feedback()
        current = self.items.currentItem() if self.current() else None
        self.matches = 0
        # Filtering must not implicitly select a different endpoint.
        with QSignalBlocker(self.items):
            for i in range(self.items.count()):
                item = self.items.item(i)
                title = item.text().casefold()
                match = ((not source or item.data(_SOURCE) == source)
                         and all(term in title for term in query))
                item.setHidden(not match)
                self.matches += int(match)
            if current and not current.isHidden():
                self.items.setCurrentItem(current)
            else:
                self.items.clearSelection()
                self.items.setCurrentRow(-1)
        self.no_results.setVisible(self.items.count() > 0 and self.matches == 0)
        self.no_results.setText("没有匹配的代理" if self.record else "没有匹配的应用")
        self.selected()

    def current(self):
        item = self.items.currentItem()
        if item and not item.isHidden() and item.isSelected():
            return item.data(Qt.ItemDataRole.UserRole)

    def selected(self):
        choice = self.current()
        self.ok.setEnabled(bool(choice))
        self.save.setEnabled(bool(choice))
        if not self.record:
            text = "下一步选择代理。不会自动关闭任何程序。"
            if choice:
                text = choice.get("path") or choice["aumid"]
        elif not choice:
            text = ("请切换来源或修改搜索内容。" if not self.matches else
                    "请选择已有线路。打开前会再次核验出口 IP。" if self.source.currentData() == _ROUTES else
                    "可使用已有线路。选择节点会创建新线路并锁定首次出口 IP。")
        elif "node" in choice:
            source = self.sources[choice["node"].partition(".")[0]]
            text = f"将为「{self.record['name']}」创建线路，核验并锁定「{source} · {choice['name']}」的出口 IP。"
        else:
            text = f"「{self.record['name']}」将使用「{choice['name']}」。核验出口通过后才会保存。"
        self.summary.setText(text)

    def advance(self, item):
        if not self.record and item == self.items.currentItem():
            self.submit()

    def pick_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "选择要使用代理的应用", os.environ.get("PROGRAMFILES", ""),
                                              "应用程序 (*.exe)")
        if path:
            self.choose(dict(path=path))

    def work(self, message, task, then):
        self.busy = True
        self.setEnabled(False)
        self.feedback()
        self.summary.setText(message)

        def finish(result, error):
            self.busy = False
            self.setEnabled(True)
            self.selected()
            if error:
                if not self.record and not self.items.count():
                    self.load_apps()
                self.feedback(error)
                self.window_.refresh()
            else:
                then(result)
        self.window_.background(task, finish)

    def choose(self, target):
        self.generation += 1  # a pending application scan must not populate the exit list

        def ready(result):
            self.target = target
            self.record, data = result
            self.strict.setChecked(bool((self.record["forced"] or self.record.get("codexCLI")) and not self.record.get("aumid")))
            self.exit_page(data)
        self.work("正在检查应用…", lambda: (quickbind.describe(target), quickbind.choices()), ready)

    def show_mode(self):
        if not self.record:
            return
        if self.record.get("codexCLI"):
            note = "先启用独占线路，再复制启动命令到终端运行。"
            self.ok.setText("启用独占线路…")
            self.save.setText("仅保存")
        elif self.strict.isChecked():
            note = "先保存绑定，再确认防火墙规则。取消授权或核验失败时不会打开。"
            self.ok.setText("保护并打开…")
            self.save.setText("仅保存")
        else:
            note = "普通代理不会阻止直连。"
            if not self.record["forced"]:
                note = "仅支持普通代理。此应用可能忽略代理环境变量并直接联网。"
            elif self.record.get("aumid"):
                note = "商店应用仅支持普通代理，无法阻止直连。"
            self.ok.setText("普通代理并打开…")
            self.save.setText("仅保存普通代理…")
        self.note.setText(f"{self.record['name']}  ·  {note}")

    def exit_page(self, data, added=None):
        self.data = data
        self._step(2, "选择代理", "搜索名称、国家、城市或协议")
        self.metrics.sync(data["feeds"])
        self.test_all.bind(self.metrics.targets[n["id"]] for f in data["feeds"]
                           for n in f["nodes"] if not n["insecure"])
        has_nodes = bool(self.test_all.keys)
        self.test_all.setVisible(has_nodes)
        node_picker.set_grid(self.items, has_nodes)
        self.show_mode()
        new = next(iter(added)) if added and len(added) == 1 else None
        counts = Counter()
        preferred = []
        titles = node_picker.source_titles(data["feeds"])
        self.sources = {f["id"]: t for f, t in zip(data["feeds"], titles)}
        for choice in quickbind.exits(data):
            if "port" in choice:
                source = _ROUTES
                key = choice["port"]
                detail = f"已有线路  ·  {choice['ip']}"
                item = self.add_item(choice, detail, "已核验", "good", source, choice["chain"])
            else:
                source = key = choice["node"].partition(".")[0]
                detail = f"{self.sources[source]}  ·  {choice['kind'].upper()}  ·  节点 {choice['index']}"
                item = self.add_item(choice, detail, "待核验", source=source)
            counts[source] += 1
            if key == new:
                preferred.append(item)
        with QSignalBlocker(self.source):
            self.source.addItem(f"全部来源  ·  {self.items.count()}")
            if counts[_ROUTES]:
                self.source.addItem(f"已有线路  ·  {counts[_ROUTES]}", _ROUTES)
            for feed in data["feeds"]:
                key = feed["id"]
                if counts[key] or key == new:
                    prefix = "刚导入 · " if key == new else ""
                    self.source.addItem(f"{prefix}{self.sources[key]}  ·  {counts[key]}", key)
            if new is not None:
                self.source.setCurrentIndex(max(0, self.source.findData(_ROUTES if isinstance(new, int) else new)))
        self.filter_items("")
        if len(preferred) == 1:
            self.items.setCurrentItem(preferred[0])
            self.items.scrollToItem(preferred[0])
        elif self.items.count() == 1 and added is None:
            self.items.setCurrentRow(0)
        else:
            self.items.scrollToTop()
        empty = not self.items.count()
        self.search.setVisible(not empty)
        self.source.setVisible(not empty)
        self.items.setVisible(not empty)
        self.ok.setVisible(not empty)
        self.save.setVisible(not empty)
        self.strict.setVisible(not empty and self.record["forced"] and not self.record.get("aumid"))
        self.add_feed.setObjectName("primary" if empty else "")
        self.add_feed.style().polish(self.add_feed)
        if has_nodes:
            self._size_page(940, 704)
        else:
            self._size_page(672, 308 if empty else 580)
        if not self.record["forced"]:
            self.save.setDefault(True)
        if empty:
            self.note.setText(f"为「{self.record['name']}」选择连接方式。")
            self.add_feed.setFocus()
            self.add_feed.setDefault(True)
            self.summary.setText("已有机场订阅？点「导入节点」。购买了代理 IP？在上方选择固定 IP 或机场中转。")
        if new is not None and not preferred:
            self.feedback("已保存，但暂无可选出口。请检查线路状态和节点的证书验证设置。")
        elif empty and (data["routes"] or data["feeds"]):
            self.feedback("没有可用出口。离线线路和跳过证书验证的节点不会列出。")

    def add_fixed(self, relay):
        if self.busy or not self.record:
            return
        route = self.window_.new_chain(relay=relay, app_name=self.record["name"])
        if not route:
            return

        def ready(data):
            self.exit_page(data, {route["port"]})
            choice = self.current()
            # A new lane may have disappeared or its port may already have been
            # reused. Never fall back to an older selection after a refresh.
            if not choice or any(choice.get(k) != route[k] for k in ("port", "name", "ip", "chain") if k in route):
                self.feedback("新线路已发生变化或离线。请检查线路后重新选择，尚未绑定应用。")
                return
            self.submit(fingerprint=route.get("fingerprint"))

        self.work("正在核对新线路…", quickbind.choices, ready)

    def add_source(self, manual):
        records = self.data["routes" if manual else "feeds"]
        # Fresh choices include any subscription imported in a previous nested dialog.
        dialog = LaneDialog(self) if manual else SubscriptionDialog(self)
        dialog.window_ = self.window_
        dialog.name.setText(quickbind.unique_name("我的代理" if manual else "我的订阅", records))
        if dialog.exec():
            key, kind = ("port", "routes") if manual else ("id", "feeds")

            def reload(data):
                added = {r[key] for r in data[kind]} - {r[key] for r in records}
                self.exit_page(data, added)
            self.work("正在更新可选代理…", quickbind.choices, reload)

    def submit(self, launch=True, *, fingerprint=None):
        choice = self.current()
        if self.busy or not choice:
            return
        if not self.record:
            self.choose(choice)
            return

        strict = self.strict.isChecked()
        if not strict and not guard_ui.confirm_basic(self, self.record):
            return

        def finish(result):
            message, warning, pending = result
            self.accept()
            self.window_.notice(message, warning)
            self.window_.refresh()
            if pending:
                guard_ui.manage(self.window_, pending, launch=True)
        target, record = self.target, self.record
        self.work("正在核验出口，成功后才会绑定应用…",
                  lambda: quickbind.bind(target, record, choice, launch, strict=strict,
                                         fingerprint=fingerprint), finish)
