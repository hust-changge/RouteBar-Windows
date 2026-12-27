"""Two short steps for a new app-specific chain, with independent full-path tests."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialogButtonBox, QMessageBox, QPushButton

from . import chain_probe, fixed_exits, node_metrics, quickbind
from .compat import subscriptions
from .feed_ui import SubscriptionDialog
from .fixed_ui import FixedExitEditor
from .lane_ui import _choices
from .relay_picker import RelayPicker
from .widgets import Dialog, ElidedLabel, button, card, label, row


def _confirm(parent, title, text, caption):
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setText(text)
    accept = box.addButton(caption, QMessageBox.ButtonRole.AcceptRole)
    cancel = box.addButton("取消", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(cancel)
    box.exec()
    return box.clickedButton() is accept


class _ChainMetrics(node_metrics.NodeMetrics):
    """Isolate chain measurements from ordinary, first-hop-only node results."""

    def __init__(self, wizard, feeds):
        super().__init__(wizard)
        self.exit = dict(wizard.spec)
        self.sync(feeds)

    def start(self, keys):
        keys = tuple(keys)
        if len(keys) > 1 and not _confirm(
                self.parent(), "测试全部链路",
                f"将分别通过全部 {len(keys)} 个中转连接固定出口，包括被筛选隐藏的节点。"
                "中转服务商可能看到固定代理账号和密码。请只测试信任的节点。",
                "测试全部链路"):
            return
        super().start(keys)

    def measure(self, keys, receive, token):
        chain_probe.measure(self.exit, keys, receive, token, {k: self.targets[k][1] for k in keys})

    def best(self):
        return min(((ms, key[0]) for key, ms in self.results.items() if ms is not None), default=None)


class _ChainPicker(RelayPicker):
    def _sync(self):
        super()._sync()
        if self.currentData() is None:
            self.summary.setText(f"{self.matches} 个可选节点    ·    请选择一个中转")


class ChainDialog(Dialog):
    def __init__(self, window, *, relay=True, exit_id=None, app_name=None):
        super().__init__(window, "机场中转 + 固定 IP" if relay else "固定 IP", "", "下一步")
        self.with_relay = relay
        self.closing = False
        self.app_name = app_name
        self.route = self.spec = self.picker = self.metrics = None
        self.feeds = window.data.get("feeds", [])
        self.step = label("", "step", False)
        self.step.setFixedSize(30, 30)
        self.step.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.heading = label("", "brand")
        self.import_feed = button("导入节点…", self.add_feed)
        self.import_feed.setAutoDefault(False)
        self.box.insertLayout(0, row(self.step, self.heading, None, self.import_feed))
        self.note = label("", "dim")
        self.box.insertWidget(1, self.note)
        self.editor = FixedExitEditor(self)
        self.fields = card(self.editor)
        self.box.insertWidget(2, self.fields)
        self.box.removeItem(self.form)
        self.route_text = ElidedLabel("", "name")
        self.suggest = button("选用推荐", self.choose_best)
        self.suggest.setAutoDefault(False)
        self.footer = row(self.route_text, self.suggest)
        self.footer.setStretch(0, 1)
        self.box.insertLayout(3, self.footer)
        self.box.insertStretch(4)
        self.back = self.buttons.addButton("上一步", QDialogButtonBox.ButtonRole.ActionRole)
        self.back.clicked.connect(self.first)
        self.back.setAutoDefault(False)
        self.message.hide()
        self.first()
        if exit_id is not None:
            self.editor.select_exit(exit_id)

    def background(self, task, done):
        self.window_.background(task, done)

    def keyPressEvent(self, event):
        # Enter in a credential or search field must not initiate a connection.
        if (event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter)
                and not isinstance(self.focusWidget(), QPushButton)):
            event.accept()
            return
        super().keyPressEvent(event)

    def _size(self, width, height):
        area = self.screen().availableGeometry()
        self.resize(min(width, area.width() - 24), min(height, area.height() - 70))
        if self.isVisible():
            center = self.window_.frameGeometry().center()
            self.move(max(area.x(), min(center.x() - self.width() // 2, area.right() - self.width())),
                      max(area.y(), min(center.y() - self.height() // 2, area.bottom() - self.height())))

    def _notice(self, text=""):
        self.message.setText(text)
        self.message.setVisible(bool(text))

    def _discard_picker(self):
        if self.picker:
            self.picker.hide()
            self.box.removeWidget(self.picker)
            self.picker.deleteLater()
            self.metrics.deleteLater()
            self.picker = self.metrics = None

    def first(self):
        if self.busy or (self.metrics and self.metrics.running):
            return
        self._discard_picker()
        self.spec = None
        self.step.setText("1")
        self.heading.setText("设置固定 IP")
        self.note.setText(("为「" + self.app_name + "」" if self.app_name else "") +
                          ("选择最终出口，下一步选择机场中转。" if self.with_relay else
                           "使用固定代理直出，不经过机场中转。") +
                          "核验成功后，固定出口会加密保存。")
        self.back.hide()
        self.import_feed.hide()
        self.route_text.hide()
        self.suggest.hide()
        self.fields.show()
        self._notice()
        self.ok.setEnabled(True)
        self.ok.setText("下一步" if self.with_relay else self._action())
        self._size(618, 316)
        self.editor.raw.setFocus()

    def _action(self):
        return "核验并绑定到应用" if self.app_name else "核验并创建"

    def second(self):
        self._discard_picker()
        self.fields.hide()
        self.step.setText("2")
        self.heading.setText("选择机场中转")
        self.back.show()
        self.import_feed.show()
        self.route_text.show()
        self.ok.setText(self._action())
        choices = [(source, n) for source, n in _choices(self.feeds) if n.get("insecure") is False]
        self.metrics = _ChainMetrics(self, self.feeds)
        self.picker = _ChainPicker(self.metrics, choices, rows=2)
        self.picker.items.setAccessibleDescription("选择一个中转，按 Ctrl+T 测试链路延迟。")
        self.picker.items.itemDelegate().test_hint = "经此中转和固定出口测试链路延迟"
        self.picker.empty.setText("没有可用的中转。请导入启用证书校验的节点。" if not choices else
                                  "没有匹配的中转节点，请更换关键词或订阅。")
        self.box.insertWidget(3, self.picker)
        self.picker.selectionChanged.connect(self.update_preview)
        self.metrics.changed.connect(self.update_preview)
        self.note.setText("链路延迟包含中转和固定出口。中转服务商可能看到代理凭据，请只选择和测试信任的节点。")
        self._notice()
        self.update_preview()
        self._size(938, 536 if len(choices) > 4 else 420)
        self.picker.search.setFocus()

    def update_preview(self):
        if not self.picker:
            return
        active = self.metrics.running
        if self.closing:
            if not active:
                super().reject()
            return
        self.back.setEnabled(not active)
        self.import_feed.setEnabled(not active)
        key = self.picker.currentData()
        self.ok.setEnabled(bool(key) and not active and not self.busy)
        best = self.metrics.best()
        self.suggest.setVisible(bool(best and not active and best[1] != key))
        if not active:
            self.picker.test_all.setText("测试全部链路")
            self.picker.test_all.setToolTip("通过每个中转和当前固定出口核验公网 IP 并测量链路延迟，包括筛选外节点。")
        if best:
            ms, node = best
            self.suggest.setText(f"选用推荐 #{self.picker.findData(node) + 1}  ·  {ms} ms")
        via = "待选中转"
        if key:
            via = self.picker.items.item(self.picker.currentIndex()).text().splitlines()[0]
        last = self.exit_title or fixed_exits.masked(self.spec)
        self.route_text.setText(f"{self.app_name or '本机应用'}  →  {via}  →  {last}")
        if not self.busy:
            self._notice("所有已测试链路均未通过核验，请检查固定代理或更换中转。"
                         if not active and self.metrics.results and not best else "")

    def choose_best(self):
        best = self.metrics.best()
        if not best or self.metrics.running:
            return
        self.picker.search.clear()
        self.picker.source.setCurrentIndex(0)
        self.picker.setCurrentIndex(self.picker.findData(best[1]))
        self.picker.items.scrollToItem(self.picker.items.currentItem())

    def add_feed(self):
        if self.busy or self.metrics.running:
            return
        dialog = SubscriptionDialog(self)
        dialog.window_ = self.window_
        dialog.name.setText(quickbind.unique_name("我的订阅", self.feeds))
        if dialog.exec():
            def reload(feeds):
                self.feeds = feeds
                self.second()
            self._work("正在读取订阅…", subscriptions.catalog, reload)

    def _work(self, text, task, done):
        self.busy = True
        self.setEnabled(False)
        self._notice()
        note = self.note.text()
        self.note.setText(text)

        def finish(value, error):
            self.busy = False
            self.setEnabled(True)
            self.note.setText(note)
            if error or not value:
                self._notice(error or "未能完成操作，请重试。")
            else:
                done(value)
        self.background(task, finish)

    def submit(self):
        if self.busy or (self.metrics and self.metrics.running):
            return
        if self.picker is None:
            try:
                self.spec = self.editor.spec()
                self.exit_title = self.editor.title()
            except ValueError as exc:
                self._notice(str(exc))
                return
            if self.with_relay:
                self.second()
                return
        key = self.picker.currentData() if self.picker else None
        if self.with_relay and not key:
            self._notice("请先选择中转节点。")
            return
        updated = self.metrics.targets[key][1] if key else None
        spec, title = dict(self.spec), self.exit_title
        delay_ms = self.metrics.results.get(self.metrics.targets[key]) if key else None

        def saved(route):
            self.route = route
            if delay_ms:
                self.route = dict(route, delay_ms=delay_ms)
            try:
                self.editor.remember(spec["ip"])
            except ValueError as exc:
                QMessageBox.warning(self, "线路已创建", "线路已核验，但未能保存到固定 IP 库。\n" + str(exc))
            self.accept()
            self.window_.refresh()

        def create():
            self._work("正在创建线路并核对锁定 IP…",
                       lambda: chain_probe.create(spec, key, title=title, updated=updated), saved)

        def checked(result):
            nonlocal delay_ms
            address, delay = result
            delay_ms = delay
            if _confirm(self, "确认固定出口",
                        f"本次检测到的公网 IP 为 {address}，链路延迟 {delay} ms。\n\n"
                        "请与服务商提供的出口核对。确认后将锁定此 IP，出口不符时线路会阻断。",
                        "确认并锁定"):
                spec["ip"] = address
                create()

        if spec["ip"]:
            create()
        else:
            self._work("正在核验完整线路的出口 IP…",
                       lambda: chain_probe.probe(spec, key, updated=updated), checked)

    def reject(self):
        if self.metrics and self.metrics.running:
            self.closing = True
            self.setEnabled(False)
            self.metrics.stop()
            self._notice("正在停止测速，完成后自动关闭。")
            return
        super().reject()


def create_chain(window, *, relay=True, exit_id=None, app_name=None):
    try:
        dialog = ChainDialog(window, relay=relay, exit_id=exit_id, app_name=app_name)
    except ValueError as exc:
        window.notice(str(exc), True)
        return None
    return dialog.route if dialog.exec() else None
