"""Single, searchable view over the display-only subscription catalog."""
from collections import Counter
from dataclasses import dataclass
import time

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QLineEdit, QListWidget, QListWidgetItem, QMenu,
                               QVBoxLayout, QWidget)

from . import node_metrics, node_picker
from .empty_state import empty_state
from .node_places import LocationDialog
from .lane_ui import LaneDialog
from .quickbind import unique_name
from .widgets import ChoiceBox, button, card, label, row


@dataclass
class BrowseState:
    source: str = ""
    query: str = ""
    selection: tuple = ()
    scroll: int = 0


class NodeLibrary(QWidget):
    """Keep only the source, filter, viewport and exact choice across page refreshes."""
    def __init__(self, window, feeds, state):
        super().__init__()
        self.window_ = window
        self.state = state
        self.feeds = {feed["id"]: feed for feed in feeds}
        self.entries = []
        self.metrics = node_metrics.for_window(window)
        self.metrics.sync(feeds)
        self.source = ChoiceBox()
        self.source.setAccessibleName("按订阅筛选")
        self.source.setFixedWidth(168)
        self.source.addItem("全部订阅", "")
        for title, feed in zip(node_picker.source_titles(feeds), feeds):
            self.source.addItem(title, feed["id"])
            names = Counter(n["name"] for n in feed["nodes"])
            for pos, node in enumerate(feed["nodes"], 1):
                identity = (feed["id"], feed["updated"], node["id"])
                source = f"{title}  ·  #{pos}" if names[node["name"]] > 1 else title
                self.entries.append((identity, node, source))
        self.source.setCurrentIndex(max(0, self.source.findData(state.source)))
        self.search = QLineEdit()
        self.search.setClearButtonEnabled(True)
        self.search.setPlaceholderText("搜索节点、国家、城市或协议")
        self.search.setAccessibleName("搜索节点、国家、城市或协议")
        self.search.setText(state.query)
        self.manage = button("管理订阅", self._menu, enabled=not window.busy)
        self.summary = label("", "meta", False)
        self.test_all = node_metrics.TestAllButton(self.metrics)
        self.test_all.bind(self.metrics.targets.values())
        self.empty = label("没有匹配的节点。试试其他关键词或切换订阅。", "dim")
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty.setMinimumHeight(120)
        self.items = QListWidget()
        self.items.setAccessibleName("节点列表")
        self.items.setAccessibleDescription("选择节点，按 Ctrl+T 测试延迟。")
        node_picker.setup_list(self.items, self.metrics)
        self.items.setObjectName("nodeLibrary")
        node_picker.set_grid(self.items)
        for index, (identity, node, source) in enumerate(self.entries):
            item = QListWidgetItem()
            item.setData(Qt.ItemDataRole.UserRole, index)
            self._fill_row(item, node, source)
            self.items.addItem(item)
        rows = (len(self.entries) + node_picker.COLUMNS - 1) // node_picker.COLUMNS
        self.items.setFixedHeight(min(3, max(1, rows)) * node_picker.CELL_HEIGHT + 2)
        self.hint = label("", "dim")
        self.edit_place = button("编辑位置", self._edit_place)
        self.create = button("创建线路…", self._create, True, False)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        layout.addLayout(row(self.search, self.source, self.manage))
        layout.addLayout(row(self.summary, None, self.test_all))
        layout.addWidget(self.items)
        layout.addWidget(self.empty)
        actions = row(self.hint, self.edit_place, self.create)
        actions.setStretch(0, 1)
        layout.addLayout(actions)
        self.source.currentIndexChanged.connect(self._filter)
        self.search.textChanged.connect(self._filter)
        self.items.itemSelectionChanged.connect(self._select)
        self.items.itemActivated.connect(self._create)
        self.items.verticalScrollBar().valueChanged.connect(self._scrolled)
        self._filter(restore=True)

    def _fill_row(self, item, node, source):
        detail = f"{source}  ·  {node['kind'].upper()}"
        status = "不可直出" if node["insecure"] else ""
        node_picker.set_row(item, node["name"], detail, status, "bad" if status else "dim",
                            metrics=self.metrics, node_id=node["id"])

    def _edit_place(self):
        entry = self._current()
        if not entry:
            return
        _, node, source = entry
        if LocationDialog(self, self.metrics.places, node).exec():
            self._fill_row(self.items.currentItem(), node, source)
            self._filter(restore=True)

    def _scrolled(self, value):
        self.state.scroll = value

    def _filter(self, *_args, restore=False):
        query = self.search.text().casefold().split()
        sid = self.source.currentData()
        previous = self.state.selection
        scroll = self.state.scroll if restore else 0
        self.state.source, self.state.query = sid, self.search.text()
        self.items.blockSignals(True)
        self.items.setCurrentRow(-1)
        eligible = total = 0
        for index, (identity, node, source) in enumerate(self.entries):
            item = self.items.item(index)
            text = item.text().casefold()
            hidden = (bool(sid) and sid != identity[0]) or any(term not in text for term in query)
            if hidden != item.isHidden():
                item.setHidden(hidden)
            if hidden:
                continue
            total += 1
            eligible += int(not node["insecure"])
            if identity == previous:
                self.items.setCurrentItem(item)
        self.items.blockSignals(False)
        self.visible_count = total
        self.summary.setText(f"共 {total} 个节点，{eligible} 个可作出口")
        self.items.setVisible(bool(total))
        self.empty.setVisible(not total)
        self.items.doItemsLayout()
        self.items.verticalScrollBar().setValue(scroll)
        self._select()

    def _current(self):
        item = self.items.currentItem()
        if item and item.isSelected():
            return self.entries[item.data(Qt.ItemDataRole.UserRole)]

    def _select(self):
        current = self._current()
        self.state.selection = current[0] if current else ()
        enabled = False
        if not current:
            hint = "选中节点后，可用它创建线路。" if self.visible_count else ""
        elif current[1]["insecure"]:
            hint = "此节点跳过证书验证，不能用作出口。"
        else:
            enabled = True
            hint = "可用作出口、中转或备用中转。" if current[1]["relayEligible"] else "可用作出口或中转。"
        self.hint.setText(hint)
        self.edit_place.setEnabled(bool(current))
        self.create.setEnabled(enabled and not self.window_.busy)

    def _create(self, *_args):
        if not self.create.isEnabled() or self.window_.busy:
            return
        entry = self._current()
        if not entry or entry[1]["insecure"]:
            return
        (sid, stamp, key), node, _ = entry
        data = self.window_.data
        matches = [n for f in data["feeds"] if f["id"] == sid and f["updated"] == stamp
                   for n in f["nodes"] if n["id"] == key]
        if matches != [node]:
            self.window_.notice("订阅已更新，请重新选择节点。", True)
            return
        dialog = LaneDialog(self.window_, initial_node=key)
        dialog.name.setText(unique_name(node["name"], data["routes"]))
        dialog.exec()

    def _menu(self):
        if self.window_.busy:
            return
        menu = QMenu(self)
        chosen = self.source.currentData()
        for i in range(1, self.source.count()):
            feed = self.feeds[self.source.itemData(i)]
            if chosen and chosen != feed["id"]:
                continue
            submenu = menu if chosen or len(self.feeds) == 1 else menu.addMenu(self.source.itemText(i).replace("&", "&&"))
            stamp = time.strftime("%m-%d %H:%M", time.localtime(feed["updated"]))
            kind = "可刷新" if feed["refreshable"] else "静态导入"
            submenu.addAction(f"{kind} · {stamp}").setEnabled(False)
            if feed["refreshable"]:
                submenu.addAction("刷新订阅").triggered.connect(
                    lambda _=False, f=feed: self.window_.run("正在刷新订阅…", "refresh", id=f["id"]))
            submenu.addAction("移除订阅…").triggered.connect(
                lambda _=False, f=feed: self.window_.remove_feed(f))
        menu.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        menu.popup(self.manage.mapToGlobal(self.manage.rect().bottomLeft()))


def show_library(window, layout, dialog_type):
    feeds = window.data["feeds"]
    state = getattr(window, "_node_state", None)
    if state is None:
        state = window._node_state = BrowseState()
    previous = getattr(window, "_before_import", None)
    if previous is not None:
        added = {feed["id"] for feed in feeds} - previous
        if added:
            window._before_import = None
            state.source = next(iter(added)) if len(added) == 1 else ""
            state.query, state.selection, state.scroll = "", (), 0

    def import_feed():
        dialog = dialog_type(window)
        dialog.name.setText(unique_name("我的订阅", feeds))

        def imported():
            window._before_import = {feed["id"] for feed in feeds}

        dialog.accepted.connect(imported)
        dialog.exec()

    add = button("＋ 导入节点", import_feed, True, not window.busy)
    window.head(layout, "节点与订阅", "位置来自节点名称或手动标注，创建线路时核验出口 IP。",
                *([add] if feeds else []))
    if not feeds:
        layout.addWidget(empty_state("download-cloud-2-line", "还没有节点",
                                     "可以导入订阅链接、节点文本、二维码或配置文件。", add))
    else:
        layout.addWidget(card(NodeLibrary(window, feeds, state)))
