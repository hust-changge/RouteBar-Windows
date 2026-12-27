"""Inline subscription cards for an optional relay. Filtering never changes the route."""
from PySide6.QtCore import QEvent, QSignalBlocker, Qt, Signal
from PySide6.QtWidgets import QLineEdit, QListWidget, QListWidgetItem, QVBoxLayout, QWidget

from . import node_metrics, node_picker
from .widgets import ChoiceBox, button, label, row


class RelayPicker(QWidget):
    selectionChanged = Signal()

    def __init__(self, metrics, choices, rows):
        super().__init__()
        self._indices = {node["id"]: i for i, (_, node) in enumerate(choices)}
        self._sources = [source for source, _ in choices]
        self._selected = -1
        self._exit = None
        self.search = QLineEdit(placeholderText="搜索节点、国家、城市或协议", clearButtonEnabled=True)
        self.search.setAccessibleName("搜索中转节点")
        self.source = ChoiceBox()
        self.source.setAccessibleName("筛选中转订阅")
        self.source.setFixedWidth(148)
        self.source.addItem("全部订阅", None)
        for source in dict.fromkeys(self._sources):
            self.source.addItem(source, source)
        self.source.setVisible(self.source.count() > 2)
        self.test_all = node_metrics.TestAllButton(metrics)
        self.test_all.bind(metrics.targets[n["id"]] for _, n in choices)

        self.items = QListWidget(objectName="nodeLibrary")
        self.items.setAccessibleName("已导入的中转节点")
        self.items.setAccessibleDescription("选择一个节点作为中转，按 Ctrl+T 测试延迟。")
        node_picker.setup_list(self.items, metrics)
        node_picker.set_grid(self.items)
        for index, (source, node) in enumerate(choices):
            item = QListWidgetItem()
            item.setData(Qt.ItemDataRole.UserRole, node["id"])
            verified = node.get("insecure") is False
            node_picker.set_row(item, f"#{index + 1} · {node['name']}", f"{source}  ·  {node['kind'].upper()}",
                                "" if verified else "未校验证书", "dim" if verified else "bad",
                                metrics=metrics, node_id=node["id"])
            self.items.addItem(item)
        height = min(rows, 1 if len(choices) <= node_picker.COLUMNS else 2) * node_picker.CELL_HEIGHT + 2
        self.items.setFixedHeight(height)
        self.empty = label("没有匹配的中转节点，请更换关键词或订阅。", "dim")
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty.setFixedHeight(height)
        self.summary = label("", "dim", False)
        self.clear = button("清除中转", self.clear_selection)
        self.clear.setAutoDefault(False)
        self.clear.setObjectName("tab")
        policy = self.clear.sizePolicy()
        policy.setRetainSizeWhenHidden(True)
        self.clear.setSizePolicy(policy)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        layout.addLayout(row(self.search, self.source, self.test_all))
        layout.addWidget(self.items)
        layout.addWidget(self.empty)
        layout.addLayout(row(self.summary, None, self.clear))
        self.search.textChanged.connect(self._filter)
        self.source.currentIndexChanged.connect(self._filter)
        self.items.itemSelectionChanged.connect(self._select)
        self.search.installEventFilter(self)
        self.items.installEventFilter(self)
        self._filter()

    def currentData(self):
        item = self.items.item(self._selected)
        return item.data(Qt.ItemDataRole.UserRole) if item is not None else None

    def currentIndex(self):
        return self._selected

    def findData(self, key):
        return self._indices.get(key, -1)

    def mark_exit(self, key):
        item = self.items.item(self.findData(key))
        if self._exit is item:
            return
        if self._exit is not None:
            self._exit.setData(node_picker.ROW_ROLE, self._original_row)
        self._exit = item
        if item is not None:
            # Mark the card before the possibly long subscription name. Keep
            # the original searchable text, tooltip and selection unchanged.
            self._original_row = item.data(node_picker.ROW_ROLE)
            title, detail, status, tone = self._original_row
            detail = detail.replace("    ", "    当前出口 · ", 1)
            item.setData(node_picker.ROW_ROLE, (title, detail, status, tone))

    def setCurrentIndex(self, index):
        self._selected = index if 0 <= index < self.items.count() else -1
        self._sync()
        self.selectionChanged.emit()

    def clear_selection(self):
        self.setCurrentIndex(-1)

    def _select(self):
        current = self.items.currentItem()
        if current and current.isSelected():
            self.setCurrentIndex(self.items.currentRow())
        elif self._selected >= 0:
            self._sync()

    def _filter(self):
        terms = self.search.text().casefold().split()
        source = self.source.currentData()
        self.first_match = -1
        self.matches = 0
        with QSignalBlocker(self.items):
            for i, origin in enumerate(self._sources):
                item = self.items.item(i)
                text = item.text().casefold()
                hidden = (source is not None and origin != source) or any(t not in text for t in terms)
                if item.isHidden() != hidden:
                    item.setHidden(hidden)
                if not hidden:
                    if not self.matches:
                        self.first_match = i
                    self.matches += 1
        self.items.setVisible(bool(self.matches))
        self.empty.setVisible(not self.matches)
        self._sync()
        self.items.doItemsLayout()
        self.items.verticalScrollBar().setValue(0)

    def _sync(self):
        index = self._selected
        with QSignalBlocker(self.items):
            self.items.setCurrentRow(index if index >= 0 and not self.items.isRowHidden(index) else -1)
        total = self.items.count()
        count = str(total) if total == self.matches else f"{self.matches} / {total}"
        if index >= 0:
            title = self.items.item(index).data(node_picker.ROW_ROLE)[0]
            state = "已选中转 " + self.fontMetrics().elidedText(title, Qt.TextElideMode.ElideMiddle, 210)
        else:
            state = "未选择中转，仅使用最终出口"
        self.summary.setText(f"{count} 个节点    ·    {state}")
        self.clear.setVisible(index >= 0)

    def eventFilter(self, control, event):
        if event.type() == QEvent.Type.KeyPress and event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            # A search confirmation must never submit the enclosing dialog.
            index = self.first_match if control is self.search else self.items.currentRow()
            if index >= 0:
                self.setCurrentIndex(index)
                self.items.setFocus()
            return True
        return super().eventFilter(control, event)
