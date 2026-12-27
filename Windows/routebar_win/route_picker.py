"""Search a lane's permitted choices without editing the selected value."""
from PySide6.QtCore import QEvent, QPoint, QRect, QSortFilterProxyModel, Qt
from PySide6.QtGui import QGuiApplication, QIcon, QKeySequence
from PySide6.QtWidgets import QComboBox, QFrame, QLineEdit, QListView, QVBoxLayout

from . import node_metrics, node_picker
from .node_flags import flag_pixmap
from .widgets import ChoiceBox, label, row

_SOURCE = node_picker.ROW_ROLE + 1


def _popup_rect(anchor, screen, width, height, minimum):
    """Use the larger side if neither fits, keeping at least one row on a short screen."""
    width = min(screen.width(), max(width, anchor.width()))
    left = anchor.x() + (anchor.width() - width) // 2
    left = max(screen.left(), min(left, screen.right() + 1 - width))
    above, below = anchor.top() - 3, anchor.bottom() + 4
    up, down = above - screen.top(), screen.bottom() + 1 - below
    height = min(screen.height(), height, max(minimum, up, down))
    top = below if down >= height or down >= up else above - height
    top = max(screen.top(), min(top, screen.bottom() + 1 - height))
    return QRect(left, top, width, height)


class _Matches(QSortFilterProxyModel):
    """The filtered rows always point back to the original combo model."""

    terms = ()
    source = None

    def filterAcceptsRow(self, row, parent):
        index = self.sourceModel().index(row, 0, parent)
        if self.source and index.data(_SOURCE) != self.source:
            return False
        if not self.terms:
            return True
        title = index.data().casefold()
        return all(term in title for term in self.terms)


class _Popup(QFrame):
    def __init__(self, picker):
        super().__init__(picker, Qt.WindowType.Popup)
        self.setObjectName("routePopup")
        self.picker = picker
        self.search = QLineEdit(placeholderText=picker.hint, clearButtonEnabled=True, maxLength=120)
        self.source = ChoiceBox(self)
        self.source.setAccessibleName("筛选订阅来源")
        self.source.setMaximumWidth(165)
        self.source.addItem("全部来源", None)
        for name in picker.sources:
            self.source.addItem(name, name)
        self.source.setVisible(len(picker.sources) > 1)
        self.matches = _Matches(self)
        self.matches.setSourceModel(picker.model())
        self.results = QListView()
        self.results.setModel(self.matches)
        node_picker.setup_list(self.results, picker.metrics)
        self.grid = bool(picker.sources)
        if self.grid:
            node_picker.set_grid(self.results)
        self.results.setUniformItemSizes(True)
        self.results.setEditTriggers(QListView.EditTrigger.NoEditTriggers)
        self.results.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self.results.setStyleSheet("QListView { border: none; outline: 0; }")
        self.summary = label("", "dim", False)
        box = QVBoxLayout(self)
        box.setContentsMargins(10, 10, 10, 10)
        box.setSpacing(6)
        box.addLayout(row(self.search, self.source))
        box.addWidget(self.results, 1)
        self.test_all = node_metrics.TestAllButton(picker.metrics)
        self.test_all.bind(picker.test_keys)
        box.addLayout(row(self.summary, None, self.test_all))
        self.test_all.setVisible(bool(picker.test_keys))
        self.results.clicked.connect(self.choose)
        self.search.textChanged.connect(self.filter_rows)
        self.source.currentIndexChanged.connect(self.filter_rows)
        for control in (self.search, self.results, self.source):
            control.installEventFilter(self)

    def open(self, text):
        # Popup windows don't inherit the stylesheet's card background.
        self.setPalette(self.picker.palette())
        self.search.setText(text)
        self.source.setCurrentIndex(0)
        self.filter_rows()
        anchor = QRect(self.picker.mapToGlobal(QPoint(0, 0)), self.picker.size())
        screen = QGuiApplication.screenAt(anchor.center()) or self.picker.screen()
        available = screen.availableGeometry().adjusted(6, 6, -6, -6)
        if self.grid:
            self.ensurePolished()
            chrome = self.layout().totalSizeHint().height() - self.results.sizeHint().height()
            rows = (self.picker.count() + node_picker.COLUMNS - 1) // node_picker.COLUMNS
            height = chrome + min(rows, 3) * node_picker.CELL_HEIGHT
            bounds = _popup_rect(anchor, available, 888, height, chrome + node_picker.CELL_HEIGHT)
        else:
            bounds = _popup_rect(anchor, available, 510, 108 + min(self.picker.count(), 6) * 56, 164)
        self.setGeometry(bounds)
        self.show()
        self.search.setFocus()
        self.results.scrollTo(self.results.currentIndex())

    def filter_rows(self):
        model = self.matches
        model.source = self.source.currentData()
        model.terms = self.search.text().casefold().split()
        model.invalidate()
        count = model.rowCount()
        self.summary.setText(f"共 {count} 项    ·    方向键选择，回车确认" if count else "没有匹配项，请更换关键词或来源。")
        current = model.mapFromSource(self.picker.model().index(self.picker.currentIndex(), 0))
        self.results.setCurrentIndex(current if current.isValid() else model.index(0, 0))

    def choose(self, index):
        original = self.matches.mapToSource(index)
        if original.isValid():
            self.picker.setCurrentIndex(original.row())
            self.picker.hidePopup()

    def move_selection(self, key):
        count = self.matches.rowCount()
        pos = self.results.currentIndex().row()
        columns = node_picker.COLUMNS if self.grid and count > node_picker.COLUMNS else 1
        if key == Qt.Key.Key_Down:
            if pos // columns == (count - 1) // columns:
                return
            pos = min(pos + columns, count - 1)
        elif key == Qt.Key.Key_Up:
            pos -= columns
        else:
            pos += 1 if key == Qt.Key.Key_Right else -1
        if 0 <= pos < count:
            self.results.setCurrentIndex(self.matches.index(pos, 0))

    def eventFilter(self, control, event):
        if event.type() == QEvent.Type.KeyPress:
            key = event.key()
            if key == Qt.Key.Key_Escape:
                self.picker.hidePopup()
                return True
            if key in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                self.choose(self.results.currentIndex())
                return True
            if control in (self.search, self.results) and not event.modifiers():
                if key in (Qt.Key.Key_Up, Qt.Key.Key_Down):
                    self.move_selection(key)
                    return True
                if self.grid and key in (Qt.Key.Key_Left, Qt.Key.Key_Right):
                    # Keep the caret editable while typing a query.
                    if control == self.results or not self.search.text():
                        self.move_selection(key)
                        return True
        return super().eventFilter(control, event)


class RoutePicker(ChoiceBox):
    """Keep the ordinary combo API and show search controls only when open."""

    def __init__(self, metrics, hint="搜索节点、国家、城市或协议"):
        super().__init__()
        self.hint = hint
        self.metrics = metrics
        self.test_keys = []
        self.sources = {}
        self.popup = None
        self.setToolTip("点击展开，" + hint)
        self.setMinimumContentsLength(20)
        self.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

    def add_choice(self, title, value, source="", status="", tone="dim"):
        if not source:
            self.addItem(title, value)
            return
        self.sources[source] = None
        title, detail, info, origin = node_picker.describe(self.metrics, value, title, source)
        code, key = info
        if key:
            self.test_keys.append(key)
        icon = QIcon(flag_pixmap(code, 24, self.devicePixelRatioF()))
        self.addItem(icon, " · ".join(p for p in (title, detail, status, code) if p), value)
        i = self.count() - 1
        self.setItemData(i, source, _SOURCE)
        self.setItemData(i, info, node_picker.NODE_ROLE)
        self.setItemData(i, origin, Qt.ItemDataRole.ToolTipRole)
        self.setItemData(i, (title, detail, status, tone), node_picker.ROW_ROLE)

    def showPopup(self, text=""):
        if self.popup is None:
            self.popup = _Popup(self)
        self.popup.open(text)

    def hidePopup(self):
        if self.popup is not None:
            self.popup.hide()
        super().hidePopup()

    def keyPressEvent(self, event):
        if event.matches(QKeySequence.StandardKey.Find):
            self.showPopup()
        elif event.text() and event.text().isprintable():
            if self.popup is not None and self.popup.isVisible():
                self.popup.search.insert(event.text())
            else:
                self.showPopup(event.text().strip())
        else:
            super().keyPressEvent(event)

    def wheelEvent(self, event):
        # Scrolling the form must not silently switch the chosen exit.
        event.ignore()
