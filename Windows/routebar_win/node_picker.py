"""Four-column node cards and compact rows for application and route choices."""
from collections import Counter
from html import escape
import re

from PySide6.QtCore import QEvent, QRect, QSize, Qt
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPen
from PySide6.QtWidgets import QAbstractItemView, QListView, QStyle, QStyledItemDelegate, QToolTip

from .node_flags import flag_pixmap

COLUMNS = 4
CELL_HEIGHT = 118
ROW_ROLE = Qt.ItemDataRole.UserRole + 1
NODE_ROLE = ROW_ROLE + 2  # +1 is the source filter in the wizard and popup


def source_titles(feeds):
    """Disambiguate duplicate display names without exposing subscription IDs."""
    counts = Counter(feed["name"] for feed in feeds)
    return [feed["name"] if counts[feed["name"]] == 1 else f"{feed['name']}（来源 {i}）"
            for i, feed in enumerate(feeds, 1)]


def setup_list(items, metrics):
    items.setItemDelegate(_RowDelegate(items, metrics))
    items.setMouseTracking(True)
    items.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
    items.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)


def set_grid(items, enabled=True):
    """Keep four equal-width cells in the viewport, including when scrolling."""
    delegate = items.itemDelegate()
    if delegate.grid == enabled:
        return
    delegate.grid = enabled
    items.setViewMode(QListView.ViewMode.IconMode if enabled else QListView.ViewMode.ListMode)
    items.setFlow(QListView.Flow.LeftToRight if enabled else QListView.Flow.TopToBottom)
    items.setWrapping(enabled)
    items.setMovement(QListView.Movement.Static)
    items.setResizeMode(QListView.ResizeMode.Adjust)
    items.setSpacing(0)
    items.setDragDropMode(QAbstractItemView.DragDropMode.NoDragDrop)
    items.setUniformItemSizes(enabled)
    items.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
    items.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    delegate.fit_grid()


def describe(metrics, node_id, name, detail):
    place = metrics.places.get(node_id, name)
    country, city = place.country, place.city
    # Windows fonts often draw regional indicator pairs as two boxed letters.
    title = re.sub(r"[\U0001f1e6-\U0001f1ff]{2}\ufe0f?", "", name).strip()
    where = country if country == city else f"{country} · {city}"
    if country in ("中国香港", "中国澳门") and country.endswith(city):
        where = f"中国 · {city}"
    origin = "手动标注" if node_id in metrics.places.custom else "按节点名称识别"
    info = (place.code, metrics.targets.get(node_id))
    return title or where, f"{where}    {detail}", info, f"{origin}，未核验实际位置"


def set_row(item, name, detail, status="", tone="dim", *, extra="", metrics=None, node_id=None):
    # DisplayRole remains searchable and accessible. Leave UserRole to the caller.
    origin = ""
    if node_id:
        name, detail, info, origin = describe(metrics, node_id, name, detail)
        item.setData(NODE_ROLE, info)
        extra = info[0]
    text = name + "\n" + detail + ("  ·  " + status if status else "")
    if extra:
        text += "  ·  " + extra
    item.setText(text)
    if origin:
        text += "\n" + origin
    item.setToolTip("<qt>" + escape(text).replace("\n", "<br>") + "</qt>")
    item.setData(ROW_ROLE, (name, detail, status, tone))


class _RowDelegate(QStyledItemDelegate):
    """Paint only visible test buttons. Consume their clicks before list selection."""
    test_hint = "测试节点统一延迟"

    def __init__(self, items, metrics):
        super().__init__(items)
        self.items = items
        self.metrics = metrics
        self.grid = False
        self.pressed = None
        self.hovered = None
        items.viewport().installEventFilter(self)
        items.installEventFilter(self)
        metrics.changed.connect(items.viewport().update)

    def fit_grid(self):
        # Qt's icon layout reserves scrollbar space even before it is shown.
        extent = self.items.style().pixelMetric(QStyle.PixelMetric.PM_ScrollBarExtent, None, self.items)
        reserve = max(extent, self.items.verticalScrollBar().sizeHint().width())
        width = self.items.maximumViewportSize().width() - reserve - 1
        size = QSize(max(1, width // COLUMNS), CELL_HEIGHT) if self.grid else QSize()
        if self.items.gridSize() != size:
            self.items.setGridSize(size)

    def sizeHint(self, option, index):
        if self.grid:
            return self.items.gridSize()
        if not index.data(ROW_ROLE):
            return super().sizeHint(option, index)
        return QSize(0, max(54, 2 * option.fontMetrics.height() + 16))

    def button_rect(self, rect):
        fm = self.items.fontMetrics()
        h, w = 25, fm.horizontalAdvance("测延迟") + (8 if rect.width() < 160 else 16)
        return QRect(rect.right() - w - 12, rect.bottom() - h - 10, w, h)

    def eventFilter(self, obj, event):
        kind = event.type()
        if obj == self.items:
            if (kind == QEvent.Type.KeyPress and event.key() == Qt.Key.Key_T
                    and event.modifiers() == Qt.KeyboardModifier.ControlModifier):
                info = self.items.currentIndex().data(NODE_ROLE)
                if info and info[1]:
                    self.metrics.start([info[1]])
                    return True
            return False
        if kind == QEvent.Type.Resize and self.grid:
            self.fit_grid()
        if kind == QEvent.Type.Leave:
            self.hovered = None
            obj.update()
        if kind not in (QEvent.Type.MouseMove, QEvent.Type.MouseButtonPress,
                        QEvent.Type.MouseButtonRelease, QEvent.Type.MouseButtonDblClick):
            return False
        pos = event.position().toPoint()
        index = self.items.indexAt(pos)
        info = index.data(NODE_ROLE)
        key = info[1] if info and self.button_rect(self.items.visualRect(index)).contains(pos) else None
        if kind == QEvent.Type.MouseMove:
            if key != self.hovered:
                self.hovered = key
                obj.update()
            return self.pressed is not None
        if event.button() != Qt.MouseButton.LeftButton:
            return False
        if kind == QEvent.Type.MouseButtonRelease:
            pressed, self.pressed = self.pressed, None
            if pressed and pressed == key:
                self.metrics.start([key])
            return pressed is not None
        self.pressed = key
        return key is not None

    def helpEvent(self, event, view, option, index):
        info = index.data(NODE_ROLE)
        if info and info[1] and self.button_rect(option.rect).contains(event.pos()):
            QToolTip.showText(event.globalPos(), self.test_hint + "  ·  Ctrl+T", view)
            return True
        if self.grid and info and info[1] and event.pos().y() >= self.button_rect(option.rect).top():
            warning = self.metrics.warning(info[1])
            if warning:
                QToolTip.showText(event.globalPos(), warning, view)
                return True
        return super().helpEvent(event, view, option, index)

    def paint(self, painter, option, index):
        values = index.data(ROW_ROLE)
        if not values and not self.grid:
            return super().paint(painter, option, index)
        from .appearance import DARK, LIGHT
        theme = DARK if option.palette.text().color().lightness() > 150 else LIGHT
        selected = option.state & QStyle.StateFlag.State_Selected
        hover = option.state & QStyle.StateFlag.State_MouseOver
        focused = option.state & QStyle.StateFlag.State_HasFocus
        painter.save()
        painter.setClipRect(option.rect)
        painter.setRenderHint(painter.RenderHint.Antialiasing)
        painter.setFont(option.font)
        if self.grid:
            rect = option.rect.adjusted(4, 4, -4, -4)
            edge = "accent" if selected or focused else "tileEdge"
            painter.setPen(QPen(QColor(theme[edge]), 1.5 if selected else 1))
            painter.setBrush(QColor(theme["pick" if selected else "hover" if hover else "tile"]))
            painter.drawRoundedRect(rect, 14, 14)
            if values:
                self._card(painter, option, index, values, theme, hover)
            else:
                painter.setPen(QColor(theme["text"]))
                painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, index.data() or "")
        else:
            rect = option.rect.adjusted(1, 1, -1, -1)
            if selected or hover or focused:
                painter.setPen(QPen(QColor(theme["accent"])) if focused else Qt.PenStyle.NoPen)
                painter.setBrush(QColor(theme["pick" if selected else "hover"]))
                painter.drawRoundedRect(rect, 7, 7)
            self._row(painter, option, rect, values, theme)
        painter.restore()

    def _card(self, painter, option, index, values, theme, hover):
        name, detail, status, tone = values
        info = index.data(NODE_ROLE)
        pad = 12 if option.rect.width() < 160 else 15
        area = option.rect.adjusted(pad, 12, -pad, -12)
        align = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        font = option.font
        bold = QFont(font)
        bold.setWeight(QFont.Weight.DemiBold)
        small = QFont(font)
        small.setPixelSize(12)

        def line(text, top, color, face, inset=0, end=0, elide=Qt.TextElideMode.ElideRight):
            bounds = QRect(area.x() + inset, area.y() + top, area.width() - inset - end, 21)
            if bounds.width() > 0:
                painter.setPen(QColor(theme[color]))
                painter.setFont(face)
                painter.drawText(bounds, align, QFontMetrics(face).elidedText(text, elide, bounds.width()))

        if not info:  # Existing, verified routes mixed in with the wizard's nodes.
            line("已有线路", 0, "dim", font)
            line(name, 24, "text", bold, elide=Qt.TextElideMode.ElideMiddle)
            line(detail.partition("·")[2].strip() or detail, 44, "dim", small)
            line(status, 72, tone, bold)
            return
        code, key = info
        place, _, source = detail.partition("    ")
        width = 24 if area.width() < 130 else 27
        painter.drawPixmap(area.x(), area.y() + (2 if width == 24 else 1),
                           flag_pixmap(code, width, self.items.devicePixelRatioF()))
        face = small if option.fontMetrics.horizontalAdvance(place) > area.width() - width - 7 else font
        line(place, 0, "text", face, inset=width + 7)
        line(name, 24, "text", bold, elide=Qt.TextElideMode.ElideMiddle)
        if tone == "bad":
            # Keep the certificate warning readable even for long feed names.
            source = status + ("  ·  " + source.rsplit("  ·  ", 1)[1] if "  ·  " in source else "")
        elif status == "待核验":
            source = source.replace("  ·  节点 ", "  #")
        elif status:
            source += "  ·  " + status
        line(source, 44, tone, small)
        if not key:
            return
        action = self.button_rect(option.rect)
        reading, color = self.metrics.reading(key)
        waiting = key[0] in self.metrics.pending
        enabled = (not self.metrics.running and self.metrics.targets.get(key[0]) == key
                   and not getattr(self.metrics.parent(), "busy", False))
        if not waiting:
            line(reading or ("待核验" if status == "待核验" else "未测试"),
                 72, color, bold if reading else small, end=action.width() + 4)
        hot = enabled and hover and self.hovered == key
        painter.setPen(Qt.PenStyle.NoPen)
        highlighted = hover or option.state & QStyle.StateFlag.State_Selected
        background = "accent" if hot else "card" if highlighted else "hover"
        painter.setBrush(QColor(theme[background]))
        painter.drawRoundedRect(action, 12, 12)
        caption = reading if waiting else ("重测" if reading else "测延迟")
        painter.setFont(font)
        painter.setPen(QColor(theme["on" if hot else "text" if enabled else "dim"]))
        painter.drawText(action, Qt.AlignmentFlag.AlignCenter, caption)

    @staticmethod
    def _row(painter, option, rect, values, theme):
        name, detail, status, tone = values
        area = rect.adjusted(12, 0, -12, 0)
        metrics = option.fontMetrics
        height = metrics.height()
        if status:
            width = min(metrics.horizontalAdvance(status) + 2, area.width() // 2)
            painter.setPen(QColor(theme[tone]))
            painter.drawText(area, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                             metrics.elidedText(status, Qt.TextElideMode.ElideRight, width))
            area.adjust(0, 0, -width - 16, 0)
        title = QFont(option.font)
        title.setWeight(QFont.Weight.DemiBold)
        mid = area.center().y()
        align = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        painter.setPen(QColor(theme["dim"]))
        painter.drawText(QRect(area.x(), mid + 2, area.width(), height), align,
                         metrics.elidedText(detail, Qt.TextElideMode.ElideMiddle, area.width()))
        painter.setFont(title)
        painter.setPen(QColor(theme["text"]))
        painter.drawText(QRect(area.x(), mid - height - 1, area.width(), height + 1), align,
                         QFontMetrics(title).elidedText(name, Qt.TextElideMode.ElideMiddle, area.width()))
