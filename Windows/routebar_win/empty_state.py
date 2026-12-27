"""Empty states for choosing an app, creating a route and importing nodes."""
from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QLinearGradient, QPainter, QPen
from PySide6.QtWidgets import QHBoxLayout, QVBoxLayout, QWidget

from .appearance import DARK, LIGHT
from .glass import paint_rim
from .symbols import paint_symbol
from .widgets import card, label, row


class RouteDiagram(QWidget):
    """A scalable illustration of the app, its route and the destination."""
    def __init__(self, symbol):
        super().__init__()
        self.symbol = symbol
        policy = self.sizePolicy()
        policy.setHeightForWidth(True)
        self.setSizePolicy(policy)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

    def heightForWidth(self, width):
        return min(200, round(width * .625))

    def paintEvent(self, event):
        dark = self.palette().windowText().color().lightness() > 150
        colors = DARK if dark else LIGHT
        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.translate(self.width() / 2, self.height() / 2)
            scale = min(self.width() / 320, self.height() / 200)
            painter.scale(scale, scale)
            painter.setPen(QPen(QColor(colors["line"]), 1))
            for radius in (62, 94):
                painter.drawEllipse(QPointF(), radius, radius)
            painter.save()
            painter.rotate(-23)
            painter.setPen(QPen(QColor(colors["border"]), 1.5, Qt.PenStyle.DashLine))
            painter.drawEllipse(QPointF(), 134, 48)
            painter.restore()
            painter.setPen(Qt.PenStyle.NoPen)
            for x, y, radius, key in ((-103, -49, 4, "border"), (95, 49, 4, "border"),
                                      (-46, -76, 5, "accent"), (48, 64, 5, "accent")):
                painter.setBrush(QColor(colors[key]))
                painter.drawEllipse(QPointF(x, y), radius, radius)

            for x, y, size, symbol in ((-117, 54, 50, "apps-2-line"), (117, -54, 50, "global-line"),
                                       (0, 0, 84, self.symbol)):
                square = QRectF(x - size / 2, y - size / 2, size, size)
                radius = size * .26
                painter.setPen(Qt.PenStyle.NoPen)
                for spread in range(1, 13):
                    painter.setBrush(QColor(0, 0, 0, 4 if dark else 2))
                    shadow = square.adjusted(-spread, -spread, spread, spread).translated(0, 5)
                    painter.drawRoundedRect(shadow, radius + spread, radius + spread)
                gradient = QLinearGradient(square.topLeft(), square.bottomRight())
                inverse = (not dark) if x == 0 else dark
                gradient.setColorAt(0, QColor(DARK["border"] if inverse else LIGHT["card"]))
                gradient.setColorAt(.55, QColor(DARK["card"] if inverse else LIGHT["fill"]))
                gradient.setColorAt(1, QColor(DARK["bg"] if inverse else LIGHT["fill"]))
                painter.setBrush(gradient)
                painter.setPen(QPen(QColor(colors["border"]), 1))
                painter.drawRoundedRect(square, radius, radius)
                paint_rim(painter, square, radius, inverse)
                inset = size * .23
                paint_symbol(painter, symbol, square.adjusted(inset, inset, -inset, -inset),
                             (DARK if inverse else LIGHT)["text"])


def empty_state(symbol, title, detail, action, hint=""):
    content = QVBoxLayout()
    content.setSpacing(8)
    content.addStretch()
    content.addWidget(label(title, "headline"))
    content.addWidget(label(detail, "dim"))
    content.addSpacing(8)
    action.setMinimumSize(136, 38)
    action.setProperty("large", True)
    content.addLayout(row(action, None))
    if hint:
        content.addWidget(label(hint, "meta"))
    content.addStretch()
    body = QHBoxLayout()
    body.setSpacing(12)
    body.addLayout(content, 5)
    body.addWidget(RouteDiagram(symbol), 5)
    frame = card(body)
    frame.layout().setContentsMargins(32, 16, 20, 16)
    return frame
