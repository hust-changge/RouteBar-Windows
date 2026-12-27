"""Local, resolution-independent Remix icons for the desktop interface."""
from functools import lru_cache
from pathlib import Path

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QWidget


@lru_cache(maxsize=64)
def _renderer(name, color):
    svg = (Path(__file__).with_name("icons") / (name + ".svg")).read_bytes()
    return QSvgRenderer(svg.replace(b"currentColor", color.encode("ascii")))


def paint_symbol(painter, name, bounds, color):
    _renderer(name, color).render(painter, QRectF(bounds))


def nav_icon(name, palette):
    icon = QIcon()
    for mode, variant, key in ((QIcon.Mode.Normal, "line", "dim"), (QIcon.Mode.Selected, "fill", "accent")):
        # Reserve a little breathing room between the icon and the list item's text.
        pixmap = QPixmap(56, 40)
        pixmap.fill(Qt.GlobalColor.transparent)
        with QPainter(pixmap) as painter:
            paint_symbol(painter, f"{name}-{variant}", QRectF(0, 0, 40, 40), palette[key])
        icon.addPixmap(pixmap, mode)
    return icon


class Symbol(QWidget):
    def __init__(self, name, size=20):
        super().__init__()
        self.name = name
        self.setFixedSize(size, size)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

    def paintEvent(self, event):
        with QPainter(self) as painter:
            paint_symbol(painter, self.name, self.rect(), self.palette().windowText().color().name())
