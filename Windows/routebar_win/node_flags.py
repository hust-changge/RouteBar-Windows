"""Local, DPI-aware flag icons for the node delegates. No emoji fonts required."""
from functools import lru_cache
from pathlib import Path

from PySide6.QtCore import QLineF, QRectF, Qt
from PySide6.QtGui import QColor, QImage, QPainter, QPainterPath, QPen, QPixmap, QPixmapCache


@lru_cache(maxsize=1)
def _sheet():
    image = QImage(str(Path(__file__).with_suffix(".png")))
    codes = image.text("codes").split()
    return image, {code: index for index, code in enumerate(codes)}


def flag_pixmap(code: str, width: int, dpr: float = 1.0) -> QPixmap:
    """Draw a 3:2 icon on the GUI thread, using a globe for unknown locations."""
    image, positions = _sheet()
    index = positions.get(code.upper())
    key = f"routebar.flag.{index}.{width}.{dpr}"
    cached = QPixmapCache.find(key)
    if cached is not None:
        return cached
    w = max(1, round(width * dpr))
    h = max(1, round(width * dpr * 2 / 3))
    icon = QPixmap(w, h)
    icon.fill(Qt.GlobalColor.transparent)
    with QPainter(icon) as painter:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if index is None:
            painter.setPen(QPen(QColor("#8694a6"), max(1, h / 14)))
            radius = h * .43
            cx, cy = w / 2, h / 2
            for rx in (radius, radius * .44):
                painter.drawEllipse(QRectF(cx - rx, cy - radius, rx * 2, radius * 2))
            painter.drawLine(QLineF(cx - radius, cy, cx + radius, cy))
        else:
            # Copy a single tile before downsampling to avoid adjacent flag colors.
            row, col = divmod(index, 16)
            tile = image.copy(col * 96, row * 64, 96, 64)
            shape = QPainterPath()
            shape.addRoundedRect(QRectF(0, 0, w, h), h / 6, h / 6)
            painter.setClipPath(shape)
            painter.drawImage(0, 0, tile.scaled(icon.size(), Qt.AspectRatioMode.IgnoreAspectRatio,
                                                Qt.TransformationMode.SmoothTransformation))
            painter.setPen(QPen(QColor(30, 45, 65, 34), 1.6 * dpr))
            painter.drawPath(shape)
    icon.setDevicePixelRatio(dpr)
    QPixmapCache.insert(key, icon)
    return icon
