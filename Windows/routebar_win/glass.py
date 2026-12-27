"""Glass over the app's own artwork. No desktop capture or native window hooks."""
from functools import lru_cache
from pathlib import Path
import sys

from PySide6.QtCore import QEasingCurve, QEvent, QPoint, QPointF, QRectF, Qt, QVariantAnimation
from PySide6.QtGui import QColor, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap, QRadialGradient
from PySide6.QtWidgets import QApplication, QFrame, QListWidget, QWidget

from .appearance import DARK, LIGHT


def motion_enabled():
    hints = QApplication.styleHints()
    return (hints.accessibility().motionPreference() != Qt.MotionPreference.ReducedMotion
            and QApplication.isEffectEnabled(Qt.UIEffect.UI_AnimateCombo))


def transparency_enabled():
    hints = QApplication.styleHints()
    if hints.accessibility().contrastPreference() == Qt.ContrastPreference.HighContrast:
        return False
    if sys.platform == "win32":
        import winreg
        try:
            key = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as settings:
                return bool(winreg.QueryValueEx(settings, "EnableTransparency")[0])
        except OSError:
            pass
    return True


@lru_cache(maxsize=2)
def _artwork(dark):
    """Cache the sharp layer and a low-pass version for each colour scheme."""
    name = "glass-dark.jpg" if dark else "glass-light.jpg"
    image = QPixmap(str(Path(__file__).with_name(name)))
    if image.isNull():
        return image, image
    smooth = Qt.TransformationMode.SmoothTransformation
    frost = image.scaledToWidth(40, smooth).scaledToWidth(160, smooth).scaledToWidth(48, smooth)
    return image, frost


def _dark(widget):
    return widget.palette().windowText().color().lightness() > 150


def _sample(painter, window, image, rect, origin, zoom=1.0):
    """Map a panel to a fixed spot on the wallpaper, even inside a scroll area."""
    scale = max(window.width() / image.width(), window.height() / image.height())
    offset = QPointF(window.width(), window.height()) * .5
    center = (rect.center() + origin - offset) / scale + QPointF(image.width(), image.height()) * .5
    source = QRectF(0, 0, rect.width() / scale / zoom, rect.height() / scale / zoom)
    source.moveCenter(center)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
    painter.drawPixmap(rect, image, source)


def _shadows(parent, painter, dirty):
    # Draw beneath the widgets so the text and controls never go through a blur effect.
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    for panel in parent.findChildren(GlassPanel, options=Qt.FindChildOption.FindDirectChildrenOnly):
        if not panel.isVisible() or panel.objectName() == "segments":
            continue
        bounds = QRectF(panel.geometry()).translated(0, 4)
        if not bounds.adjusted(-12, -12, 12, 12).intersects(dirty):
            continue
        for spread in range(1, 13):
            alpha = 3 if spread <= 3 else 2 if spread <= 7 else 1
            painter.setPen(QPen(QColor(13, 29, 56, alpha), spread * 2))
            painter.drawRoundedRect(bounds, panel.radius, panel.radius)


def paint_background(window, event, *, dialog=False):
    if not window.glass_enabled:
        return
    dark = _dark(window)
    clear, frosted = _artwork(dark)
    image = frosted if dialog else clear
    if image.isNull():
        return
    with QPainter(window) as painter:
        _sample(painter, window, image, QRectF(window.rect()), QPointF())
        if dialog:
            painter.fillRect(window.rect(), QColor(22, 24, 29, 178) if dark else QColor(249, 251, 255, 160))
        else:
            _shadows(window, painter, QRectF(event.rect()))


def _gradient(rect, stops):
    gradient = QLinearGradient(rect.topLeft(), rect.bottomRight())
    for pos, color in stops:
        gradient.setColorAt(pos, color)
    return gradient


def paint_rim(painter, rect, radius, dark):
    """Bright grazing reflections on opposite edges of the curved surface."""
    peak, low = (117, 28) if dark else (255, 84)
    edge = _gradient(rect, [(pos, QColor(255, 255, 255, alpha)) for pos, alpha in
                            ((0, peak), (.27, low), (.64, low), (.95, peak), (1, low))])
    painter.setPen(QPen(edge, 1.4))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawRoundedRect(rect, radius, radius)


class GlassPage(QWidget):
    def paintEvent(self, event):
        if self.window().glass_enabled:
            with QPainter(self) as painter:
                _shadows(self, painter, QRectF(event.rect()))


class GlassPanel(QFrame):
    """Frosted interior with a thin refracting lip and pointer-tracking glint."""
    def __init__(self, role):
        super().__init__(objectName=role)
        self.radius = {"sidebar": 26, "segments": 18, "card": 20}[role]
        self._light = None
        self.setAttribute(Qt.WidgetAttribute.WA_Hover)

    def event(self, event):
        if (event.type() == QEvent.Type.HoverMove and getattr(self.window(), "glass_enabled", False)
                and motion_enabled()):
            pos = event.position()
            if self._light is None or (pos - self._light).manhattanLength() > 6:
                if self._light is not None:
                    self.update(self._light_area())
                self._light = pos
                self.update(self._light_area())
        elif event.type() == QEvent.Type.HoverLeave:
            self._light = None
            self.update()
        return super().event(event)

    def _light_area(self):
        return QRectF(self._light.x() - 176, self._light.y() - 176, 352, 352).toAlignedRect()

    def paintEvent(self, event):
        window = self.window()
        dark = _dark(self)
        role = self.objectName()
        bounds = QRectF(self.rect()).adjusted(.75, .75, -.75, -.75)
        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            if not getattr(window, "glass_enabled", False) or _artwork(dark)[0].isNull():
                colors = DARK if dark else LIGHT
                painter.setPen(QColor(colors["line"]))
                painter.setBrush(QColor(colors["side" if role == "sidebar" else role]))
                painter.drawRoundedRect(bounds, self.radius, self.radius)
                return
            sharp, frost = _artwork(dark)
            origin = QPointF(self.mapTo(window, QPoint()))
            path = QPainterPath()
            path.addRoundedRect(bounds, self.radius, self.radius)
            painter.save()
            painter.setClipPath(path)
            # The outside samples a narrower area than the interior, bending the
            # underlying wave along the edges while keeping text perfectly sharp.
            _sample(painter, window, sharp, bounds, origin, 1.08)
            inset = QPainterPath()
            inset.addRoundedRect(bounds.adjusted(2, 2, -2, -2), self.radius - 2, self.radius - 2)
            painter.save()
            painter.setClipPath(inset)
            _sample(painter, window, frost, bounds, origin, 1.025)
            painter.restore()
            if role == "segments":
                painter.fillPath(path, QColor(0, 0, 0, 46) if dark else QColor(73, 93, 119, 30))
            else:
                alpha = 92 if role == "sidebar" else 121
                tint = (35, 40, 49) if dark else (255, 255, 255)
                painter.fillPath(path, _gradient(bounds, [
                    (0, QColor(*tint, alpha + 37)), (.55, QColor(*tint, alpha - 24)),
                    (1, QColor(*tint, alpha + 14))]))
                if dark:
                    painter.fillPath(path, _gradient(bounds, [
                        (0, QColor(255, 255, 255, 19)), (.56, QColor(255, 255, 255, 0))]))
            if self._light is not None:
                light = QRadialGradient(self._light, 175)
                light.setColorAt(0, QColor(255, 255, 255, 11 if dark else 52))
                light.setColorAt(1, QColor(255, 255, 255, 0))
                painter.fillPath(path, light)
            painter.restore()
            paint_rim(painter, bounds, self.radius, dark)


class GlassNavigation(QListWidget):
    """Keep the native list's focus and keyboard handling beneath the moving selection."""
    def __init__(self):
        super().__init__(objectName="nav")
        self._slide = QVariantAnimation(self, duration=225)
        self._slide.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._slide.valueChanged.connect(lambda _: self.viewport().update())
        self.currentItemChanged.connect(self._move)

    def _move(self, item, previous):
        if not previous or not item or not self.isVisible() or not motion_enabled():
            return
        start = (self._slide.currentValue() if self._slide.state() == QVariantAnimation.State.Running
                 else self.visualItemRect(previous).top())
        self._slide.stop()
        self._slide.setStartValue(float(start))
        self._slide.setEndValue(float(self.visualItemRect(item).top()))
        self._slide.start()

    def paintEvent(self, event):
        if self.currentItem():
            rect = QRectF(self.visualItemRect(self.currentItem()))
            if self._slide.state() == QVariantAnimation.State.Running:
                rect.moveTop(self._slide.currentValue())
            rect.adjust(1, 2, -1, -2)
            dark = _dark(self)
            with QPainter(self.viewport()) as painter:
                painter.setRenderHint(QPainter.RenderHint.Antialiasing)
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(_gradient(rect, [(0, QColor(255, 255, 255, 56 if dark else 210)),
                                                  (1, QColor(255, 255, 255, 30 if dark else 152))]))
                painter.drawRoundedRect(rect, 20, 20)
                paint_rim(painter, rect, 20, dark)
        super().paintEvent(event)
