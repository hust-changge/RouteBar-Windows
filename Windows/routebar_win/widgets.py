"""Small shared controls for RouteBar windows and forms."""
from html import escape
import time

from PySide6.QtCore import QPointF, QSize, Qt
from PySide6.QtGui import QPainter, QPen
from PySide6.QtWidgets import (QComboBox, QDialog, QDialogButtonBox, QFormLayout, QFrame, QHBoxLayout,
                               QLabel, QPushButton, QVBoxLayout, QWidget)
from . import service
from .glass import GlassPanel, paint_background, transparency_enabled


class ChoiceBox(QComboBox):
    """A theme-aware chevron for compact selectors with a flat drop-down area."""
    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        color = self.palette().buttonText().color()
        color.setAlpha(166 if self.isEnabled() else 90)
        painter.setPen(QPen(color, 1.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        x = 13 if self.isRightToLeft() else self.width() - 13
        y = self.height() / 2
        painter.drawPolyline([QPointF(x - 4, y - 2), QPointF(x, y + 2), QPointF(x + 4, y - 2)])


def label(text, kind="", wrap=True):
    item = QLabel(text)
    item.setTextFormat(Qt.TextFormat.PlainText)  # names come from providers and users
    item.setObjectName(kind)
    item.setWordWrap(wrap)
    return item


class ElidedLabel(QLabel):
    """Let long, unbroken names shrink without pushing buttons out of view."""
    def __init__(self, text, kind="", detail=""):
        super().__init__(objectName=kind)
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setText(text)
        self.setToolTip("<qt>" + escape(text) + ("<br>" + escape(detail) if detail else "") + "</qt>")

    def minimumSizeHint(self):
        return QSize(1, self.sizeHint().height())

    def paintEvent(self, event):
        bounds = self.contentsRect()
        shown = self.fontMetrics().elidedText(self.text(), Qt.TextElideMode.ElideMiddle, bounds.width())
        with QPainter(self) as painter:
            painter.setPen(self.palette().windowText().color())
            painter.drawText(bounds, self.alignment(), shown)


def button(text, action, primary=False, enabled=True):
    item = QPushButton(text)
    item.setCursor(Qt.CursorShape.PointingHandCursor)
    if primary:
        item.setObjectName("primary")
    item.setEnabled(enabled)
    item.clicked.connect(lambda *_: action())
    return item


def row(*items):
    layout = QHBoxLayout()
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(8)
    for item in items:
        if item is None:
            layout.addStretch(1)
        elif isinstance(item, (QVBoxLayout, QHBoxLayout)):
            layout.addLayout(item, 1)
        else:
            layout.addWidget(item)
    return layout


def column(*items):
    layout = QVBoxLayout()
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(4)
    for item in items:
        layout.addWidget(item)
    return layout


def card(*rows):
    frame = GlassPanel("card")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(16, 16, 16, 16)
    layout.setSpacing(12)
    for item in rows:
        layout.addWidget(item) if isinstance(item, QWidget) else layout.addLayout(item)
    return frame


def divider():
    line = QFrame(objectName="divider")
    line.setFixedHeight(1)
    return line


def segmented_control(*controls):
    frame = GlassPanel("segments")
    layout = QHBoxLayout(frame)
    layout.setContentsMargins(3, 3, 3, 3)
    layout.setSpacing(2)
    for control in controls:
        control.setObjectName("tab")
        control.setCursor(Qt.CursorShape.PointingHandCursor)
        layout.addWidget(control, 1)
    return frame


def ago(stamp):
    if not stamp:
        return "尚未核验"
    seconds = max(0, int(time.time() - stamp))
    return f"{seconds} 秒前核验" if seconds < 60 else f"{seconds // 60} 分钟前核验"


class Dialog(QDialog):
    """A form that stays open until the operation really succeeded."""

    def __init__(self, window, title, note, accept):
        super().__init__(window)
        self.glass_enabled = transparency_enabled()
        self.window_ = window
        self.setWindowTitle(title)
        self.setMinimumWidth(500)
        self.box = QVBoxLayout(self)
        self.box.setContentsMargins(22, 20, 22, 18)
        self.box.setSpacing(12)
        if note:
            self.box.addWidget(label(note, "dim"))
        self.form = QFormLayout()
        self.form.setSpacing(9)
        self.form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        self.box.addLayout(self.form)
        self.message = label("", "bad")
        self.buttons = QDialogButtonBox()
        self.ok = self.buttons.addButton(accept, QDialogButtonBox.ButtonRole.AcceptRole)
        self.ok.setObjectName("primary")
        self.cancel = self.buttons.addButton("取消", QDialogButtonBox.ButtonRole.RejectRole)
        self.buttons.accepted.connect(self.submit)
        self.buttons.rejected.connect(self.reject)
        self.box.addWidget(self.message)
        self.box.addWidget(self.buttons)
        self.busy = False

    def paintEvent(self, event):
        paint_background(self, event, dialog=True)

    def submit(self):
        if self.busy:
            return
        request = self.request()
        if not request:
            return
        self.busy = True
        self.setEnabled(False)
        self.message.setText("正在处理，请稍候…")
        action, params = request

        def finish(value, error):
            self.busy = False
            self.setEnabled(True)
            if error:
                self.message.setText(error)
            else:
                self.accept()
                self.window_.notice(value)
            self.window_.refresh()
        self.window_.background(lambda: service.perform(action, **params), finish)

    def reject(self):
        if not self.busy:
            super().reject()

    def exec(self):
        try:
            return super().exec()
        finally:
            # Do not retain closed dialogs containing subscription or proxy data.
            self.deleteLater()
