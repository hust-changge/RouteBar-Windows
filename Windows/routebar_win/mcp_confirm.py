"""One local consent dialog per MCP write. Only an explicit click can approve."""
import json
import math
from pathlib import Path
import subprocess
import sys
import time
import unicodedata

# An unexpected successful process exit (zero) must not grant consent.
_ALLOWED = 73
_SECONDS = 60
_MAX_BYTES = 24 * 1024


def _valid(title, details):
    for text, limit in ((title, 96), (details, 4096)):
        if not isinstance(text, str) or not text.strip() or len(text) > limit:
            return False
        if any(unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
               for c in text if c != "\n"):
            return False
    return "\n" not in title


def confirm(title: str, details: str) -> bool:
    """Run the dialog outside the stdio server. Never put request data in argv."""
    try:
        if not _valid(title, details):
            return False
        data = json.dumps({"title": title, "details": details}, ensure_ascii=False).encode("utf-8")
        if getattr(sys, "frozen", False):
            command = [str(Path(sys.executable).with_name("RouteBarCLI.exe"))]
        else:
            command = [sys.executable, "-IB", str(Path(__file__).resolve().parents[1] / "run.py")]
        child = subprocess.run(
            [*command, "--mcp-confirm"], input=data, timeout=_SECONDS + 5,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        return child.returncode == _ALLOWED
    except Exception:
        return False


def _ask(title, details):
    from PySide6.QtCore import Qt, QTimer
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import (QApplication, QDialog, QHBoxLayout, QLabel,
                                   QPlainTextEdit, QPushButton, QVBoxLayout)
    from .appearance import DARK, LIGHT, icon_path, stylesheet

    _app = QApplication.instance() or QApplication(["RouteBar MCP"])  # Retain until exec returns.
    dialog = QDialog()
    dialog.setWindowIcon(QIcon(str(icon_path())))
    dialog.setWindowTitle("RouteBar MCP · 操作确认")
    dialog.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint)
    dialog.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint, False)
    dark = _app.styleHints().colorScheme() == Qt.ColorScheme.Dark
    dialog.setStyleSheet(stylesheet(DARK if dark else LIGHT) + """
        QLabel#brand { font-size: 14px; }
        QLabel#title { font-size: 20px; }
        QPlainTextEdit { padding: 10px; }
        QPushButton { padding: 8px 16px; }
        QPushButton:default { border-width: 2px; }
    """)
    layout = QVBoxLayout(dialog)
    layout.setContentsMargins(24, 22, 24, 22)
    layout.setSpacing(12)

    def label(text, name):
        item = QLabel(objectName=name)
        item.setTextFormat(Qt.TextFormat.PlainText)
        item.setText(text)
        item.setWordWrap(True)
        return item

    layout.addWidget(label("RouteBar MCP   /   本机操作确认", "brand"))
    layout.addWidget(label(title, "title"))
    body = QPlainTextEdit()
    body.setReadOnly(True)
    body.setPlainText(details)
    body.setTabChangesFocus(True)
    layout.addWidget(body, 1)
    layout.addWidget(label("请核对以上变更。如果这不是你刚刚发起的请求，请取消。", "hint"))

    buttons = QHBoxLayout()
    countdown = label("", "time")
    buttons.addWidget(countdown, 1)
    cancel = QPushButton("取消", objectName="cancel")
    cancel.clicked.connect(dialog.reject)
    cancel.setDefault(True)
    buttons.addWidget(cancel)
    allow = QPushButton("仅本次允许", objectName="allow")
    allow.setAutoDefault(False)
    buttons.addWidget(allow)
    layout.addLayout(buttons)
    cancel.setFocus()
    dialog.resize(510, 355)

    deadline = time.monotonic() + _SECONDS
    approved = False

    def tick():
        remaining = math.ceil(deadline - time.monotonic())
        if remaining <= 0:
            dialog.reject()
        else:
            countdown.setText(f"{remaining} 秒后自动取消")

    # Timers can be delayed by a stalled event loop. Check again on click.
    def approve():
        nonlocal approved
        if time.monotonic() < deadline:
            approved = True
            dialog.accept()
        else:
            dialog.reject()

    allow.clicked.connect(approve)
    timer = QTimer(dialog)
    timer.timeout.connect(tick)
    timer.start(250)
    tick()
    return dialog.exec() == QDialog.DialogCode.Accepted and approved


def main() -> int:
    """Private child entry point. No output or persistent decision history."""
    try:
        data = sys.stdin.buffer.read(_MAX_BYTES + 1)
        if len(data) > _MAX_BYTES:
            return 1
        request = json.loads(data.decode("utf-8"))
        if not isinstance(request, dict) or set(request) != {"title", "details"}:
            return 1
        title, details = request["title"], request["details"]
        if _valid(title, details) and _ask(title, details):
            return _ALLOWED
    except Exception:
        pass
    return 1
