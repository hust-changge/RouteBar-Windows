"""Local subscription prompt. Only its success bit crosses the MCP boundary."""
from pathlib import Path
import subprocess
import sys

_IMPORTED = 73  # Neither a normal cancel nor a generic CLI failure.
_IDLE_MS = 100_000


def run_dialog() -> bool:
    """Run outside the stdio server, without accepting data from the model."""
    if getattr(sys, "frozen", False):
        command = [str(Path(sys.executable).with_name("RouteBarCLI.exe"))]
    else:
        command = [sys.executable, "-IB", str(Path(__file__).resolve().parents[1] / "run.py")]
    try:
        # The dialog owns its idle timer. Killing a busy child could interrupt
        # an encrypted subscription write. Never pass either MCP pipe through.
        child = subprocess.run([*command, "--mcp-import"], creationflags=subprocess.CREATE_NO_WINDOW,
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        return child.returncode == _IMPORTED
    except OSError:
        return False


def _prompt() -> bool:
    from PySide6.QtCore import QEvent, Qt, QTimer
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication, QDialog, QWidget

    from . import ui
    from .feed_ui import SubscriptionDialog
    from .widgets import label

    app = QApplication.instance()
    if app is None:
        # Native Windows file pickers suspend Qt timers while open.
        QApplication.setAttribute(Qt.ApplicationAttribute.AA_DontUseNativeDialogs)
        app = QApplication(sys.argv[:1])
        app.setApplicationName("RouteBar")
        app.setWindowIcon(QIcon(str(ui.icon_path())))
        app.setStyle("Fusion")
        dark = app.styleHints().colorScheme() == Qt.ColorScheme.Dark
        app.setStyleSheet(ui.stylesheet(ui.DARK if dark else ui.LIGHT))

    class Host(QWidget):
        # Reuse the GUI's queued completion handler, never its main window,
        # background refresh, tray, single-instance channel or proxy lifecycle.
        background = ui.Window.background

        def __init__(self):
            super().__init__()
            self.pending = set()
            self.imported = False
            self.dialog = SubscriptionDialog(self)
            self.dialog.setWindowTitle("RouteBar · Codex 请求导入")
            self.dialog.box.insertWidget(0, label(
                "Codex 只会得知导入是否成功。请在本窗口输入内容，确认后才会访问 HTTPS 订阅。"
                "100 秒未操作将自动关闭。"))
            self.timer = QTimer(self, singleShot=True)
            self.timer.timeout.connect(self.expire)

        def notice(self, _message):
            # Dialog.submit calls this only after service.perform succeeds.
            self.imported = True

        def refresh(self):
            pass

        def eventFilter(self, obj, event):
            if event.type() in (QEvent.Type.KeyPress, QEvent.Type.MouseButtonPress,
                                QEvent.Type.InputMethod, QEvent.Type.Wheel, QEvent.Type.TouchBegin):
                self.timer.start(_IDLE_MS)
            return False

        def expire(self):
            if self.dialog.busy:
                self.timer.start(250)
                return
            for picker in self.dialog.findChildren(QDialog):
                if picker.isVisible():
                    picker.reject()
            self.dialog.reject()

    host = Host()
    app.installEventFilter(host)
    host.timer.start(_IDLE_MS)
    try:
        return host.dialog.exec() == QDialog.DialogCode.Accepted and host.imported
    finally:
        app.removeEventFilter(host)
        host.timer.stop()
        host.deleteLater()


def main() -> int:
    """Entry point for the one-shot RouteBarCLI --mcp-import child."""
    try:
        return _IMPORTED if _prompt() else 0
    except Exception:
        return 1
