"""Offline checks for the RouteBar MCP consent boundary."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from PySide6.QtCore import Qt, QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QPlainTextEdit, QPushButton
from routebar_win import mcp_confirm as consent


class Confirmation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(["MCP consent test"])

    def setUp(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, ROUTEBAR_HOME=home))

    def test_private_stdin_and_exit_code(self):
        self.enterContext(patch.object(sys, "frozen", False, create=True))
        with patch.object(subprocess, "run") as run:
            for code in (0, 1, -1, consent._ALLOWED):
                run.return_value.returncode = code
                self.assertEqual(consent.confirm("切换线路", "测试应用 18002"), code == consent._ALLOWED)
            argv = run.call_args.args[0]
            self.assertEqual(argv, [sys.executable, "-IB", str(Path(__file__).resolve().parents[1] / "run.py"),
                                    "--mcp-confirm"])
            options = run.call_args.kwargs
            self.assertEqual(json.loads(options["input"]), {"title": "切换线路", "details": "测试应用 18002"})
            self.assertEqual(options["creationflags"], subprocess.CREATE_NO_WINDOW)
            self.assertEqual(options["timeout"], 65)
            self.assertEqual(options["stdout"], subprocess.DEVNULL)
            self.assertEqual(options["stderr"], subprocess.DEVNULL)

    def test_frozen_uses_console_executable_and_fails_closed(self):
        self.enterContext(patch.object(sys, "frozen", True, create=True))
        self.enterContext(patch.object(sys, "executable", r"C:\Sample Dir\RouteBar.exe"))
        with patch.object(subprocess, "run", side_effect=[OSError(), subprocess.TimeoutExpired("tool", 65)]) as run:
            self.assertFalse(consent.confirm("A", "B"))
            self.assertFalse(consent.confirm("A", "B"))
            self.assertEqual(run.call_args.args[0], [r"C:\Sample Dir\RouteBarCLI.exe", "--mcp-confirm"])

    @staticmethod
    def _main(raw):
        with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw))):
            return consent.main()

    def test_invalid_payload_never_opens_dialog(self):
        with patch.object(consent, "_ask") as ask, patch.object(subprocess, "run") as run:
            for title, details in [("A\nB", "C"), ("A", "\u202eB"), ("A", " \n"), ("A", "x" * 4097),
                                   ("A", None), (123, "B"), ("A", "x\x00y")]:
                self.assertFalse(consent.confirm(title, details))
                raw = json.dumps(dict(title=title, details=details)).encode()
                self.assertNotEqual(self._main(raw), consent._ALLOWED)
            for raw in (b"", b"{}", b"\xfe", b"[]" + b" " * 30000,
                        b'{"title":"A","details":"B","approve":true}'):
                self.assertNotEqual(self._main(raw), consent._ALLOWED)
            run.assert_not_called()
            ask.assert_not_called()

    def _dialog(self, action):
        raw = json.dumps(dict(title="<b>切换线路</b>", details="<img src='x'>\n新入口 18002")).encode()
        observed = {}

        def inspect():
            dialog = self.app.activeModalWidget()
            title = dialog.findChild(QLabel, "title")
            cancel = dialog.findChild(QPushButton, "cancel")
            allow = dialog.findChild(QPushButton, "allow")
            observed.update(title=title.text(), plain=title.textFormat(), window=dialog.windowTitle(),
                            body=dialog.findChild(QPlainTextEdit).toPlainText(),
                            default=cancel.isDefault(), focus=dialog.focusWidget() is cancel, allow=allow.text())
            action(dialog, allow)

        QTimer.singleShot(0, inspect)
        result = self._main(raw)
        self.assertEqual(observed["title"], "<b>切换线路</b>")
        self.assertEqual(observed["plain"], Qt.TextFormat.PlainText)
        self.assertEqual(observed["body"], "<img src='x'>\n新入口 18002")
        self.assertTrue(observed["default"] and observed["focus"])
        self.assertIn("RouteBar MCP", observed["window"])
        self.assertEqual(observed["allow"], "仅本次允许")
        return result

    def test_allow_only_on_explicit_click(self):
        self.assertEqual(self._dialog(lambda dialog, allow: allow.click()), consent._ALLOWED)
        self.assertNotEqual(self._dialog(lambda dialog, allow: dialog.accept()), consent._ALLOWED)

    def test_return_escape_and_close_cancel(self):
        for key in (Qt.Key.Key_Return, Qt.Key.Key_Escape):
            self.assertNotEqual(self._dialog(lambda dialog, allow: QTest.keyClick(dialog, key)), consent._ALLOWED)
        self.assertNotEqual(self._dialog(lambda dialog, allow: dialog.close()), consent._ALLOWED)

    def test_timer_and_late_click_reject(self):
        for click in (False, True):
            with patch.object(consent.time, "monotonic", return_value=100.0) as clock:
                def expire(dialog, allow):
                    clock.return_value += 60
                    if click:
                        allow.click()

                self.assertNotEqual(self._dialog(expire), consent._ALLOWED)

    def test_gui_failure_cannot_approve(self):
        with patch.object(consent, "_ask", side_effect=RuntimeError("GUI unavailable")):
            self.assertNotEqual(self._main(b'{"title":"A","details":"B"}'), consent._ALLOWED)


if __name__ == "__main__":
    unittest.main()
