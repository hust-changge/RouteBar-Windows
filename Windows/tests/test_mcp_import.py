"""Exercise the one-shot MCP import UI with synthetic data and no network."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

home = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = home.name
os.environ["QT_QPA_PLATFORM"] = "offscreen"
WINDOWS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WINDOWS))

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication

from routebar_win import mcp_import, service, ui
from routebar_win.feed_ui import SubscriptionDialog

URL = "https://example.invalid/feed?token=test-only"
NODE = "trojan://test-only@example.invalid:443#Test"


class ImportPrompt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def play(self, source, confirm=False, fail=False, action=None):
        events, errors = [], []
        timer = QTimer()

        def step():
            dialog = self.app.activeModalWidget()
            if not isinstance(dialog, SubscriptionDialog) or dialog.busy:
                return
            try:
                if not events:
                    events.append("preview")
                    dialog.name.setText("Test")
                    dialog.preview(source)
                elif events == ["preview"]:
                    events.append("ready")
                    perform.assert_not_called()
                    self.assertNotIn("test-only", dialog.result.text())
                    if confirm:
                        self.assertTrue(dialog.ok.isEnabled())
                        dialog.ok.click()
                        self.assertTrue(dialog.busy)
                        dialog.window_.expire()  # Never close in the middle of a write.
                        self.assertTrue(dialog.isVisible())
                    else:
                        if source.startswith("http://"):
                            self.assertFalse(dialog.ok.isEnabled())
                        dialog.cancel.click()
                else:
                    self.assertTrue(fail)
                    self.assertTrue(dialog.message.text())
                    dialog.cancel.click()
            except Exception as exc:
                errors.append(exc)
                dialog.reject()

        timer.timeout.connect(step)
        timer.start(10)
        with (patch.object(mcp_import, "_IDLE_MS", 2000),
              patch.object(ui.Window, "__init__", side_effect=AssertionError),
              patch.object(service.subscriptions, "_fetch") as fetch,
              patch.object(service.subscriptions, "refresh") as refresh,
              patch.object(service, "perform", return_value="ok") as perform):
            if fail:
                perform.side_effect = RuntimeError(URL)
            elif action is not None:
                perform.side_effect = action
            code = mcp_import.main()
            timer.stop()
            if errors:
                raise errors[0]
            self.assertEqual(events, ["preview", "ready"])
            fetch.assert_not_called()
            refresh.assert_not_called()
            if confirm:
                payload = {"url": URL} if source == URL else {"text": NODE}
                perform.assert_called_once_with("subscribe", name="Test", **payload)
            else:
                perform.assert_not_called()
            return code

    def test_preview_and_cancel_do_not_write_or_fetch(self):
        self.assertEqual(self.play(URL), 0)
        self.assertEqual(self.play(URL.replace("https:", "http:")), 0)

    def test_only_successful_explicit_import_reports_success(self):
        for source in (URL, NODE):
            self.assertEqual(self.play(source, confirm=True), mcp_import._IMPORTED)
        self.assertEqual(self.play(URL, confirm=True, fail=True), 0)

    def test_real_static_import_stores_only_sealed_nodes_in_temporary_profile(self):
        with (tempfile.TemporaryDirectory() as tmp,
              patch.object(service.compat, "DATA", Path(tmp)),
              patch.object(service.lanes, "ROOT", Path(tmp) / "Lanes"),
              patch.object(service.subscriptions, "ROOT", Path(tmp) / "Subscriptions")):
            code = self.play(NODE, confirm=True, action=service.perform)
            self.assertEqual(code, mcp_import._IMPORTED)
            feed, = service.subscriptions.catalog()
            self.assertFalse(feed["refreshable"])
            self.assertEqual(feed["nodes"][0]["kind"], "trojan")
            for record in service.subscriptions.ROOT.iterdir():
                self.assertNotIn(b"test-only", record.read_bytes())

    def test_standalone_prompt_times_out_and_does_not_initialize_profile(self):
        script = ("import sys; sys.path.insert(0,sys.argv[1]); "
                  "from routebar_win import mcp_import as m; m._IDLE_MS=60; sys.exit(m.main())")
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run([sys.executable, "-IB", "-c", script, str(WINDOWS)],
                                    env={**os.environ, "ROUTEBAR_HOME": tmp},
                                    capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_worker_uses_only_local_stdio_isolated_command_and_success_code(self):
        with patch.object(subprocess, "run") as run:
            for frozen in (False, True):
                with patch.object(sys, "frozen", frozen, create=True):
                    for code in (0, 1, 2, mcp_import._IMPORTED):
                        run.return_value.returncode = code
                        self.assertIs(mcp_import.run_dialog(), code == mcp_import._IMPORTED)
                    argv, = run.call_args.args
                    expected = ([str(Path(sys.executable).with_name("RouteBarCLI.exe"))] if frozen
                                else [sys.executable, "-IB", str(WINDOWS / "run.py")])
                    self.assertEqual(argv, [*expected, "--mcp-import"])
                    for stream in ("stdin", "stdout", "stderr"):
                        self.assertEqual(run.call_args.kwargs[stream], subprocess.DEVNULL)
                    self.assertEqual(run.call_args.kwargs["creationflags"], subprocess.CREATE_NO_WINDOW)
            run.side_effect = OSError("test-only")
            self.assertIs(mcp_import.run_dialog(), False)
        with self.assertRaises(TypeError):
            mcp_import.run_dialog(URL)


if __name__ == "__main__":
    unittest.main()
