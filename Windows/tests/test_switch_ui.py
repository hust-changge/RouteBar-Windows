"""Use the actual change/release dialogs with isolated data and no network or policy changes."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory()
os.environ.update(ROUTEBAR_HOME=HOME.name, QT_QPA_PLATFORM="offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from PySide6.QtWidgets import QApplication, QWidget
from routebar_win import app_switch, switch_ui
from routebar_win.compat import lanes


class SwitchDialog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.win = QWidget()
        self.addCleanup(self.win.deleteLater)
        self.current = dict(port=17900, name="香港 → 固定出口", online=True)
        self.next = dict(port=17902, name="东京 → 固定出口", online=True)
        self.win.data = dict(routes=[self.current, self.next])
        self.win.background = self.background
        self.win.notice = Mock()
        self.win.refresh = Mock()
        self.win.busy = False
        self.target = dict(path=r"C:\Demo\chrome.exe", name="chrome", strict=True, port=17900, running=True)
        self.rules = app_switch.Review((r"C:\Demo\helper.exe",), b"review", True, True)
        self.enterContext(patch.object(app_switch, "preview", side_effect=lambda r: dict(r, fingerprint="pin")))

    def dialog(self, removing=False, selected=None):
        dlg = switch_ui.ActionDialog(self.win, self.target, self.rules, removing, selected)
        self.addCleanup(dlg.deleteLater)
        self.addCleanup(dlg.hide)
        dlg.show()
        self.app.processEvents()
        return dlg

    @staticmethod
    def background(task, finish):
        try:
            result = task()
        except lanes._Error as exc:
            finish(None, str(exc))
        else:
            finish(result, None)

    def test_switch_applies_only_selected_route_after_confirmation(self):
        other = dict(port=17904, name="新线路", online=True)
        self.win.new_chain = Mock(return_value=other)
        with patch.object(app_switch, "change", return_value="已换线") as change:
            dialog = self.dialog()
            self.assertTrue(dialog.ok.isEnabled())
            self.assertEqual(dialog.route["port"], 17902)
            dialog.add.click()
            self.win.new_chain.assert_called_once_with()
            change.assert_not_called()
            self.assertEqual(dialog.route["port"], 17904)
            dialog.ok.click()
            change.assert_called_once_with(self.target, dict(other, fingerprint="pin"), self.rules, launch=True)
            self.assertTrue(dialog.result())

    def test_unavailable_routes_never_selected(self):
        self.win.data["routes"] += [dict(port=17904, name="备用", relayCount=2)]
        self.next.update(online=False)
        dialog = self.dialog()
        self.assertFalse(dialog.ok.isEnabled())
        self.assertIsNone(dialog.route)
        self.assertTrue(dialog.add.isEnabled())

    def test_switch_keeps_selection_after_failure_and_allows_retry(self):
        with patch.object(app_switch, "change", side_effect=[lanes._Error("未核验"), "已换线"]) as change:
            dialog = self.dialog(selected=self.next)
            dialog.ok.click()
            self.assertTrue(dialog.isVisible())
            self.assertIn("未核验", dialog.message.text())
            dialog.ok.click()
            self.assertEqual(change.call_count, 2)
            self.assertTrue(dialog.result())

    def test_release_has_explicit_risk_and_reopen_is_separate(self):
        with patch.object(app_switch, "release", return_value="已解除") as release, \
                patch.object(app_switch, "reopen", return_value="已打开") as reopen:
            dialog = self.dialog(removing=True)
            self.assertTrue(dialog.keep.isChecked())
            self.assertIn("所有 Chrome", dialog.rule_note.text())
            self.assertIn("helper.exe", dialog.paths.toPlainText())
            self.assertTrue(dialog.cancel.isDefault())
            dialog.ok.click()
            release.assert_called_once_with(self.target, self.rules, keep=True)
            self.assertTrue(dialog.released)
            reopen.assert_not_called()
            dialog.ok.click()
            reopen.assert_called_once_with(self.target)

    def test_release_retry_after_partial_failure_does_not_reuse_stale_consent(self):
        with patch.object(app_switch, "release",
                          side_effect=[app_switch.CleanupPending("请重试"), "已解除"]) as release:
            dialog = self.dialog(removing=True)
            dialog.ok.click()
            self.assertTrue(dialog.isVisible())
            self.assertIn("重试清理", dialog.ok.text())
            self.assertTrue(dialog.paths.isHidden())
            dialog.ok.click()
            release.assert_called_with(self.target, app_switch.Review(), keep=True)
            self.assertTrue(dialog.released)


if __name__ == "__main__":
    unittest.main()
