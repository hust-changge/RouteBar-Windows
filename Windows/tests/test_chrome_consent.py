"""Offscreen Chrome consent checks with all rule edits and launches mocked."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory(prefix="routebar-chrome-consent-")
os.environ["ROUTEBAR_HOME"] = HOME.name
os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from routebar_win import guard_ui


class ChromeConsent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def setUp(self):
        self.window = QWidget()
        self.addCleanup(self.window.deleteLater)
        self.window.busy = False
        self.window.data = {"force": {}}
        self.window.background = lambda fn, finish: finish(fn(), None)
        self.window.notice = Mock()
        self.window.render = Mock()
        self.window.refresh = Mock()
        self.app = dict(name="Browser", path=r"C:\Test\CHROME.EXE", strict=True, running=False,
                        guard=dict(state="off", managed=False))
        self.paths = [r"C:\Test\helper.exe"]
        self.enterContext(patch.object(guard_ui.codex, "required", return_value=set()))
        self.enterContext(patch.object(guard_ui.guard, "candidates", return_value=self.paths))
        self.enterContext(patch.object(guard_ui.guard, "recorded_helpers", return_value=self.paths))
        self.edit = self.enterContext(patch.object(guard_ui.guard, "change", return_value="ok"))
        self.launch = self.enterContext(patch.object(guard_ui.service, "perform"))

    def manage(self, decide):
        with patch.object(guard_ui.RuleDialog, "exec", decide):
            guard_ui.manage(self.window, self.app)
        self.launch.assert_not_called()

    def test_opt_in_and_mode_reset(self):
        dlg = guard_ui.RuleDialog(self.window, self.app, True, self.paths)
        self.assertIn("当前 Windows 用户", dlg.chrome_consent.text())
        for word in ("所有个人资料", "退出", "管理", "RouteBar", "系统代发 DNS"):
            self.assertIn(word, dlg.explanation.text())
        self.assertFalse(dlg.chrome_consent.isChecked())
        self.assertFalse(dlg.agree.isEnabled())
        self.assertTrue(dlg.cancel.isDefault())
        dlg.chrome_consent.click()
        self.assertTrue(dlg.agree.isEnabled())
        dlg.files.item(0).setCheckState(Qt.CheckState.Unchecked)
        self.assertTrue(dlg.chrome_consent.isChecked())
        dlg.exclusive.click()
        self.assertTrue(dlg.chrome_consent.isHidden())
        self.assertFalse(dlg.chrome_consent.isChecked())
        self.assertNotIn("固定代理", dlg.explanation.text())
        self.assertTrue(dlg.agree.isEnabled())
        dlg.exclusive.click()
        self.assertFalse(dlg.chrome_consent.isHidden())
        self.assertFalse(dlg.chrome_consent.isChecked())
        self.assertFalse(dlg.agree.isEnabled())

    def test_cancel_and_unchecked_accept_never_edit(self):
        def cancel(dialog):
            dialog.chrome_consent.click()
            return False

        self.manage(cancel)
        self.manage(lambda dialog: True)
        self.edit.assert_not_called()

    def test_only_checked_chrome_exclusive_forwards_consent(self):
        def agree(dialog):
            dialog.chrome_consent.click()
            return True

        self.manage(agree)
        self.edit.assert_called_once_with(self.app, True, helpers=self.paths, reviewed=self.paths,
                                          exclusive_mode=True, chrome_consent=True)
        self.edit.reset_mock()

        def basic(dialog):
            dialog.chrome_consent.click()
            dialog.exclusive.click()
            return True

        self.manage(basic)
        self.edit.assert_called_once_with(self.app, True, helpers=self.paths, reviewed=self.paths,
                                          exclusive_mode=False)

    def test_regular_and_non_chrome_bindings_have_no_policy_consent(self):
        def accept(dialog):
            self.assertIsNone(dialog.chrome_consent)
            return True

        for path, strict in ((r"C:\Test\chrome.exe", False), (r"C:\Test\chrome.exe\app.exe", True),
                             (r"C:\Test\chromedriver.exe", True)):
            with self.subTest(path=path):
                self.app.update(path=path, name="Google Chrome", strict=strict)
                self.manage(accept)
                self.edit.assert_called_once_with(self.app, True, helpers=self.paths, reviewed=self.paths,
                                                  exclusive_mode=strict)
                self.edit.reset_mock()

    def test_removal_explains_only_recorded_policy_and_never_opts_in(self):
        for managed_policy in (True, False):
            self.app["guard"].update(managed=True, state="issue", exclusive=True, chromePolicy=managed_policy)

            def remove(dialog):
                self.assertIsNone(dialog.chrome_consent)
                note = " ".join(item.text() for item in dialog.findChildren(QLabel))
                self.assertEqual("当前 Windows 用户" in note, managed_policy)
                self.assertEqual("写入的值一致" in note, managed_policy)
                return True

            self.manage(remove)
            self.edit.assert_called_once_with(self.app, False, helpers=self.paths)
            self.edit.reset_mock()


if __name__ == "__main__":
    unittest.main()
