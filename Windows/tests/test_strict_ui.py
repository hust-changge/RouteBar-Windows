"""Run real Qt controls offscreen with no firewall operations or process launches."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory(prefix="routebar-strict-ui-")
os.environ["ROUTEBAR_HOME"] = HOME.name
os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import QTimer, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QPushButton, QVBoxLayout, QWidget

from routebar_win import app_health, guard_ui
from routebar_win.app_ui import AppsPage
from routebar_win.overview import Overview


class Window(QWidget, Overview, AppsPage):
    def head(self, layout, title, subtitle, action):
        layout.addWidget(action)


class StrictUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def setUp(self):
        self.w = Window()
        self.addCleanup(self.w.deleteLater)
        self.w.run = Mock()
        self.w.busy = False
        self.w.app_icons = {}
        self.route = dict(port=18080, chain="Demo", online=True, name="Test", ip="192.0.*.*")
        self.guard = dict(state="off", managed=False, message="未启用")
        self.app = dict(id="test", name="Demo", path=r"C:\Demo\Main.exe", forced=True, strict=True,
                        port=18080, guard=self.guard, running=False, warning="")
        self.w.data = dict(routes=[self.route], apps=[self.app], force={})
        self.edit = self.enterContext(patch.object(guard_ui.guard, "change"))

    def cover(self):
        state = app_health.inspect(self.app, self.route, {})
        self.card = self.w._cover(self.app, self.route, state, False)
        return {item.text(): item for item in self.card.findChildren(QPushButton)}

    def advanced(self):
        self.advanced_page = QWidget()
        self.w.apps_page(QVBoxLayout(self.advanced_page))
        return {item.text(): item for item in self.advanced_page.findChildren(QPushButton)}

    def test_protected_card_can_open_switch_or_release_without_removing_rules(self):
        self.guard.update(state="on", exclusive=True, managed=True)
        self.app["running"] = True
        self.w.timings = {self.route["port"]: "62 ms"}
        controls = self.cover()
        self.assertTrue(any("链路延迟 62 ms" in item.text() for item in self.card.findChildren(QLabel)))
        with patch.object(self.w, "switch_app") as change, patch.object(self.w, "release_app") as release:
            controls["更换线路"].click()
            change.assert_called_once_with(self.app)
            item = next(a for a in controls["更多"].menu().actions() if a.text() == "解除应用代理…")
            self.assertTrue(item.isEnabled())
            item.trigger()
            release.assert_called_once_with(self.app)
        self.w.run.assert_not_called()
        self.edit.assert_not_called()
        state = app_health.inspect(self.app, self.route, {})
        locked = self.w._cover(self.app, self.route, state, True)
        buttons = {b.text(): b for b in locked.findChildren(QPushButton)}
        self.assertFalse(buttons["更换线路"].isEnabled())
        self.assertFalse(next(a for a in buttons["更多"].menu().actions() if a.text() == "解除应用代理…").isEnabled())

    def test_pending_and_issue_never_offer_an_unprotected_launch(self):
        controls = self.cover()
        self.assertNotIn("打开", controls)
        with patch.object(guard_ui, "manage") as manage:
            controls["启用并打开…"].click()
            manage.assert_called_once_with(self.w, self.app, launch=True)
        with patch.object(self.w, "add_app") as add:
            advanced = self.advanced()
            advanced["添加应用…"].click()
            add.assert_called_once_with()
        self.assertFalse(advanced["从 RouteBar 启动"].isEnabled())
        self.guard.update(state="issue", managed=True)
        self.assertNotIn("打开", self.cover())
        self.assertFalse(self.advanced()["从 RouteBar 启动"].isEnabled())
        self.w.run.assert_not_called()
        self.edit.assert_not_called()

    def test_both_launch_buttons_pin_mode_and_route_and_show_dns_and_helpers(self):
        self.guard.update(state="on", managed=True, helpers=[r"C:\Demo\Helper.exe"],
                          uncovered=[r"C:\Demo\Update.exe"])
        self.app.update(dnsState="applied")
        self.cover()["打开"].click()
        self.advanced()["从 RouteBar 启动"].click()
        self.assertEqual(self.w.run.call_count, 2)
        for call in self.w.run.call_args_list:
            self.assertEqual(call.args[1], "launch")
            self.assertEqual(call.kwargs, dict(id="test", expectedPort=18080, verify=True, strict=True))
        for page in (self.card, self.advanced_page):
            hint = next(item for item in page.findChildren(QLabel) if "DNS" in item.text())
            self.assertIn("辅助程序 1 个", hint.text())
            self.assertIn("1 个未覆盖", hint.text())
            self.assertIn("Update.exe", hint.toolTip())

    def test_basic_switch_requires_no_rules_and_separate_consent(self):
        def mode():
            return next(item for item in self.cover()["更多"].menu().actions()
                        if item.text().startswith("改用普通代理"))
        self.guard.update(state="on", managed=True)
        self.assertFalse(mode().isEnabled())
        self.guard.update(state="off", managed=False)
        with patch.object(guard_ui, "confirm_basic", return_value=False) as accept:
            mode().trigger()
            self.w.run.assert_not_called()
            accept.return_value = True
            mode().trigger()
        self.assertEqual(self.w.run.call_args.args[1], "protection")
        self.assertFalse(self.w.run.call_args.kwargs["strict"])
        self.assertEqual(self.w.run.call_args.kwargs["expectedPort"], 18080)
        self.edit.assert_not_called()

    def test_legacy_binding_can_upgrade_and_cancel_without_writing_rules(self):
        self.app.pop("strict")
        controls = self.cover()
        self.assertIn("打开", controls)
        self.w.run.assert_not_called()
        controls["启用严格保护…"].click()
        params = self.w.run.call_args.kwargs
        self.assertTrue(params["strict"])
        with patch.object(guard_ui.guard, "candidates", create=True, return_value=[]), \
                patch.object(guard_ui, "_consent", return_value=None):
            self.w.notice = Mock()
            params["then"]("saved")
        self.assertIn("暂停启动", self.w.notice.call_args.args[0])
        self.edit.assert_not_called()

    def test_enter_defaults_to_cancel_for_rules_and_basic_proxy(self):
        def press_enter():
            QTest.keyClick(QApplication.activeModalWidget(), Qt.Key.Key_Return)
        for enable in (True, False):
            QTimer.singleShot(0, press_enter)
            self.assertFalse(guard_ui._consent(self.w, self.app, enable, []))
        QTimer.singleShot(0, press_enter)
        self.assertFalse(guard_ui.confirm_basic(self.w, self.app))
        self.edit.assert_not_called()

    def test_helper_selection_explicit_paths_and_limit(self):
        files = [r"C:\Demo\renderer.exe", r"C:\Demo\Update.exe"]
        self.app["path"] = "C:\\" + "A" * 220 + r"\Demo.exe"
        with patch.object(guard_ui.guard, "MAX_HELPERS", 1, create=True):
            dlg = guard_ui.RuleDialog(self.w, self.app, True, files)
            dlg.exclusive.setChecked(False)
            self.assertEqual(dlg.path.toPlainText(), self.app["path"])
            self.assertLess(dlg.minimumSizeHint().width(), 800)
            self.assertEqual(dlg.selection(), files)
            self.assertFalse(dlg.agree.isEnabled())
            dlg.files.item(1).setCheckState(Qt.CheckState.Unchecked)
            self.assertTrue(dlg.agree.isEnabled())
            self.assertEqual(dlg.selection(), files[:1])

    def test_exclusive_requires_runtime_and_cli_does_not_offer_desktop_launch(self):
        paths = [r"C:\Demo\codex.exe", r"C:\Demo\extra.exe"]
        with patch.object(guard_ui.codex, "required", return_value={paths[0]}):
            dialog = guard_ui.RuleDialog(self.w, self.app, True, paths)
            self.assertTrue(dialog.exclusive.isChecked())
            self.assertEqual(dialog.selection(), paths[:1])
            dialog.clear_selection()
            self.assertFalse(dialog.agree.isEnabled())
            dialog.exclusive.setChecked(False)
            self.assertTrue(dialog.agree.isEnabled())
        self.app.update(codexCLI=True, forced=False)
        cli = guard_ui.RuleDialog(self.w, self.app, True, [])
        self.assertTrue(cli.exclusive.isChecked())
        self.assertFalse(cli.exclusive.isEnabled())
        self.assertIn("启用独占线路…", self.cover())
        self.guard.update(state="on", managed=True, exclusive=True)
        self.assertIn("复制启动命令", self.cover())
        self.assertIn("复制启动命令", self.advanced())
        self.route["online"] = False
        self.assertEqual(app_health.inspect(self.app, self.route, {}).title, "独占线路已阻断")

    def test_removal_confirms_exact_recorded_helpers_even_on_issue(self):
        self.guard.update(state="issue", managed=True, helpers=[])
        self.w.notice = Mock()
        self.w.render = Mock()
        self.w.refresh = Mock()
        self.w.background = lambda fn, then: then(fn(), None)
        paths = [r"C:\Demo\PreviousVersion.exe"]
        with patch.object(guard_ui.guard, "recorded_helpers", create=True, return_value=paths), \
                patch.object(guard_ui.RuleDialog, "exec", return_value=True):
            guard_ui.manage(self.w, self.app)
        self.edit.assert_called_once_with(self.app, False, helpers=paths)
        self.w.run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
