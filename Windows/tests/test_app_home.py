"""Home and protection reports. Only synthetic app and connection evidence."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

os.environ["QT_QPA_PLATFORM"] = "offscreen"
HOME = tempfile.TemporaryDirectory(prefix="routebar-home-tests-")
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from PySide6.QtCore import QMimeData, QUrl
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication, QLabel, QPushButton
from routebar_win import service, app_health, ui


class HomeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def setUp(self):
        self.app = dict(id="demo", name="Example", port=18080, running=False, warning="", forced=True,
                        guard=dict(state="off", managed=False, message="未开启"), proxied=0, direct=0)
        self.route = dict(name="Work", port=18080, checked=0, online=True, ip="203.0.*.*", chain="Test")
        self.data = dict(routes=[self.route], apps=[self.app], issue="", agent=True, engine=True,
                         force=dict(enabled=False, locked=False), feeds=[],
                         globalProxy=dict(enabled=False, owned=False, port=0, note=""))

    def state(self):
        return next(app_health.assessments(self.data))[2].key

    def test_no_false_all_clear(self):
        self.assertEqual(self.state(), "idle")
        self.app.update(running=True)
        self.assertEqual(self.state(), "unknown")
        self.assertEqual(app_health.tray_summary(self.data)[0], "dim")
        self.app.update(launchState="matched")
        self.assertEqual(self.state(), "waiting")
        self.app.update(proxied=1)
        self.assertEqual(self.state(), "connected")
        self.assertEqual(app_health.tray_summary(self.data)[0], "good")
        for update, expected in [(dict(launchState="mismatch"), "mismatch"),
                                 (dict(launchState="matched", direct=1), "direct"),
                                 (dict(outsidePublic=1), "outside"),
                                 (dict(guard=dict(state="issue", message="检查规则")), "guard")]:
            self.app.update(update)
            self.assertEqual(self.state(), expected)
            self.assertEqual(app_health.tray_summary(self.data)[0], "bad")

    def test_tun_public_endpoint_is_not_proof_of_direct_connection(self):
        self.app.update(running=True, direct=None, publicSockets=2, launchState="tun")
        self.data["force"].update(locked=True, enabled=True)
        self.assertEqual(self.state(), "tun")
        self.data["force"].update(unavailable=[18080])
        self.assertEqual(self.state(), "force")

    def test_two_apps_independent(self):
        second = dict(self.app, id="second", port=18082, running=True, proxied=1)
        self.data["routes"].append(dict(self.route, port=18082))
        self.data["apps"].append(second)
        self.route["online"] = False
        self.assertEqual([s.key for a, r, s in app_health.assessments(self.data)], ["offline", "connected"])
        self.assertEqual(list(app_health.tray_summary(self.data)[2]), ["demo"])

    def test_manual_check_reverifies_and_handles_failure_without_using_old_success(self):
        with patch.object(service, "snapshot", return_value=self.data), \
                patch.object(service.apps, "load", return_value=[self.app]), \
                patch.object(service, "_verified") as verify:
            report = service.perform("inspect", id="demo", expectedPort=18080)
            self.assertIn(self.route["ip"], report["exit"])
            verify.assert_called_once_with(18080)
            verify.side_effect = service.lanes._Error("private diagnostic")
            report = service.perform("inspect", id="demo", expectedPort=18080)
            self.assertTrue(report["alert"])
            self.assertNotIn("private", str(report))
            self.assertNotIn(self.route["ip"], report["exit"])
            with self.assertRaises(service.lanes._Error):
                service.perform("inspect", id="demo", expectedPort=18082)
            self.assertEqual(verify.call_count, 2)

    def test_launch_rechecks_exit_under_lock(self):
        with patch.object(service.apps, "load", return_value=[self.app]), \
                patch.object(service.force, "status", return_value=self.data["force"]), \
                patch.object(service.apps, "launch") as start, patch.object(service, "_verified") as verify, \
                patch.object(service, "_route", return_value=self.route):
            verify.side_effect = service.lanes._Error("offline")
            with self.assertRaises(service.lanes._Error):
                service.perform("launch", id="demo", verify=True)
            start.assert_not_called()
            verify.side_effect = None
            service.perform("launch", id="demo", verify=True)
            start.assert_called_once_with("demo")
            self.assertEqual(verify.call_count, 2)

    def window(self):
        win = ui.Window(QIcon())
        win.timer.stop()
        self.addCleanup(win.deleteLater)
        win.data = self.data
        win.render()
        return win

    def test_empty_home_and_local_drop(self):
        self.data.update(routes=[], apps=[])
        win = self.window()
        self.assertEqual(win.nav.count(), 3)
        with patch.object(win, "add_app") as add:
            win.render()
            next(b for b in win.area.widget().findChildren(QPushButton) if b.text() == "＋ 选择应用").click()
            add.assert_called_once()
        event = Mock()
        mime = QMimeData()
        event.mimeData.return_value = mime
        url = QUrl.fromLocalFile(str(Path(HOME.name) / "sample.exe"))
        mime.setUrls([url])
        self.assertTrue(win._drop_path(event).endswith("sample.exe"))
        for urls in ([url, url], [QUrl("https://example.invalid/a.exe")], [QUrl("file://server/path/a.exe")]):
            mime.setUrls(urls)
            self.assertIsNone(win._drop_path(event))

    def test_home_actions_and_locked_guard(self):
        win = self.window()
        controls = lambda: {b.text(): b for b in win.area.widget().findChildren(QPushButton)}
        with patch.object(win, "run") as run:
            controls()["打开"].click()
            self.assertTrue(run.call_args.kwargs["verify"])
            self.assertEqual(run.call_args.kwargs["expectedPort"], 18080)
        self.app.update(guard=dict(state="issue", message="请检查", managed=True))
        win.render()
        self.assertNotIn("打开", controls())
        self.assertFalse(controls()["更换线路"].isEnabled())
        self.assertFalse(controls()["更多"].menu().actions()[-1].isEnabled())
        self.assertIn("请检查", [item.text() for item in win.area.widget().findChildren(QLabel)])
        self.data["force"].update(locked=True)
        win.render()
        self.assertFalse(controls()["＋ 添加应用"].isEnabled())
        self.assertFalse(controls()["检查防直连"].isEnabled())


if __name__ == "__main__":
    unittest.main()
