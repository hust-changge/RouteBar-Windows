"""Integrated offscreen navigation and input checks. No real services or registry writes."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"
HOME = tempfile.TemporaryDirectory(prefix="routebar-product-")
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication, QPushButton

from routebar_win import service
from routebar_win.__main__ import _cli
from routebar_win.ui import Window, SubscriptionDialog, PAGES
from routebar_win.import_source import inspect_source
from package_check import render


class ProductFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.w = Window(QIcon())
        self.w.timer.stop()
        self.w.data = dict(routes=[], feeds=[], apps=[], issue="", agent=False, engine=True,
                           globalProxy=dict(enabled=False, owned=False, port=0, note=""))
        self.w.render()
        self.addCleanup(self.w.deleteLater)

    def settle(self):
        end = time.monotonic() + 8
        while self.w.pending and time.monotonic() < end:
            self.app.processEvents()
            time.sleep(.01)
        self.assertFalse(self.w.pending)

    def test_navigation(self):
        with patch.object(service.sysproxy, "startup", return_value=None):
            for page in PAGES:
                self.w.go_to(page)
                self.assertEqual(self.w.nav.currentItem().text(), page)
                self.assertIsNotNone(self.w.area.widget())
        self.w.go_to("应用分流")
        for action, page in [("去导入订阅", "节点与订阅"), ("去新增线路", "出口线路")]:
            self.w.go_to("应用分流")
            buttons = self.w.area.widget().findChildren(QPushButton)
            next(b for b in buttons if b.text() == action).click()
            self.assertEqual(self.w.nav.currentItem().text(), "我的代理")
            self.assertEqual(self.w._shown_page, page)

    def test_force_actions_require_explicit_consent_and_lock_unsafe_changes(self):
        self.w.data.update(apps=[dict(id="demo", port=18080, name="Demo", path="Demo.exe", forced=False,
                                      running=False, warning="", direct=0, proxied=0)],
                           routes=[dict(name="Test", port=18080, chain="Test", online=True, ip="192.0.*.*")])
        self.w.go_to("应用分流")
        def controls():
            return {b.text(): b for b in self.w.area.widget().findChildren(QPushButton)}
        with patch.object(self.w, "confirm", return_value=False), patch.object(self.w, "run") as run:
            controls()["开启强制分流…"].click()
            run.assert_not_called()
            controls()["检查配置"].click()
            self.assertEqual(run.call_args.kwargs["mode"], "check")
        self.w.data["force"] = dict(enabled=False, locked=True)
        self.w.render()
        self.assertFalse(controls()["添加应用…"].isEnabled())
        self.assertFalse(controls()["更改线路"].isEnabled())
        self.assertFalse(controls()["从 RouteBar 启动"].isEnabled())
        with patch.object(self.w, "confirm", return_value=True), patch.object(self.w, "run") as run:
            controls()["关闭强制分流"].click()
            self.assertEqual(run.call_args.kwargs["mode"], "off")

    def test_qr_background_confirmation_and_sealed_save(self):
        path = Path(HOME.name) / "node.png"
        render("trojan://demo-pass@edge.example.invalid:443#One", path)
        dialog = SubscriptionDialog(self.w)
        dialog.name.setText("示例订阅")
        with patch("routebar_win.feed_ui.QFileDialog.getOpenFileName", return_value=(str(path), "")), \
                patch.object(service.subscriptions, "_fetch") as fetch, \
                patch.object(service.globalgate, "status", return_value=self.w.data["globalProxy"]):
            dialog.pick(True)
            self.assertFalse(dialog.isEnabled())
            self.settle()
            self.assertTrue(dialog.ok.isEnabled())
            self.assertFalse(service.subscriptions.catalog())
            self.assertNotIn("demo-pass", dialog.result.text())
            dialog.submit()
            self.assertFalse(dialog.isEnabled())
            self.settle()
            self.assertEqual(dialog.result.text().count("TROJAN"), 1)
            self.assertEqual(self.w.data["feeds"][0]["nodes"][0]["kind"], "trojan")
            self.assertNotIn("demo-pass", str(self.w.data))
            fetch.assert_not_called()

    def test_subscription_origin(self):
        _, text = inspect_source("https://edge.example.invalid:8443/private-demo?token=demo-pass")
        self.assertIn("edge.example.invalid:8443", text)
        self.assertNotIn("demo-pass", text)
        self.assertNotIn("private-demo", text)

    def test_mixed_exit_or_relay_fields_rejected_before_creation(self):
        with patch.object(service.lanes, "create") as create:
            for fields in (dict(relayHost="relay.example.invalid", relayPort=1080),
                           dict(exitPort=18080, host="other.example.invalid"),
                           dict(exitNodeID="One", exitPort=18080),
                           dict(relay="node", nodeID="One", relayPort=1080),
                           dict(relay="unsupported")):
                with self.assertRaises(service.lanes._Error):
                    service.perform("create", spec=dict(name="Test", **fields))
            create.assert_not_called()

    def test_cli_assign_is_not_an_implicit_switch(self):
        with patch.object(service, "perform", return_value="OK") as change, \
                redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(_cli(["assign", sys.executable, "18080"]), 0)
            self.assertTrue(change.call_args.kwargs["target"]["newOnly"])
            self.assertIs(change.call_args.kwargs["strict"], True)
            self.assertEqual(_cli(["assign", sys.executable, "18080", "--standard"]), 0)
            self.assertIs(change.call_args.kwargs["strict"], False)
            self.assertEqual(_cli(["switch", "app", "18082"]), 0)
            change.assert_called_with("assign", target=dict(id="app"), port=18082)
            self.assertEqual(_cli(["unassign", "app"]), 0)
            change.assert_called_with("assign", target=dict(id="app"), port=0)


if __name__ == "__main__":
    unittest.main()
