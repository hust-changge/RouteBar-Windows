"""Offline physical exit selection using synthetic service snapshots."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"
HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import QRect
from PySide6.QtWidgets import QApplication, QScrollArea, QWidget

from routebar_win import quickbind, quickstart, service
from routebar_win.lane_ui import LaneDialog
from routebar_win.ui import LIGHT, stylesheet


WIFI = dict(id="nic_0123456789abcdef", name="无线网络", available=True, reason="")
LAN = dict(id="nic_fedcba9876543210", name="以太网", available=False, reason="网线未连接")


class PhysicalExit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.window = QWidget()
        self.addCleanup(self.window.deleteLater)
        self.window.data = dict(adapters=[LAN, WIFI], routes=[], feeds=[])
        self.window.background = Mock()

    def dialog(self):
        dialog = LaneDialog(self.window)
        self.addCleanup(dialog.close)
        dialog.name.setText("  办公网  ")
        dialog.show()
        self.app.processEvents()
        return dialog

    def physical(self, dialog):
        dialog.mode.setCurrentIndex(dialog.mode.findData("physical"))
        self.app.processEvents()
        self.assertEqual(dialog.mode.currentText(), "本机物理网卡")

    def test_clear_relay_hide_credentials_and_submit_only_physical_fields(self):
        nodes = [dict(id=k, name=k, kind="trojan", insecure=False, relayEligible=True) for k in "abc"]
        self.window.data["feeds"] = [dict(name="样例", nodes=nodes)]
        dialog = self.dialog()
        dialog.mode.setCurrentIndex(dialog.mode.findData("manual"))
        dialog.relay.setCurrentIndex(dialog.relay.findData("socks5"))
        relay_fields = (dialog.rhost, dialog.ruser, dialog.rpassword)
        proxy_fields = (dialog.host, dialog.user, dialog.password, dialog.ip)
        for field in relay_fields + proxy_fields:
            field.setText("secret")
        dialog.rport.setValue(3128)
        dialog.relay.setCurrentIndex(dialog.relay.findData("node"))
        for i, box in enumerate(dialog.backup, 1):
            box.setCurrentIndex(i)
        self.physical(dialog)
        self.assertEqual(dialog.relay.currentData(), "none")
        self.assertFalse(dialog.relay.isEnabled())
        for box in (dialog.relay_node, *dialog.backup):
            self.assertFalse(box.isEnabled())
            self.assertIsNone(box.currentData())
        for field in relay_fields:
            self.assertEqual(field.text(), "")
        for field in relay_fields + proxy_fields:
            self.assertFalse(field.isVisible())
        self.assertNotIn("secret", dialog.preview.text())
        spec = dict(name="办公网", adapterID=WIFI["id"])
        self.assertEqual(dialog.request(), ("create", dict(spec=spec)))
        for invalid in ("17952", "17901", "123", "18900", "１８０８０"):
            dialog.listen.setText(invalid)
            self.assertIsNone(dialog.request())
        dialog.listen.setText("18080")
        self.assertEqual(dialog.request(), ("create", dict(spec=dict(spec, listenPort=18080))))
        dialog.mode.setCurrentIndex(dialog.mode.findData("node"))
        self.assertTrue(dialog.relay.isEnabled())
        self.assertFalse(dialog.adapter.isVisible())
        self.assertFalse(dialog.adapter_info.isVisible())
        self.assertEqual(dialog.request()[1]["spec"], dict(name="办公网", exitNodeID="a", listenPort=18080))

    def test_live_snapshot_preserves_selection_and_never_falls_back(self):
        dialog = self.dialog()
        self.physical(dialog)
        self.window.data["adapters"] = [dict(LAN, available=True), WIFI]
        dialog.sync_adapters()
        self.assertEqual(dialog.selected_adapter(), WIFI["id"])
        self.window.data["adapters"] = [dict(LAN, available=True)]
        dialog.sync_adapters()
        self.assertIsNone(dialog.selected_adapter())
        self.assertFalse(dialog.ok.isEnabled())
        self.assertIsNone(dialog.request())

    def test_disabled_reason_and_narrow_layout(self):
        self.addCleanup(self.app.setStyleSheet, self.app.styleSheet())
        self.app.setStyleSheet(stylesheet(LIGHT))
        self.window.data["adapters"] = [dict(a, name=a["name"] + "Ethernet" * 30) for a in (LAN, WIFI)]
        with patch.object(LaneDialog, "screen") as screen:
            screen.return_value.availableGeometry.return_value = QRect(0, 0, 400, 480)
            dialog = self.dialog()
            self.physical(dialog)
        self.assertTrue(dialog.adapter_info.isVisible())
        for hint in ("物理网卡", "TCP/IPv4", "系统 DNS", "锁定公网 IP", "飞连", "默认路由", LAN["reason"]):
            self.assertIn(hint, dialog.adapter_info.text())
        self.assertIn("物理网卡", dialog.preview.text())
        self.assertNotIn(WIFI["id"], dialog.preview.text())
        self.assertLessEqual(dialog.width(), 360)
        scroll = dialog.findChild(QScrollArea)
        self.assertEqual(scroll.horizontalScrollBar().maximum(), 0)
        self.assertGreater(scroll.verticalScrollBar().maximum(), 0)
        self.assertEqual(dialog.adapter.currentData(), WIFI["id"])
        self.assertIn(LAN["reason"], dialog.adapter.itemText(0))
        unavailable = dialog.adapter.model().item(0)
        self.assertFalse(unavailable.isEnabled())
        self.assertEqual(unavailable.foreground().color().name(), LIGHT["dim"])
        dialog.adapter.setCurrentIndex(0)
        self.assertFalse(dialog.ok.isEnabled())
        dialog.submit()
        self.window.background.assert_not_called()

    def test_missing_unavailable_or_ambiguous_adapter(self):
        dialog = self.dialog()
        cases = (None, [], [LAN], [dict(WIFI, id="nic_0123456789abcdeF")], [WIFI, WIFI], [dict(WIFI, available=1)])
        for rows in cases:
            with self.subTest(rows=rows):
                if rows is None:
                    del self.window.data["adapters"]
                else:
                    self.window.data["adapters"] = rows
                self.physical(dialog)
                self.assertFalse(dialog.ok.isEnabled())
                self.assertIsNone(dialog.request())
                dialog.mode.setCurrentIndex(dialog.mode.findData("manual"))
                self.assertTrue(dialog.ok.isEnabled())

    def test_stale_snapshot_does_not_substitute_another_adapter(self):
        other = dict(LAN, available=True, name=WIFI["name"], reason="")
        for latest in ([other], [other, dict(WIFI, available=False, reason="已断开")], [WIFI, WIFI]):
            with self.subTest(latest=latest):
                self.window.data["adapters"] = [other, WIFI]
                dialog = self.dialog()
                self.physical(dialog)
                dialog.adapter.setCurrentIndex(1)
                self.assertEqual(dialog.request()[1]["spec"]["adapterID"], WIFI["id"])
                self.window.data = dict(self.window.data, adapters=latest)
                dialog.submit()
                self.window.background.assert_not_called()
                self.assertIn("重新选择", dialog.message.text())
                self.assertIsNone(dialog.adapter.currentData())
                self.assertFalse(dialog.ok.isEnabled())
                if other in latest:
                    dialog.adapter.setCurrentIndex(0)
                    self.assertFalse(dialog.message.text())
                    self.assertTrue(dialog.ok.isEnabled())
                    self.assertEqual(dialog.request()[1]["spec"]["adapterID"], LAN["id"])

    def test_only_fixed_proxy_is_reusable(self):
        self.window.data["routes"] = [dict(port=17900, name="本机", nodeExit=False, physicalExit=True),
                                      dict(port=17902, name="订阅", nodeExit=True),
                                      dict(port=17904, name="固定", nodeExit=False)]
        dialog = self.dialog()
        dialog.mode.setCurrentIndex(dialog.mode.findData("reuse"))
        self.assertEqual(dialog.saved.count(), 1)
        self.assertEqual(dialog.request()[1]["spec"]["exitPort"], 17904)
        self.window.data["routes"][-1]["physicalExit"] = True
        self.assertIsNone(dialog.request())
        self.assertEqual(self.dialog().mode.findData("reuse"), -1)

    def test_wizard_selects_new_online_lane_from_refreshed_choices(self):
        wizard = quickstart.Wizard(self.window)
        self.addCleanup(wizard.close)
        wizard.record = dict(name="测试应用", forced=True)
        wizard.exit_page(dict(routes=[], feeds=[]))
        self.window.background = lambda run, done: done(run(), None)
        self.window.notice = Mock()
        self.window.refresh = Mock()
        route = dict(name="办公网", port=17900, ip="192.0.*.*", chain="物理网卡", physicalExit=True, online=True)

        def create(dialog):
            self.physical(dialog)
            dialog.name.setText(route["name"])
            dialog.submit()
            return dialog.result()

        with patch.object(LaneDialog, "exec", create), patch.object(service, "perform") as perform, \
                patch.object(quickbind, "choices", return_value=dict(routes=[route], feeds=[])):
            wizard.add_source(True)
        perform.assert_called_once_with("create", spec=dict(name=route["name"], adapterID=WIFI["id"]))
        self.assertEqual(wizard.current()["port"], route["port"])
        wizard.exit_page(dict(routes=[dict(route, online=False)], feeds=[]))
        self.assertIsNone(wizard.current())


if __name__ == "__main__":
    unittest.main()
