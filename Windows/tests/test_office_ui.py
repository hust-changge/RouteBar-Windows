"""Render synthetic office snapshots without starting RouteBar or a VPN."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"
HOME = tempfile.TemporaryDirectory(prefix="routebar-office-ui-")
os.environ.setdefault("ROUTEBAR_HOME", HOME.name)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtWidgets import QApplication, QLabel, QPushButton, QVBoxLayout, QWidget
from routebar_win import ui
from routebar_win.office_ui import office_card
from routebar_win.overview import Overview


class Preview(Overview):
    head = ui.Window.head
    busy = False


def connected():
    return dict(state="connected", corplink_running=True, service_running=True, adapter_up=True,
                vpn_connected=True, route_scope="split", dns_configured=True,
            full_tun_guard_blocked=True, intranet_tested=False)


def texts(widget):
    return " ".join(item.text() for item in widget.findChildren(QLabel))


class OfficeUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def test_overview_rebuild_uses_only_the_current_snapshot(self):
        preview = Preview()
        preview.data = dict(routes=[], apps=[], issue="", engine=True, office=connected(),
                            globalProxy=dict(enabled=False, owned=False))
        for expected in ("本机隧道已连接", "隧道状态未知"):
            page = QWidget()
            self.addCleanup(page.deleteLater)
            preview.overview_page(QVBoxLayout(page))
            text = texts(page)
            self.assertIn("飞连", text)
            self.assertIn(expected, text)
            self.assertIn("未验证登录和内网访问", text)
            if "office" not in preview.data:
                self.assertNotIn("已连接", text)
            preview.data.pop("office", None)

    def test_states_and_local_evidence(self):
        for state, vpn, expected in (
                ("not_running", False, "未运行 · 隧道未连接"),
                ("running", None, "运行中 · 隧道待确认"),
                ("disconnected", False, "隧道未连接"),
                ("connected", True, "本机隧道已连接"),
                ("degraded", True, "状态异常 · 检测到本机隧道"),
                ("degraded", False, "状态异常 · 隧道未连接"),
                ("unknown", None, "隧道状态未知")):
            with self.subTest(state=state):
                widget = office_card(dict(connected(), state=state, vpn_connected=vpn))
                text = texts(widget)
                self.assertIn(expected, text)
                self.assertNotIn("在线", text)
                status = next(item for item in widget.findChildren(QLabel) if item.toolTip())
                self.assertIn("飞连客户端  运行中", status.toolTip())
                self.assertIn("隧道网卡  活动", status.toolTip())
                self.assertEqual(status.objectName() == "good", state == "connected")

    def test_absent_and_malformed_fields_are_unknown(self):
        for data in (None, [], {}, {"state": "connected"}, {"vpn_connected": True},
                     dict(state="connected", vpn_connected=True),
                     dict(state="connected", vpn_connected=True, adapter_up=False),
                     dict(state="connected", vpn_connected="false", route_scope=[],
                          dns_configured=1, full_tun_guard_blocked=0)):
            with self.subTest(snapshot=data):
                text = texts(office_card(data))
                self.assertNotIn("已连接", text)
                for field in ("隧道状态未知", "路由范围  未知", "DNS  未知", "全网 TUN 保护  未知"):
                    self.assertIn(field, text)

    def test_route_scope_is_independent_of_dns_and_guard(self):
        for scope, expected in (("none", "未检测到"), ("split", "部分网段"), ("ipv4", "IPv4 大范围"),
                                ("ipv6", "IPv6 大范围"), ("dual", "IPv4 / IPv6 大范围"), ("unknown", "未知")):
            with self.subTest(scope=scope):
                text = texts(office_card(dict(connected(), route_scope=scope, full_tun_guard_blocked=False)))
                self.assertIn("路由范围  " + expected, text)
                self.assertIn("DNS  已配置", text)
                self.assertIn("全网 TUN 保护  未触发", text)

    def test_app_page_protects_start_and_always_leaves_stop_available(self):
        preview = Preview()
        app = dict(name="Demo", port=17900, running=False, warning="", forced=True)
        for blocked, locked in ((True, False), (False, False), (True, True)):
            with self.subTest(blocked=blocked, locked=locked):
                preview.data = dict(office=dict(full_tun_guard_blocked=blocked, adapter_up=blocked),
                                    apps=[app], routes=[], force=dict(locked=locked, enabled=locked))
                page = QWidget()
                self.addCleanup(page.deleteLater)
                ui.AppsPage.apps_page(preview, QVBoxLayout(page))
                button = next(b for b in page.findChildren(QPushButton) if "强制分流" in b.text())
                self.assertEqual(button.isEnabled(), locked or not blocked)
                self.assertEqual("关闭" in button.text(), locked)
                if blocked:
                    self.assertIn("飞连", texts(page))

    @patch.object(ui, "tray_summary", return_value=("good", "", {}))
    @patch.object(ui, "tint")
    def test_one_tray_notice_per_overlap_ignoring_limited_probes(self, tint, summary):
        tray = Mock(office_overlap=False, alerts={})
        for up, probe, expected in ((True, True, 0), (True, False, 1), (True, False, 1),
                                    (False, False, 1), (True, False, 2)):
            tray.window.data = dict(office=dict(adapter_up=up), force=dict(enabled=True, probeOnly=probe))
            ui.Tray.update(tray)
            self.assertEqual(tray.showMessage.call_count, expected)

    def test_narrow_card_in_both_themes(self):
        data = dict(connected(), state="degraded", route_scope="dual", dns_configured=False,
                    full_tun_guard_blocked=True)
        widget = office_card(data)
        self.addCleanup(widget.close)
        self.assertIn("DNS  未配置", texts(widget))
        self.assertIn("全网 TUN 保护  阻止开启", texts(widget))
        for theme in (ui.LIGHT, ui.DARK):
            widget.setStyleSheet(ui.stylesheet(theme))
            widget.setFixedWidth(540)
            widget.adjustSize()
            widget.show()
            self.qt.processEvents()
            for item in widget.findChildren(QLabel):
                with self.subTest(color=theme["bg"], label=item.text()):
                    self.assertTrue(widget.rect().contains(item.geometry()))
                    self.assertGreaterEqual(item.height(), item.heightForWidth(item.width()))
                    if item.text().startswith("●"):
                        self.assertGreaterEqual(item.width(), item.fontMetrics().horizontalAdvance(item.text()))
                    if item.objectName() in ("good", "bad", "meta"):
                        key = "dim" if item.objectName() == "meta" else item.objectName()
                        self.assertEqual(item.palette().windowText().color().name(), theme[key])


if __name__ == "__main__":
    unittest.main()
