"""Offline lane inputs, with no core, subscriptions or system changes."""
import contextlib
import os
import socket
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"
if "ROUTEBAR_HOME" not in os.environ:
    os.environ["ROUTEBAR_HOME"] = tempfile.mkdtemp(prefix="lane-inputs-")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from PySide6.QtWidgets import QApplication, QWidget, QScrollArea
from routebar_win import compat
from routebar_win.lane_ui import LaneDialog

lanes = compat.lanes
FIXED = dict(name="test", kind="http", host="exit.invalid", port=8080, ip="8.8.8.8")
DIRECT = dict(name="test", exitNodeID="B")
CHAIN = dict(DIRECT, relay="node", nodeID="A")


def node(key):
    return dict(name="secret", type="trojan", server=key.lower() + ".invalid",
                port=443, password="demo-pass")


class Inputs(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.multiple(lanes, ROOT=root, AGENTS=root / "jobs",
                                          CORE=Path(sys.executable), _change=contextlib.nullcontext))
        self.nodes = stack.enter_context(patch.object(compat.subscriptions, "node", side_effect=node))
        for func in ("_store", "_install", "_wait", "_free", "_discover", "_uninstall"):
            setattr(self, func, stack.enter_context(patch.object(lanes, func, return_value=True)))

    def test_invalid(self):
        for port in (True, None, 0, 17898, 17901, 18900, 17952, 17954, "18080", 18080.0):
            with self.subTest(port=port), self.assertRaisesRegex(ValueError, "偶数|保留"):
                lanes.create(dict(FIXED, listenPort=port))
        self._free.assert_not_called()

    def test_busy_pair_and_auto(self):
        for busy in (17900, 17901):
            self._free.side_effect = lambda p: p != busy
            with self.assertRaisesRegex(ValueError, "17900.*17901"):
                lanes.create(dict(FIXED, listenPort=17900))
        self._install.assert_not_called()
        self.assertEqual(lanes.create(FIXED), 17902)
        self.assertEqual(lanes.create(dict(FIXED, listenPort=18898)), 18898)
        with self.assertRaisesRegex(ValueError, "占用"):
            lanes.create(dict(FIXED, listenPort=18898))

    def test_real_loopback_collision(self):
        self._free.side_effect = compat._free
        with socket.socket() as sock:
            for port in lanes._ports({}):
                try:
                    sock.bind((lanes.LOOPBACK, port + 1))
                    break
                except OSError:
                    continue
            else:
                self.skipTest("No available loopback pair")
            sock.listen()
            with self.assertRaisesRegex(ValueError, "占用"):
                lanes.create(dict(FIXED, listenPort=port))
        self._install.assert_not_called()

    def test_verification_failure(self):
        self._wait.return_value = False
        with self.assertRaisesRegex(ValueError, "拒绝启用"):
            lanes.create(dict(FIXED, listenPort=18080))
        self._uninstall.assert_called_once_with(lanes.ROOT / "18080", 18080)

    def test_loop(self):
        for spec in (dict(FIXED, host="127.0.0.1", port=18080),
                     dict(DIRECT, relay="http", relayHost="localhost", relayPort=18081)):
            with self.assertRaisesRegex(ValueError, "冲突"):
                lanes.create(dict(spec, listenPort=18080))
        for spec in (dict(CHAIN, nodeID="B"), dict(CHAIN, nodeID="b"),
                     dict(CHAIN, backupNodeIDs=["B"]), dict(CHAIN, backupNodeIDs=["A"]),
                     dict(CHAIN, backupNodeIDs=["C", "C"]), dict(DIRECT, exitPort=17900),
                     dict(DIRECT, relay="http", relayHost="B.invalid", relayPort=443)):
            with self.assertRaises(ValueError):
                lanes._configuration(spec, 18080)

    def test_node_chain(self):
        self._discover.return_value = FIXED["ip"]
        self.assertEqual(lanes.create(dict(CHAIN, listenPort=18080)), 18080)
        cfg, = self._discover.call_args.args
        final, relay = cfg["proxies"]
        self.assertEqual((relay["server"], final["server"]), ("a.invalid", "b.invalid"))
        self.assertEqual(final["dialer-proxy"], "Relay")
        self.assertEqual(cfg["bind-address"], "127.0.0.1")
        self.assertFalse(cfg["allow-lan"])
        listener, = cfg["listeners"]
        self.assertEqual((listener["listen"], listener["port"]), ("127.0.0.1", 18081))
        info = self._store.call_args_list[0].args[1]
        self.assertEqual(info["ip"], FIXED["ip"])
        self.assertNotIn("secret", str(info))
        self._wait.assert_called_once()

    def test_pool(self):
        for spec in (CHAIN, dict(FIXED, relay="node", nodeID="A")):
            info, cfg = lanes._configuration(dict(spec, backupNodeIDs=["C"]), 17900)
            self.assertEqual(info["relayCount"], 2)
            self.assertEqual(lanes.routing.pool(cfg, pinned_node=True), ["Relay", "Standby1"])
            self.assertEqual(cfg["proxies"][0]["type"], spec.get("kind", "trojan"))
            if info.get("nodeExit"):
                with self.assertRaises(ValueError):
                    lanes.routing.pool(cfg)
                cfg["proxies"][0]["skip-cert-verify"] = True
                with self.assertRaises(ValueError):
                    lanes.routing.pool(cfg, pinned_node=True)

    def test_old_inputs(self):
        info, cfg = lanes._configuration(DIRECT, 17900)
        self.assertIn("直出", info["chain"])
        self.assertNotIn("dialer-proxy", cfg["proxies"][0])
        with patch.object(lanes, "_saved_exit", return_value=(lanes._hop(FIXED), FIXED["ip"])) as saved:
            info, cfg = lanes._configuration(dict(name="reuse", exitPort=17902, relay="socks5",
                                                  relayHost="r.invalid", relayPort=1080), 17900)
            saved.assert_called_once_with(17902)
            self.assertEqual([p["port"] for p in cfg["proxies"]], [8080, 1080])
            self.assertEqual(info["ip"], FIXED["ip"])

    def test_dialog(self):
        app = QApplication.instance() or QApplication([])
        window = QWidget()
        nodes = [dict(id=k, name="secret", kind="trojan", insecure=False, relayEligible=True)
                 for k in "AB"]
        window.data = dict(feeds=[dict(name="secret", nodes=nodes)], routes=[])
        dialog = LaneDialog(window)
        dialog.listen.setText("18080")
        dialog.relay.setCurrentIndex(dialog.relay.findData("node"))
        dialog.relay_node.setCurrentIndex(dialog.relay_node.findData("A"))
        dialog.exit_node.setCurrentIndex(dialog.exit_node.findData("B"))
        dialog.name.setText("test")
        self.assertEqual(dialog.request()[1]["spec"], dict(CHAIN, listenPort=18080, backupNodeIDs=[]))
        self.assertNotIn("secret", dialog.preview.text())
        self.assertIn("#2", dialog.preview.text())
        dialog.mode.setCurrentIndex(dialog.mode.findData("manual"))
        dialog.relay.setCurrentIndex(dialog.relay.findData("socks5"))
        dialog.resize(500, 460)
        dialog.show()
        app.processEvents()
        self.assertGreater(dialog.findChild(QScrollArea).verticalScrollBar().maximum(), 0)
        dialog.close()


if __name__ == "__main__":
    unittest.main()
