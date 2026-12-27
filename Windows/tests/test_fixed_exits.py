"""Real Windows vault + isolated Qt controls. Never contact a proxy or read the clipboard."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory(prefix="rb-fixed-")
os.environ["ROUTEBAR_HOME"] = HOME.name
os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtWidgets import QApplication, QLabel, QLineEdit, QPushButton, QVBoxLayout, QWidget
from routebar_win import compat, fixed_exits as exits, fixed_ui


HOST = "gateway.example"
RAW = HOST + ":1080:demo-user:demo-pass"
CREDS = "demo-user:demo-pass@" + HOST + ":1080"
LOCK = "1.1.1.1"


class FixedExits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.assertEqual(compat.DATA, Path(HOME.name))
        self.path = compat.DATA / "fixed-exits.json"
        self.path.unlink(missing_ok=True)
        self.spec = exits.parse(RAW, "socks5")

    def editor(self):
        editor = fixed_ui.FixedExitEditor()
        self.addCleanup(editor.deleteLater)
        return editor

    def test_parse_and_validate(self):
        self.assertEqual(self.spec, dict(kind="socks5", host=HOST, user="demo-user",
                                         password="demo-pass", port=1080, ip=""))
        for value in (CREDS, RAW, "SOCKS5://" + CREDS, "socks5://" + CREDS + "/"):
            self.assertEqual(exits.parse(value, "socks5"), self.spec)
        self.assertEqual(exits.parse("http://" + CREDS), dict(self.spec, kind="http"))
        self.assertEqual(exits.parse(CREDS.replace("-pass", "%40a%3Ab"), "http")["password"], "demo@a:b")
        self.assertEqual(exits.parse(RAW + ":other@a", "http")["password"], "demo-pass:other@a")
        self.assertEqual(exits.parse(HOST + ":80", "http", LOCK)["ip"], LOCK)
        self.assertEqual(exits.validate(dict(self.spec, relay="node", name="x")), self.spec)
        with self.assertRaisesRegex(ValueError, "协议"):
            exits.parse(RAW)

    def test_reject_non_public_hosts_and_ips(self):
        for host in ("localhost", "a.localhost", "a.home.arpa", "foo.internal", "foo", "10.0.0.1",
                     "127.1", "0x7f.0.0.1", "2130706433", "0177.0.0.1", "::1", "::ffff:127.0.0.1",
                     "224.0.0.9", "host/path", "user@host", "fe80::1%1", "host:5000", "foo.local"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                exits.validate(dict(self.spec, host=host))
        for ip in ("127.0.0.1", "not-an-ip", "10.0.0.5", "[::1]", None):
            with self.subTest(ip=ip), self.assertRaises(ValueError):
                exits.validate(dict(self.spec, ip=ip))

    def test_reject_malformed_inputs_and_keep_credentials_out_of_errors(self):
        for text in (RAW + "\n", "https://" + CREDS, "socks5://" + CREDS, CREDS + "/tail",
                     "http://" + CREDS + "?a", CREDS + "#a", CREDS.replace("demo-pass", "%00"),
                     CREDS.replace("demo-pass", "%2"), CREDS.replace("demo-pass", "%FF"),
                     RAW.replace("1080", "0"), RAW.replace("1080", "65536"), RAW + "x" * 256,
                     HOST, HOST + ":1080:user", "http://" + HOST + ":1080:user:xyz",
                     CREDS.replace("demo-user", ""), "http://" + CREDS.replace("@", "@@")):
            with self.subTest(text=text), self.assertRaises(ValueError) as ctx:
                exits.parse(text, "http")
            self.assertNotIn("demo-pass", str(ctx.exception))

    def test_real_dpapi_catalog_pinning_and_remove(self):
        key = exits.save(self.spec, "家庭网络")
        self.assertEqual(exits.get(key), self.spec)
        self.assertFalse(exits.catalog()[0]["verified"])
        self.assertEqual(key, exits.save(self.spec, verified_ip=LOCK, key=key))
        self.assertEqual(exits.save(self.spec), key)
        self.assertEqual(exits.reuse_pin(self.spec), dict(self.spec, ip=LOCK))
        catalog = exits.catalog()
        self.assertEqual(len(catalog), 1)
        self.assertTrue(catalog[0]["verified"])
        self.assertEqual(catalog[0]["address"], "1.1.*.*")
        envelope = self.path.read_text("utf8")
        self.assertTrue(compat.vault.is_sealed(json.loads(envelope)))
        for value in ("demo-user", "demo-pass", HOST, LOCK):
            self.assertNotIn(value, str(catalog))
            self.assertNotIn(value, envelope)
        for ip in ("8.8.8.8", "", "127.0.0.1"):
            with self.assertRaises(ValueError):
                exits.save(self.spec, verified_ip=ip)
            self.assertEqual(self.path.read_text("utf8"), envelope)
        with self.assertRaises(ValueError):
            exits.reuse_pin(dict(self.spec, ip="8.8.8.8"))
        exits.remove(key)
        self.assertEqual(exits.catalog(), [])
        with self.assertRaises(ValueError):
            exits.save(self.spec, key=key, verified_ip=LOCK)
        with self.assertRaises(ValueError):
            exits.get(key)

    def test_exact_route_match(self):
        key = exits.save(self.spec, verified_ip=LOCK)
        hop = compat.lanes._hop(self.spec)
        for changed, ip, expected in ((hop, LOCK, key), (hop, "8.8.8.8", None),
                                      (dict(hop, password="demo-password"), LOCK, None),
                                      (dict(hop, port=80), LOCK, None)):
            with patch.object(compat.lanes, "_saved_exit", return_value=(changed, ip)):
                selected = exits.match_route(18080)
                if expected:
                    self.assertEqual(selected, key)
                else:
                    self.assertTrue(selected.startswith("lane:"))
                    self.assertNotEqual(selected, key)
        with patch.object(compat.lanes, "_saved_exit", side_effect=ValueError):
            self.assertIsNone(exits.match_route(18080))

    def test_reuse_existing_manual_route_until_explicitly_pinned(self):
        routes = [dict(port=18080, name="日常", encrypted=True),
                  dict(port=18082, name="直出", encrypted=True, nodeExit=True),
                  dict(port=18084, name="网卡", encrypted=True, physicalExit=True)]
        hop = compat.lanes._hop(self.spec)
        with patch.object(compat.lanes, "list_lanes", return_value=routes), patch.object(
                compat.lanes, "_saved_exit", return_value=(hop, LOCK)) as old_exit:
            ref = exits.match_route(18080)
            editor = self.editor()
            self.assertEqual(editor.source.count(), 2)
            editor.select_exit(ref)
            self.assertEqual(editor.spec(), dict(self.spec, ip=LOCK))
            self.assertEqual(editor.title(), "日常")
            self.assertFalse(self.path.exists())
            old_exit.return_value = (dict(hop, port=8888), LOCK)
            with self.assertRaises(ValueError):
                editor.remember(LOCK)
            with self.assertRaises(ValueError):
                exits.get(ref)
            old_exit.return_value = (hop, LOCK)
            key = editor.remember(LOCK)
            self.assertEqual(exits.match_route(18080), key)
            self.assertEqual(exits.choices(), exits.catalog())

    def test_malformed_or_unreadable_data_never_overwritten(self):
        for raw in (b"{}", b"broken", b'{"routebarVault":1,"payload":"abcd"}',
                    json.dumps(compat.vault.seal([], "windows-fixed-exits-v1")).encode()):
            self.path.write_bytes(raw)
            for operation in (exits.catalog, lambda: exits.save(self.spec), lambda: exits.remove("old")):
                with self.assertRaises(ValueError):
                    operation()
                self.assertEqual(self.path.read_bytes(), raw)
            self.assertFalse(self.editor().inputs.isEnabled())

    def test_no_plaintext_fallback_on_vault_or_lock_failure(self):
        key = exits.save(self.spec)
        old = self.path.read_bytes()
        with patch.object(compat.vault, "seal", return_value={}):
            with self.assertRaises(ValueError):
                exits.remove(key)
        with compat.operation():
            with self.assertRaises(ValueError):
                exits.save(dict(self.spec, port=1010))
        self.assertEqual(self.path.read_bytes(), old)

    def test_protocol_confirmation_and_manual_entry(self):
        editor = self.editor()
        editor.raw.setText(RAW)
        with self.assertRaisesRegex(ValueError, "协议"):
            editor.spec()
        editor.kind.setCurrentIndex(editor.kind.findData("socks5"))
        self.assertEqual(editor.spec(), self.spec)
        editor.raw.setText("http://" + CREDS)
        self.assertFalse(editor.kind.isEnabled())
        self.assertEqual(editor.spec()["kind"], "http")
        self.assertEqual(editor.raw.echoMode(), QLineEdit.EchoMode.Password)
        self.assertNotIn("demo-pass", editor.hint.text())
        editor.raw.setText(RAW)
        with self.assertRaises(ValueError):
            editor.spec()
        editor.manual.click()
        editor.kind.setCurrentIndex(editor.kind.findData("socks5"))
        editor.host.setText(HOST)
        editor.port.setText("1080")
        editor.user.setText("demo-user")
        editor.password.setText("demo-pass")
        editor.name.setText("新闻")
        self.assertEqual(editor.spec(), self.spec)
        editor.port.setText("1081")
        key = editor.remember(LOCK)
        self.assertEqual(exits.get(key), dict(self.spec, ip=LOCK))
        self.assertEqual(exits.catalog()[0]["title"], "新闻")

    def test_select_reuse_then_delete(self):
        key = exits.save(self.spec, "我的出口", verified_ip=LOCK)
        editor = self.editor()
        editor.select_exit(key)
        self.assertEqual(editor.title(), "我的出口")
        self.assertEqual(editor.spec(), dict(self.spec, ip=LOCK))
        self.assertEqual(editor.remember(LOCK), key)
        self.assertTrue(editor.inputs.isHidden())
        self.assertTrue(all(not field.text() for field in editor.findChildren(QLineEdit)))
        with self.assertRaises(ValueError):
            editor.remember("8.8.8.8")
        exits.remove(key)
        with self.assertRaises(ValueError):
            editor.spec()
        with self.assertRaises(ValueError):
            editor.remember(LOCK)

    def test_library_links_to_wizard_and_confirms_removal(self):
        window = QWidget()
        self.addCleanup(window.deleteLater)
        window.busy = False
        window.head = Mock()
        window.new_chain = Mock()
        window.confirm = Mock(return_value=False)
        window.render = Mock()
        key = exits.save(self.spec)
        fixed_ui.show_library(window, QVBoxLayout(window))
        controls = {b.text(): b for b in window.findChildren(QPushButton)}
        for item in window.findChildren(QLabel):
            self.assertNotIn(HOST, item.text())
            self.assertNotIn("demo-pass", item.text())
        controls["创建线路…"].click()
        window.new_chain.assert_called_once_with(exit_id=key)
        controls["移除"].click()
        self.assertEqual(exits.get(key), self.spec)
        window.confirm.return_value = True
        controls["移除"].click()
        self.assertEqual(exits.catalog(), [])
        window.render.assert_called_once()


if __name__ == "__main__":
    unittest.main()
