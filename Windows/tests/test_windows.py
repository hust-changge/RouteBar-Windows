"""Isolated tests for the Windows adapters. No network, core or system change."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HOME = tempfile.mkdtemp(prefix="routebar-test-")
os.environ["ROUTEBAR_HOME"] = HOME
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import agent, apps, compat, globalgate, service, sysproxy, win32  # noqa: E402
lanes, subscriptions, vault = compat.lanes, compat.subscriptions, compat.vault

FEED = """
port: 7890
proxies:
  - {name: 新加坡 01, type: trojan, server: sg.example.com, port: 443, password: 2024-01-01, sni: sg.example.com}
  - {name: 美国 02, type: anytls, server: us.example.com, port: 8443, password: secret-value}
  - {name: reality, type: vless, server: x.example.com, port: 443, uuid: 11111111-1111-1111-1111-111111111111, reality-opts: {public-key: a}}
"""


class Base(unittest.TestCase):
    def setUp(self):
        compat.prepare()
        for path in (*subscriptions.ROOT.glob("*.json"), apps.FILE, globalgate.STATE,
                     globalgate.PROFILE, globalgate.CHOICE):
            path.unlink(missing_ok=True)


class Storage(Base):
    def test_lock_excludes_and_releases(self):
        path = Path(HOME) / "lock"
        with path.open("a") as one, path.open("a") as two:
            win32.flock(one, win32.LOCK_EX | win32.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                win32.flock(two, win32.LOCK_SH | win32.LOCK_NB)
            path.read_bytes()  # content stays readable
        with path.open("a") as three:
            win32.flock(three, win32.LOCK_EX | win32.LOCK_NB)

    def test_seal_is_bound_to_purpose_and_tamper_evident(self):
        payload = {"password": "demo-password", "name": "机密"}
        box = vault.seal(payload, "lane.17900.config.yaml")
        for value in payload.values():
            self.assertNotIn(value, json.dumps(box, ensure_ascii=False))
        self.assertEqual(vault.open_sealed(box, "lane.17900.config.yaml"), payload)
        with self.assertRaises(vault.VaultError):
            vault.open_sealed(box, "lane.17902.config.yaml")
        broken = dict(box, payload=box["payload"][:-8] + "AAAAAAA=")
        with self.assertRaises(vault.VaultError):
            vault.open_sealed(broken, "lane.17900.config.yaml")

    def test_concurrent_replace_and_read(self):
        path, stop, errors = Path(HOME) / "status", threading.Event(), []
        compat._write(path, {"n": 0})

        def reader():
            while not stop.is_set():
                try:
                    compat._read(path)
                except Exception as exc:
                    errors.append(exc)
                time.sleep(0.002)  # far busier than the real 200 ms polling
        threads = [threading.Thread(target=reader, daemon=True) for _ in range(3)]
        [t.start() for t in threads]
        try:
            for n in range(200):
                compat._write(path, {"n": n})
        finally:
            stop.set()
            [t.join(5) for t in threads]
        self.assertEqual(errors, [])


class Feeds(Base):
    def test_import_is_sealed_and_filtered(self):
        sid = subscriptions.add("机场", text=FEED)
        raw = (subscriptions.ROOT / (sid + ".json")).read_text()
        self.assertNotIn("secret-value", raw)
        row, = subscriptions.catalog()
        self.assertEqual([n["name"] for n in row["nodes"]], ["新加坡 01", "美国 02"])
        node = subscriptions.node(row["nodes"][0]["id"])
        self.assertEqual(node["password"], "2024-01-01")

    def test_unsafe_yaml_rejected(self):
        for text in ("a: &x 1\nproxies: [*x]", "proxies: []\n---\nproxies: []",
                     "proxies: !!python/object/apply:os.system ['x']", "proxies: " + "[" * 60 + "]" * 60, "x: 1"):
            with self.assertRaises(subscriptions._Error, msg=text):
                subscriptions._extract(text)

    def test_plain_http_rejected(self):
        with self.assertRaises(subscriptions._Error):
            subscriptions.add("x", url="http://example.com/a")


class Lanes(Base):
    def test_direct_and_chained_configuration(self):
        subscriptions.add("机场", text=FEED)
        first, second = [n["id"] for n in subscriptions.catalog()[0]["nodes"]]
        _, cfg = lanes._configuration(dict(name="直出", exitNodeID=first), 17900)
        self.assertEqual(cfg["proxy-groups"][0]["proxies"], ["REJECT", "Exit"])
        self.assertEqual(cfg["rules"][-1], "MATCH,Gate")
        info, cfg = lanes._configuration(dict(name="家宽", kind="socks5", host="198.51.100.7", port=1080, ip="8.8.8.8",
                                              relay="node", nodeID=first, backupNodeIDs=[second]), 17902)
        self.assertEqual(info["relayCount"], 2)
        self.assertEqual(lanes.routing.pool(cfg), ["Relay", "Standby1"])

    def test_unported_command_fails_closed(self):
        with self.assertRaises(subprocess.CalledProcessError):
            lanes._command(["/bin/launchctl"], 1)


class Proxy(Base):
    before = dict(flags=sysproxy.DIRECT | sysproxy.DETECT, server="old:1", bypass="corp.example;<local>", pac="")

    def setUp(self):
        super().setUp()
        self.now = dict(self.before)
        for target, value in ((sysproxy, dict(read=lambda c=None: dict(self.now), write=lambda s, c=None: self.now.update(s),
                                              set_startup=mock.Mock())),
                              (globalgate, dict(_load=lambda port, bypass, routes: compat._write(globalgate.FOLDER / "profile.json", {}),
                                                _bound=lambda: True))):
            patcher = mock.patch.multiple(target, **value)
            patcher.start()
            self.addCleanup(patcher.stop)
        globalgate.FOLDER.mkdir(exist_ok=True)

    def test_enable_then_restore_exactly(self):
        globalgate.enable(17900, [])
        self.assertEqual(self.now["server"], globalgate.SERVER)
        self.assertIn("corp.example", self.now["bypass"])
        self.assertTrue(globalgate.status()["enabled"])
        self.assertFalse(globalgate.disable())
        self.assertEqual(self.now, self.before)
        self.assertFalse(globalgate.owned())

    def test_foreign_change_is_preserved(self):
        globalgate.enable(17900, [])
        self.now["server"] = "127.0.0.1:7897"
        self.assertTrue(globalgate.disable())
        self.assertEqual(self.now["server"], "127.0.0.1:7897")

    def test_refuses_active_foreign_proxy(self):
        self.now["flags"] = sysproxy.PROXY
        with self.assertRaises(lanes._Error):
            globalgate.enable(17900, [])
        self.assertFalse(globalgate.owned())

    def test_rules_keep_bound_apps_on_their_own_lane(self):
        cfg = globalgate.build(17900, globalgate.LAN, [("C:\\A,b (x)\\", False, 17902)])
        rule, = [r for r in cfg["rules"] if r.endswith("Lane17902")]
        self.assertEqual(rule.count(","), 2)
        self.assertEqual(cfg["rules"][-1], "MATCH,Lane17900")
        self.assertIn("IP-CIDR,172.16.0.0/16,DIRECT,no-resolve", cfg["rules"])


STUB = r"""
using System; using System.IO;
class P { static void Main(string[] a) {
  File.WriteAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "out.txt"),
    string.Join("\n", a) + "\nENV=" + Environment.GetEnvironmentVariable("HTTPS_PROXY"));
  System.Threading.Thread.Sleep(20000); } }
"""


class Applications(Base):
    def stub(self, chromium):
        folder = Path(tempfile.mkdtemp(prefix="routebar-app-"))
        (folder / "s.cs").write_text(STUB)
        csc = Path(os.environ["SYSTEMROOT"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
        subprocess.run([str(csc), "/nologo", f"/out:{folder / 'Demo App.exe'}", str(folder / "s.cs")],
                       check=True, stdout=subprocess.DEVNULL)
        if chromium:
            (folder / "chrome_100_percent.pak").touch()
        return folder / "Demo App.exe"

    def kill(self, exe):
        for p in win32.processes():
            if p.path.lower() == str(exe).lower():
                os.kill(p.pid, 9)
        time.sleep(0.3)

    def test_forced_launch_and_status(self):
        exe = self.stub(True).resolve()
        self.addCleanup(self.kill, exe)
        row = apps.assign(dict(path=str(exe)), 17900, strict=False)
        self.assertTrue(row["forced"])
        apps.launch(row["id"])
        time.sleep(1)
        self.assertIn(apps.flag(17900), (exe.parent / "out.txt").read_text())
        state, = apps.status()
        self.assertTrue(state["running"])
        self.assertEqual(state["warning"], "")
        with self.assertRaises(lanes._Error):
            apps.assign(dict(id=row["id"]), 17902)
        self.kill(exe)
        outside = subprocess.Popen([str(exe)])
        time.sleep(1)
        self.assertIn("未经 RouteBar 启动", apps.status()[0]["warning"])
        self.kill(exe)
        outside.wait(timeout=5)
        apps.assign(dict(id=row["id"]), 0)
        self.assertEqual(apps.load(), [])

    def test_environment_only_launch(self):
        exe = self.stub(False).resolve()
        self.addCleanup(self.kill, exe)
        row = apps.assign(dict(path=str(exe)), 17900, strict=False)
        self.assertFalse(row["forced"])
        apps.launch(row["id"])
        time.sleep(1)
        text = (exe.parent / "out.txt").read_text()
        self.assertIn("ENV=http://127.0.0.1:17900", text)
        self.assertNotIn("--proxy-server", text)

    def test_system_programs_refused(self):
        with self.assertRaises(lanes._Error):
            apps.describe(dict(path=r"C:\Windows\System32\curl.exe"))

    def test_packaged_matcher(self):
        rule = apps._matcher(dict(aumid="Claude_pzs8sxrjxfjjc!Claude", package="Claude", publisher="pzs8sxrjxfjjc"))
        self.assertTrue(rule.match(r"C:\Program Files\WindowsApps\Claude_1.2.3.4_x64__pzs8sxrjxfjjc\app\Claude.exe"))
        self.assertFalse(rule.match(r"C:\Program Files\WindowsApps\Claude_1.2.3.4_x64__other\app\Claude.exe"))


if __name__ == "__main__":
    unittest.main()
