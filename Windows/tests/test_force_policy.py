"""Check the TUN configuration without activating an adapter or using the network."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

WINDOWS = Path(__file__).resolve().parents[1]
CORE = WINDOWS.parent / "build/Engine-Windows/mihomo.exe"
sys.path.insert(0, str(WINDOWS))
from routebar_win.force_policy import build_policy


APP = r"C:\Program Files (x86)\示例 [1]+\app.exe"
SECOND = r"D:\Apps\app.EXE"


def binding(path=APP, port=18080, **extra):
    return dict(path=path, port=port, **extra)


class ForcePolicyTests(unittest.TestCase):
    def test_tcp_only_matches_the_full_executable_not_its_folder_or_name(self):
        policy = build_policy([binding(), binding(SECOND, 18082)])
        self.assertEqual(policy["find-process-mode"], "always")
        self.assertEqual(policy["mode"], "rule")
        self.assertEqual(policy["sub-rules"], {"RouteBarTCP": [
            f"PROCESS-PATH,{APP},Guard18080", f"PROCESS-PATH,{SECOND},Guard18082",
        ]})
        self.assertEqual(policy["rules"], [
            "SUB-RULE,(NETWORK,tcp),RouteBarTCP",
            f"PROCESS-PATH,{APP},REJECT", f"PROCESS-PATH,{SECOND},REJECT",
            "MATCH,DIRECT",
        ])
        self.assertFalse(policy["profile"]["store-selected"])
        self.assertEqual(policy["proxy-groups"], [
            dict(name=f"Guard{p}", type="select", proxies=[f"Lane{p}", "REJECT"])
            for p in (18080, 18082)])

    def test_shared_lane_uses_one_local_http_proxy(self):
        rows = [binding(SECOND, 18898), binding(port=18898), binding(r"E:\App.exe", 17900)]
        self.assertEqual(build_policy(rows)["proxies"], [
            dict(name=f"Lane{port}", server="127.0.0.1", type="http", port=port, udp=False)
            for port in (17900, 18898)
        ])

    def test_dual_stack_tun_without_dns_takeover_or_extra_listeners(self):
        policy = build_policy([binding()])
        self.assertTrue(policy["ipv6"])
        self.assertFalse(policy["allow-lan"])
        self.assertFalse(policy["external-controller"])
        self.assertFalse(policy["dns"]["enable"])
        self.assertEqual(policy["log-level"], "silent")
        self.assertFalse(set(policy) & {"listeners", "port", "mixed-port", "socks-port"})
        tun = policy["tun"]
        self.assertEqual(tun["device"], "RouteBarTun")
        self.assertTrue(tun["enable"] and tun["auto-route"] and tun["auto-detect-interface"])
        self.assertFalse(tun["strict-route"])
        self.assertEqual(tun["dns-mode"], "disabled")
        self.assertFalse(tun["dns-hijack"])

    def test_extra_metadata_is_ignored_and_inputs_are_immutable(self):
        rows = [binding(name="private value", id=1234, forced=False, proxy="DIRECT")]
        original = copy.deepcopy(rows)
        first = build_policy(rows)
        self.assertNotIn("private value", json.dumps(first))
        first["proxies"].clear()
        first["tun"]["enable"] = False
        self.assertEqual(rows, original)
        self.assertEqual(build_policy(rows), build_policy([binding()]))

    def test_reject_invalid_or_partial_assignments_and_duplicates(self):
        for rows in (None, [], {}, [None], [{}], [binding(), {"aumid": "Example!app"}],
                     [binding(aumid="Example!app")], [binding(), binding(APP.upper(), 18082)]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                build_policy(rows)

    def test_no_rule_injection_aliases_or_system_components(self):
        for path in (None, 42, "", "app.exe", r"\app.exe", r"C:app.exe",
                     r"\\server\shared\app.exe", r"\\?\C:\app.exe", r"C:\Apps\app.exe:app.exe",
                     r"C:\Apps\\test.exe", r"C:\Apps\..\test.exe", r"C:\Apps\.\test.exe",
                     r"C:\Apps\app.dll", r"C:\Apps\*.exe", r"C:\Apps\con.exe",
                     r"C:\Apps.\test.exe", r"C:\Apps \test.exe", r"C:\Apps\secret,DIRECT,app.exe",
                     "C:\\secret\na.exe", "C:\\secret\u2028a.exe", "C:\\secret\0a.exe",
                     r"C:\Windows\System32\app.exe", r"D:\WindowsApps\app.exe",
                     r"D:\RouteBar.exe", r"D:\tools\MiHoMo.exe", r"D:\verge-mihomo.exe"):
            with self.subTest(path=path), self.assertRaises(ValueError) as raised:
                build_policy([binding(), binding(path, 18082)])
            self.assertNotIn("secret", str(raised.exception))

    def test_no_invalid_odd_or_reserved_ports(self):
        for port in (None, False, "18080", 18080.0, 17898, 17952, 17954, 18081, 18900):
            with self.subTest(port=port), self.assertRaises(ValueError):
                build_policy([binding(), binding(SECOND, port)])

    def test_bundled_engine_parses_without_starting(self):
        if not CORE.is_file():
            self.skipTest("Run Windows/fetch_engine.py to enable the bundled core check.")
        policy = build_policy([binding(), binding(SECOND, 18082)])
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "config.yaml"
            config.write_text(json.dumps(policy, ensure_ascii=False), encoding="utf-8")
            result = subprocess.run([str(CORE), "-t", "-d", tmp, "-f", str(config)], cwd=tmp,
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
