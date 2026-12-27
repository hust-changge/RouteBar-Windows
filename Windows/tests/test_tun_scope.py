"""Offline constraints on the address-scoped helper. Does not request elevation."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import force
from routebar_win.tun_evidence import RouteMismatch
from routebar_win.__main__ import main

DEST = "1.1.1.1"
ROWS = [dict(path=r"C:\A\curl.exe", port=18300), dict(path=r"C:\B\curl.exe", port=18302)]


class Scope(unittest.TestCase):
    def test_only_probe_ipv4(self):
        cfg = force.build_policy(ROWS)
        with patch.object(force, "probe_targets", return_value=[DEST]), \
                patch.object(force, "_outbound", return_value=2), \
                patch.object(force.route_guard, "alias", return_value="Original"):
            force._scope_probe(cfg, DEST)
            with self.assertRaises(force._ERROR):
                force._scope_probe(cfg, "127.0.0.1")
        self.assertFalse(cfg["ipv6"])
        self.assertEqual(cfg["interface-name"], "Original")
        self.assertFalse(cfg["tun"]["auto-detect-interface"])
        self.assertEqual(cfg["tun"]["inet6-address"], [])
        self.assertEqual(cfg["tun"]["route-address"], [DEST + "/32"])
        self.assertFalse(cfg["tun"]["strict-route"])
        self.assertEqual(cfg["tun"]["dns-mode"], "disabled")
        self.assertNotIn("route-address", force.build_policy(ROWS)["tun"])

    def test_public_dns_only(self):
        addresses = [DEST, "127.0.0.1", "10.0.0.1", "224.0.0.1", "198.18.0.1", DEST]
        results = [(0, 0, 0, "", (address, 443)) for address in addresses]
        with patch.object(force.socket, "getaddrinfo", return_value=results):
            self.assertEqual(force.probe_targets(), [DEST])

    def test_route_may_appear_before_controller(self):
        controller, child = Mock(), Mock()
        child.poll.return_value = None
        controller.request.side_effect = [FileNotFoundError(), b'{"tun":{"enable":false}}',
                                          json.dumps(dict(tun=dict(enable=True, device=force.DEVICE)))]
        with patch.object(force, "_matching", return_value=True), patch.object(force.time, "sleep"):
            force._wait_for_controller(controller, child, "test", force.time.monotonic() + 5)
            self.assertEqual(controller.request.call_count, 3)
            controller.request.side_effect = PermissionError()
            with self.assertRaises(force._ERROR):
                force._wait_for_controller(controller, child, "test", force.time.monotonic() + 5)
            self.assertEqual(controller.request.call_count, 4)

    def test_both_split_routes_remain_external(self):
        with patch.object(force, "_interface", return_value=6):
            for indices, ok in [([6, 5, 5], True), ([6, 6, 5], False), ([6, 5, 6], False),
                                ([5, 5, 5], False), ([6, 5, None], False)]:
                with patch.object(force, "_outbound", side_effect=indices):
                    self.assertEqual(force._routed(DEST), ok)
            with patch.object(force, "_outbound", side_effect=[6, 6]):
                self.assertTrue(force._routed())

    def test_ignores_other_paths_ports_and_unrelated_flows(self):
        controller = Mock()
        meta = dict(type="Tun", network="tcp", processPath=ROWS[0]["path"], destinationPort="443", destinationIP=DEST)
        seen = set()
        for metadata, lane in [(dict(meta, type="HTTP"), "Lane18300"), (meta, "Lane18302"),
                               (dict(meta, destinationPort="80"), "Lane18300"), (meta, "Lane18300")]:
            controller.request.return_value = json.dumps(dict(connections=[dict(metadata=metadata, chains=[lane])]))
            if lane == "Lane18302":
                with self.assertRaises(RouteMismatch):
                    force._evidence(controller, {ROWS[0]["path"].casefold(): 18300}, DEST, seen)
                self.assertFalse(seen)
                continue
            force._evidence(controller, {ROWS[0]["path"].casefold(): 18300}, DEST, seen)
            self.assertEqual(len(seen), int(metadata == meta and lane == "Lane18300"))

    def test_rejects_paths_or_incomplete_sessions(self):
        for arg in ("..", r"C:\Temp", "G" * 32, "a" * 31):
            self.assertEqual(main(["--probe-session", arg, "c" * 32]), 2)
        self.assertEqual(main(["--probe-session"]), 2)

    def test_cannot_demote_probe_ticket_to_global(self):
        force.compat.prepare()
        force.HOST.touch()
        request = dict(token="ok", digest=force._digest(ROWS), agent=11, probe=DEST)
        with patch.object(force, "elevated", return_value=True), \
                patch.object(force.compat, "_read", return_value=request), \
                patch.object(force, "_preflight", return_value=(ROWS, force.build_policy(ROWS), 11)), \
                patch.object(force, "_serve") as serve:
            with self.assertRaises(force._ERROR):
                force.host("ok")
            with self.assertRaises(force._ERROR):
                force.host("ok", 300, probe_only=True)
            serve.assert_not_called()


if __name__ == "__main__":
    unittest.main()
