"""Synthetic adapter/route evidence. Never start a VPN, change routes or contact the intranet."""
import ctypes as c
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

WINDOWS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WINDOWS))
from routebar_win import apps, force_policy, globalgate, office, office_names, office_native as native, route_guard

UP = native.Adapter(13, 14, True, True)
DOWN = native.Adapter(2, 2, False, False)
DEFAULT = [(ipaddress.ip_network(prefix), 7) for prefix in ("0.0.0.0/0", "::/0")]
V4 = [(half, 13) for half in DEFAULT[0][0].subnets()]
V6 = [(half, 14) for half in DEFAULT[1][0].subnets()]


class Evidence(unittest.TestCase):
    def test_idle_client_and_disconnected_adapter(self):
        for client, service, adapters, state, vpn in [
            (False, False, [], "not_running", False),
            (True, False, [], "running", None),
            (False, True, [], "running", None),
            (True, True, [DOWN], "disconnected", False),
            (False, True, [DOWN], "disconnected", False),
            (True, None, [DOWN], "unknown", None),
            (None, None, None, "unknown", None),
        ]:
            with self.subTest(state=state):
                report = office.evaluate(client, service, adapters, DEFAULT)
                self.assertEqual(report["state"], state)
                self.assertIs(report["vpn_connected"], vpn)
                self.assertIsNone(report["dns_configured"])
                self.assertFalse(report["intranet_tested"])

    def test_repeated_reads_follow_connect_disconnect_without_saved_state(self):
        with patch.object(native, "client_running", return_value=True), \
                patch.object(native, "service_running", return_value=True), \
                patch.object(native, "adapters", side_effect=[[DOWN], [DOWN, UP], [DOWN]]), \
                patch.object(route_guard, "routes", side_effect=[DEFAULT, DEFAULT + V4 + V6, DEFAULT]):
            first, live, last = office.status(), office.status(), office.status()
        self.assertEqual(first, last)
        self.assertFalse(first["full_tun_guard_blocked"])
        self.assertEqual(live["state"], "connected")
        self.assertTrue(live["dns_configured"])
        self.assertTrue(live["full_tun_guard_blocked"])
        self.assertEqual(live["route_scope"], "dual")

    def test_no_cross_adapter_or_cross_family_evidence(self):
        foreign = [(net, 14 if net.version == 4 else 13) for net, _ in V4 + V6]
        self.assertEqual(office.evaluate(True, True, [UP], DEFAULT + foreign)["state"], "degraded")
        other = office.evaluate(True, True, [], DEFAULT + V4 + V6)
        self.assertEqual(other["route_scope"], "none")
        self.assertIsNone(other["vpn_connected"])
        self.assertTrue(other["full_tun_guard_blocked"])
        multiple = office.evaluate(True, True, [UP, native.Adapter(5, 5, True, False)], V4 + V6)
        self.assertEqual(multiple["state"], "degraded")
        self.assertIsNone(multiple["vpn_connected"])

    def test_scope_requires_full_coverage_for_wide_route(self):
        for routes, scope in [(V4, "ipv4"), (V6, "ipv6"), (V4 + V6, "dual"), (V4[:1], "split"),
                              ([(ipaddress.ip_network("2000::/3"), 14)], "ipv6"),
                              ([(ipaddress.ip_network("10.8.0.0/16"), 13)], "split"),
                              ([(ipaddress.ip_network("fe80::/64"), 14)], "none")]:
            with self.subTest(scope=scope):
                data = office.evaluate(True, True, [UP], DEFAULT + routes)
                self.assertEqual(data["route_scope"], scope)
                self.assertIs(data["vpn_connected"], None if scope == "none" else True)
                self.assertTrue(data["full_tun_guard_blocked"])

    def test_missing_service_or_bad_snapshot_cannot_claim_connected(self):
        for service in [None, False]:
            self.assertIsNone(office.evaluate(True, service, [UP], DEFAULT + V4)["vpn_connected"])
        with patch.object(native, "client_running", return_value=True), \
                patch.object(native, "service_running", return_value=True), \
                patch.object(native, "adapters", side_effect=OSError("private-network-name")), \
                patch.object(route_guard, "routes", return_value=DEFAULT):
            data = office.status()
            self.assertEqual(data["state"], "unknown")
            self.assertTrue(data["full_tun_guard_blocked"])
            self.assertNotIn("private", json.dumps(data))
            self.assertIsNone(data["vpn_connected"])
            self.assertTrue(route_guard.reason())

    def test_preflight_protects_a_split_tunnel_even_without_half_defaults(self):
        self.assertFalse(route_guard.conflict(DEFAULT))
        self.assertTrue(route_guard.full_tun_conflict(DEFAULT, [UP]))
        self.assertFalse(route_guard.full_tun_conflict(DEFAULT, [DOWN]))
        self.assertTrue(route_guard.full_tun_conflict(DEFAULT + V4, []))

    def test_process_protection_at_three_entry_points(self):
        policy = globalgate.build(17900, [])
        for name in office_names.EXECUTABLES:
            self.assertIn(name.casefold(), apps.BLOCKED)
            self.assertIn(f"PROCESS-NAME,{name},DIRECT", policy["rules"][:-1])
            with self.assertRaises(ValueError):
                force_policy.build_policy([dict(path="C:\\Apps\\" + name, port=17900)])

    def test_cli_reads_without_creating_a_profile(self):
        with tempfile.TemporaryDirectory() as temp:
            profile = Path(temp) / "absent"
            result = subprocess.run([sys.executable, "-IB", str(WINDOWS / "run.py"), "office"],
                                    capture_output=True, env=dict(os.environ, ROUTEBAR_HOME=str(profile)),
                                    timeout=12, check=True)
            self.assertFalse(profile.exists())
            data = json.loads(result.stdout)
            self.assertFalse(data["intranet_tested"])
            self.assertEqual(set(data), {"state", "corplink_running", "service_running", "adapter_up",
                                        "route_scope", "vpn_connected", "dns_configured",
                                        "intranet_tested", "full_tun_guard_blocked"})


class NativeTests(unittest.TestCase):
    def test_tap_alone_is_not_corplink(self):
        self.assertFalse(native._labelled("Work", "TAP-Windows Adapter V9", 6))
        self.assertFalse(native._labelled("notCorpLink", "TAP-Windows Adapter V9", 6))
        self.assertFalse(native._labelled("CorpLink", "Ethernet", 6))
        self.assertTrue(native._labelled("CorpLink TAP-Windows6", "TAP-Windows Adapter V9", 6))
        self.assertTrue(native._labelled("飞连", "Wintun Userspace Tunnel", 131))

    def test_dns_does_not_count_placeholder_or_inactive(self):
        buf = c.create_string_buffer(128)
        ptr = c.addressof(buf)
        item = native._Dns.from_buffer(buf)
        item.length, item.address, item.size = c.sizeof(item), ptr + 56, 28
        c.c_ushort.from_address(item.address).value = socket.AF_INET6
        for address, expect in [("fec0:0:0:ffff::1", False), ("::", False), ("2001:db8::1", True)]:
            c.memmove(item.address + 8, ipaddress.ip_address(address).packed, 16)
            self.assertIs(native._dns_set(buf, ptr), expect)
        item.address = ptr + 125
        with self.assertRaises(OSError):
            native._dns_set(buf, ptr)

    def test_cyclic_adapter_list_fails_closed(self):
        buf = c.create_string_buffer(c.sizeof(native._Adapter))
        row = native._Adapter.from_buffer(buf)
        row.length = c.sizeof(row)
        row.next = c.addressof(buf)
        with self.assertRaises(OSError):
            list(native._rows(buf, row.next, native._Adapter))

    def test_service_access_is_read_only_and_handles_are_released(self):
        with patch.object(native, "_open_scm", return_value=11) as scm, \
                patch.object(native, "_open_service", return_value=12) as service, \
                patch.object(native, "_query", return_value=False), \
                patch.object(native, "_close") as close:
            with self.assertRaises(OSError):
                native.service_running()
            scm.assert_called_once_with(None, None, 1)
            self.assertEqual(service.call_args.args[-1], 4)
            self.assertEqual([entry.args[0] for entry in close.call_args_list], [12, 11])
