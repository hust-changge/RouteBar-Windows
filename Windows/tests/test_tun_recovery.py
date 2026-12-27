"""Offline recovery checks. The OS query and all proxy reads are mocked."""
from copy import deepcopy
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tun_recovery as recovery


class Recovery(unittest.TestCase):
    target = "192.0.2.10"

    def setUp(self):
        routes = [str(prefix) for default in map(ipaddress.ip_network, ("0.0.0.0/0", "::/0"))
                  for prefix in (default, *default.subnets())]
        self.state = {
            "routes": [dict(DestinationPrefix=prefix, InterfaceIndex=7, RouteMetric=1)
                       for prefix in [*routes, "2000::/3", "192.0.2.0/24"]],
            "adapters": [dict(InterfaceAlias=name, Status="Up") for name in ("TAP", "Tailscale")],
            "interfaces": [dict(InterfaceAlias="TAP", InterfaceMetric=2, AddressFamily=2)],
            "dns": [dict(InterfaceAlias="TAP", AddressFamily=2, ServerAddresses=["192.0.2.1", "192.0.2.2"]),
                    dict(InterfaceAlias="TAP", AddressFamily=23, ServerAddresses=["2001:db8::a"])],
        }
        self.proxy = {"flags": 1, "pac": "https://private.example.invalid/demo"}
        self.read = self.enterContext(patch.object(recovery, "_read", return_value=self.state))
        self.enterContext(patch.object(recovery.sysproxy, "read", return_value=self.proxy))
        self.before = recovery.snapshot(self.target)

    def changes(self):
        return recovery.compare(self.before, recovery.snapshot(self.target))

    def test_order_and_unrelated_routes_are_ignored(self):
        for entries in self.state.values():
            entries.reverse()
        self.state["routes"].append(dict(DestinationPrefix="192.0.2.20/32"))
        self.assertEqual(self.changes(), [])
        self.assertFalse(self.before["tun_present"])
        for value in ["192.0.2", "private.example", "Tailscale", "2001:db8"]:
            self.assertNotIn(value, json.dumps(self.before))

    def test_routes_and_both_network_halves(self):
        for row in self.state["routes"]:
            row["RouteMetric"] += 1
            category = "ipv6_routes" if ":" in row["DestinationPrefix"] else "ipv4_routes"
            self.assertEqual(self.changes(), [category])
            row["RouteMetric"] -= 1
        self.state["routes"].append(dict(DestinationPrefix=self.target + "/32"))
        self.assertEqual(self.changes(), ["ipv4_routes"])

    def test_dns_preference_and_proxy(self):
        self.state["dns"][0]["ServerAddresses"].reverse()
        self.proxy["pac"] = "private"
        self.assertEqual(self.changes(), ["dns", "proxy"])

    def test_existing_adapter_and_leftover_tun(self):
        self.state["adapters"][1]["Status"] = "Disconnected"
        self.state["interfaces"][0]["InterfaceMetric"] = 11
        self.assertEqual(self.changes(), ["adapters", "interfaces"])
        self.state["interfaces"].append(dict(InterfaceAlias="routebartun"))
        self.assertTrue(recovery.snapshot(self.target)["tun_present"])
        self.assertIn("tun_present", self.changes())

    def test_query_failure_hidden_and_incomplete_data_rejected(self):
        self.read.side_effect = subprocess.TimeoutExpired("secret", 15)
        with self.assertRaisesRegex(RuntimeError, "^Windows network snapshot unavailable$"):
            recovery.snapshot(self.target)
        self.read.side_effect = None
        self.state["dns"] = []
        with self.assertRaises(RuntimeError):
            recovery.snapshot(self.target)
        partial = deepcopy(self.before)
        del partial["proxy"]
        self.assertEqual(recovery.compare(partial, partial), ["proxy"])
        self.assertNotIn("secret", str(recovery.compare({}, {"secret": 1})))

    def test_invalid_destination_never_reaches_shell(self):
        self.read.reset_mock()
        with self.assertRaises(RuntimeError):
            recovery.snapshot("example.invalid")
        self.read.assert_not_called()


if __name__ == "__main__":
    unittest.main()
