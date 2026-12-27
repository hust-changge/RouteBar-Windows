"""Do not change a route, activate a TUN, or prompt for UAC."""
import ipaddress
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import route_guard as guard

V4 = ipaddress.IPv4Network("0.0.0.0/0")
V6 = ipaddress.IPv6Network("::/0")
NORMAL = [(V4, 15), (V6, 15)]


class Guard(unittest.TestCase):
    def test_single_upstream_and_local_networks(self):
        self.assertFalse(guard.conflict(NORMAL + [(ipaddress.ip_network("192.168.1.0/24"), 20)]))
        self.assertFalse(guard.conflict([(V4, 15)]))

    def test_vpn_preserves_both_defaults_but_takes_both_halves(self):
        for prefix in (V4, V6):
            with self.subTest(prefix=prefix):
                self.assertTrue(guard.conflict(NORMAL + [(half, 8) for half in prefix.subnets()]))
                self.assertTrue(guard.conflict(NORMAL + [(part, 8) for part in prefix.subnets(2)]))
        self.assertTrue(guard.conflict(NORMAL + [(ipaddress.ip_network("2000::/3"), 8)]))

    def test_missing_or_ambiguous_defaults(self):
        for entries in ([], [(V6, 2)], NORMAL + [(V4, 1)], [(V4, 1), (V6, 2)]):
            self.assertTrue(guard.conflict(entries))

    def test_errors_are_closed_and_redacted(self):
        with patch.object(guard, "routes", side_effect=OSError("secret-adapter")):
            message = guard.reason()
            self.assertTrue(message)
            self.assertNotIn("secret-adapter", message)

    def test_interface_missing(self):
        with self.assertRaises(OSError):
            guard.alias(0)


if __name__ == "__main__":
    unittest.main()
