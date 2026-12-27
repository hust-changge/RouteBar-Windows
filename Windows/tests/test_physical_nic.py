"""Synthetic IP Helper tables and sockets only. No VPN or network access."""
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import ipaddress
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import physical_nic as nic


TARGET = "8.8.8.8"
PRIVATE_DETAILS = "10.4.3.2 00:11:22:33:44:55"


def sockaddr(address):
    ip = ipaddress.ip_address(address)
    row = nic._Sockaddr()
    if ip.version == 4:
        row.family = socket.AF_INET
        row.raw[4:8] = ip.packed
    else:
        row.family = socket.AF_INET6
        row.raw[8:24] = ip.packed
    return row


def interface(index=1, wifi=False):
    row = nic._Interface()
    row.guid[:] = bytes([index]) * 16
    row.index, row.luid = index, 100 + index
    row.alias, row.description = ("无线", "Wireless LAN") if wifi else ("有线", "Ethernet")
    row.flags, row.access = 5, 2
    row.kind, row.physical = (71, 9) if wifi else (6, 14)
    row.admin = row.oper = row.media = 1
    return row


def source(index=1, address=None):
    row = nic._Unicast()
    row.index, row.luid = index, 100 + index
    row.address = sockaddr(address or f"10.0.{index}.2")
    row.dad, row.prefix = 4, 24
    row.valid = row.preferred = 60
    return row


def target_network(prefix):
    return ipaddress.IPv4Network((TARGET, prefix), strict=False)


def route(index=1, network="0.0.0.0/0", gateway=None):
    row = nic._Route()
    row.index, row.luid, row.valid = index, 100 + index, 60
    net = ipaddress.ip_network(network)
    row.prefix.length = net.prefixlen
    row.prefix.address = sockaddr(net.network_address)
    row.hop = sockaddr(gateway or (f"10.0.{index}.1" if net.version == 4 else "fe80::1"))
    return row


def fake_socket(*args):
    sock = Mock()
    sock.getsockname.side_effect = lambda: sock.bind.call_args.args[0]
    sock.getsockopt.side_effect = lambda *_: int.from_bytes(sock.setsockopt.call_args.args[2], "big")
    return sock


class PhysicalNicTests(unittest.TestCase):
    def setUp(self):
        self.interfaces = [interface()]
        self.sources = [source()]
        self.routes = [route()]
        self.rows = self.mock(nic, "_rows", side_effect=self.table)
        self.best = self.mock(nic, "_best_route", side_effect=self.lookup)
        self.sockets = self.mock(nic.socket, "socket", side_effect=fake_socket)
        self.dns = self.mock(nic.socket, "getaddrinfo", side_effect=AssertionError)
        self.key = nic.list_adapters()[0]["id"]

    def mock(self, obj, method, **kwargs):
        p = patch.object(obj, method, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def table(self, query, kind, *args):
        return {nic._Interface: self.interfaces, nic._Unicast: self.sources, nic._Route: self.routes}[kind]

    @staticmethod
    def lookup(destination, link=None):
        index = link.index if link else 1
        return nic._path(route(index)), nic._ip(source(index).address)

    def connect(self, key=None):
        return nic.connect(key or self.key, TARGET, 443, 3.5)

    def unavailable(self, message):
        item, = nic.list_adapters()
        self.assertFalse(item["available"])
        self.assertIn(message, item["reason"])
        with self.assertRaises(ValueError) as error:
            nic.require(self.key)
        self.assertEqual(str(error.exception), item["reason"])
        with self.assertRaises(ValueError):
            self.connect()
        self.sockets.assert_not_called()
        self.best.assert_not_called()

    def add_wifi(self):
        self.interfaces.append(interface(2, wifi=True))
        self.sources.append(source(2))
        self.routes.append(route(2))
        return nic.list_adapters()[1]["id"]

    def test_only_local_metadata_and_stable_guid(self):
        item, = nic.list_adapters()
        self.assertRegex(self.key, r"^nic_[0-9a-f]{16}$")
        self.assertEqual(item, dict(id=self.key, name="有线", available=True, reason=""))
        self.assertIsNone(nic.require(self.key))
        self.interfaces[0].index = 11
        self.interfaces[0].luid = 999
        self.interfaces[0].alias = "改名"
        moved, = nic.list_adapters()
        self.assertEqual(moved["id"], self.key)
        self.assertFalse(moved["available"])
        self.interfaces[0].guid[0] = 77
        self.assertNotEqual(nic.list_adapters()[0]["id"], self.key)
        with self.assertRaisesRegex(ValueError, "未找到"):
            nic.require(self.key)
        self.best.assert_not_called()
        self.sockets.assert_not_called()
        self.dns.assert_not_called()

    def test_physical_evidence_and_tunnel_denylist(self):
        for attr, value in (("kind", 24), ("kind", 131), ("physical", 0), ("physical", 9),
                            ("tunnel", 1), ("medium", 16), ("flags", 0), ("flags", 4),
                            ("flags", 7), ("flags", 133), ("flags", 1), ("access", 3)):
            with self.subTest(field=attr, value=value):
                row = interface()
                setattr(row, attr, value)
                self.assertIsNone(nic._adapter(row))
        for name in ("TAP-Windows", "tun0", "CorpLink", "WireGuard", "飞连", "VirtualBox",
                     "VPN", "Hyper-V", "Wintun", "回环", "虚拟网卡", "Loopback"):
            with self.subTest(name=name):
                row = interface()
                row.description = name
                self.assertIsNone(nic._adapter(row))
        self.interfaces.append(interface(2, wifi=True))
        self.interfaces[-1].alias = "VPN"
        self.assertEqual(len(nic.list_adapters()), 1)

    def test_disconnected_and_unusable_sources(self):
        for key, value in (("oper", 2), ("admin", 2), ("media", 2), ("flags", 21)):
            self.interfaces[0] = interface()
            setattr(self.interfaces[0], key, value)
            self.unavailable("未连接")
        self.interfaces[0] = interface()
        for key, value in (("preferred", 0), ("valid", 0), ("skip", 1), ("dad", 3),
                           ("index", 2), ("luid", 102), ("prefix", 32)):
            self.sources = [source()]
            setattr(self.sources[0], key, value)
            self.unavailable("地址")
        for addr in ("0.0.0.0", "127.0.0.1", "169.254.2.3", "224.0.0.1", "10.0.1.255"):
            self.sources = [source(address=addr)]
            self.unavailable("地址")

    def test_missing_expired_or_off_link_gateways(self):
        self.routes = []
        self.unavailable("网关")
        self.routes = [route()]
        self.routes[0].valid = 0
        self.unavailable("网关")
        for gateway in ("10.0.1.2", "0.0.0.0", "10.0.1.255", "10.0.2.1", "127.0.0.1"):
            self.routes = [route(gateway=gateway)]
            self.unavailable("网关")

    def test_another_local_address_is_never_a_gateway_or_remote_target(self):
        self.sources.append(source(address="10.0.1.1"))
        self.unavailable("网关")
        self.sources[-1].skip = 1
        self.unavailable("网关")
        self.sources[-1] = source(9, TARGET)
        with self.assertRaisesRegex(ValueError, "专用"):
            self.connect()
        self.sockets.assert_not_called()
        self.best.assert_not_called()

    def test_corplink_both_families_and_unknown_upstreams(self):
        split = [route(9, n) for default in ("0.0.0.0/0", "::/0")
                 for n in ipaddress.ip_network(default).subnets()]
        self.routes = [route(), route(1, "::/0"), *split]
        self.unavailable("VPN")
        for row in split + [route(1, "0.0.0.0/2"), route(9, "2000::/3"), route(9), route(9, "::/0")]:
            self.routes = [route(), row]
            self.unavailable("VPN")
        self.routes = [route()] + [route(9, n) for n in ipaddress.ip_network("0.0.0.0/3").subnets()]
        self.unavailable("VPN")

    def test_unreadable_or_inconsistent_tables_fail_closed(self):
        self.routes[0].hop.family = 0
        self.unavailable("无法确认")
        self.interfaces.append(interface())
        self.assertEqual(nic.list_adapters(), [])
        self.rows.side_effect = OSError(PRIVATE_DETAILS)
        self.assertEqual(nic.list_adapters(), [])
        with self.assertRaisesRegex(ValueError, "无法确认") as e:
            nic.require(PRIVATE_DETAILS)
        self.assertNotIn(PRIVATE_DETAILS, str(e.exception))
        self.sockets.assert_not_called()

    def test_invalid_targets_rejected_without_lookup(self):
        self.rows.reset_mock()
        for ip in ("host.example", "::1", "::ffff:8.8.8.8", "127.1", "2130706433", " 8.8.8.8",
                   "10.1.2.3", "169.254.0.1", "100.64.0.1", "192.0.2.1", "224.0.0.1",
                   socket.inet_ntoa(bytes((192, 88, 99, 1))), "240.0.0.1", "0.0.0.0", "255.255.255.255", b"abcd", 134744072, None):
            with self.subTest(ip=ip), self.assertRaisesRegex(ValueError, "公网"):
                nic.connect(self.key, ip, 443, 5)
        for port, timeout in ((0, 1), (65536, 2), (True, 1), ("443", 1), (80, float("nan")),
                              (80, float("inf")), (80, None), (80, -1), (80, 0)):
            with self.assertRaises(ValueError):
                nic.connect(self.key, TARGET, port, timeout)
        self.rows.assert_not_called()
        self.best.assert_not_called()
        self.sockets.assert_not_called()
        self.dns.assert_not_called()

    def test_two_physical_defaults_and_explicit_binding(self):
        key = self.add_wifi()
        self.routes.extend([route(1, "::/0"), route(9, "10.20.0.0/16"), route(9, "224.0.0.0/4")])
        nic.require(key)
        sock = self.connect(key)
        self.sockets.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        self.assertEqual(sock.method_calls, [
            call.settimeout(3.5), call.setsockopt(socket.IPPROTO_IP, 31, b"\0\0\0\2"),
            call.bind(("10.0.2.2", 0)), call.getsockopt(socket.IPPROTO_IP, 31), call.getsockname(),
            call.connect((TARGET, 443)), call.getsockopt(socket.IPPROTO_IP, 31),
            call.getsockname(), call.setblocking(True)])
        dest = ipaddress.IPv4Address(TARGET)
        self.assertEqual(self.best.call_args_list[:2], [call(dest, None), call(dest, nic._Link(102, 2))])
        self.dns.assert_not_called()

    def test_specific_route_even_on_selected_physical_interface(self):
        for row in (route(1, target_network(32)), route(9, target_network(8))):
            self.routes = [route(), row]
            with self.assertRaisesRegex(ValueError, "专用"):
                self.connect()
        self.sockets.assert_not_called()

    def test_natural_and_pinned_routes_must_match_live_evidence(self):
        key = self.add_wifi()
        ordinary = self.lookup(None)
        for row, addr in ((route(1, target_network(16)), source()), (route(9), source(9)),
                          (route(gateway="10.0.1.3"), source()), (route(), source(2))):
            self.best.side_effect = [(nic._path(row), nic._ip(addr.address))]
            with self.assertRaisesRegex(ValueError, "专用"):
                self.connect(key)
        self.best.side_effect = [ordinary, ordinary]
        with self.assertRaisesRegex(ValueError, "专用"):
            self.connect(key)
        self.best.side_effect = OSError(PRIVATE_DETAILS)
        with self.assertRaises(OSError) as e:
            self.connect()
        self.assertNotIn(PRIVATE_DETAILS, str(e.exception))
        self.sockets.assert_not_called()

    def test_route_changes_between_validation_bind_and_handshake(self):
        nic.require(self.key)
        self.routes.append(route(9, "::/1"))
        with self.assertRaises(ValueError):
            self.connect()
        self.sockets.assert_not_called()
        for op in ("bind", "connect"):
            self.routes = [route()]
            sock = fake_socket()
            self.sockets.side_effect = [sock]
            getattr(sock, op).side_effect = lambda *_: self.routes.append(route(9, target_network(24)))
            with self.assertRaises(ValueError):
                self.connect()
            sock.close.assert_called_once()
            if op == "bind":
                sock.connect.assert_not_called()

    def test_no_retry_or_error_detail_leak(self):
        for op in ("settimeout", "setsockopt", "bind", "connect", "getsockopt", "getsockname",
                   "setblocking"):
            with self.subTest(method=op):
                sock = fake_socket()
                self.sockets.side_effect = [sock]
                self.sockets.reset_mock()
                getattr(sock, op).side_effect = OSError(PRIVATE_DETAILS)
                with self.assertRaises(OSError) as e:
                    self.connect()
                self.assertNotIn(PRIVATE_DETAILS, str(e.exception))
                self.assertNotIn(TARGET, str(e.exception))
                self.sockets.assert_called_once()
                sock.close.assert_called_once()
        sock = fake_socket()
        self.sockets.side_effect = [sock]
        sock.getsockname.side_effect = [("10.0.2.2", 1234)]
        with self.assertRaisesRegex(ValueError, "变化"):
            self.connect()
        sock.close.assert_called_once()
        sock.connect.assert_not_called()
        sock = fake_socket()
        self.sockets.side_effect = [sock]
        sock.getsockopt.side_effect = [1, 0]
        with self.assertRaisesRegex(ValueError, "变化"):
            self.connect()
        sock.connect.assert_called_once()
        sock.close.assert_called_once()

    def test_simultaneous_connections_do_not_share_adapter_state(self):
        wifi = self.add_wifi()
        with ThreadPoolExecutor(max_workers=4) as pool:
            sockets = list(pool.map(self.connect, [self.key, wifi] * 6))
        self.assertEqual([s.bind.call_args.args[0][0] for s in sockets], ["10.0.1.2", "10.0.2.2"] * 6)


class NativeTableTests(unittest.TestCase):
    def test_natural_and_constrained_ip_helper_queries(self):
        destination = ipaddress.IPv4Address(TARGET)
        seen = []

        def query(luid, index, src, dst, options, out_route, out_source):
            seen.append(c.cast(luid, c.POINTER(c.c_uint64))[0] if luid else None)
            self.assertEqual((index, src, options), (0, None, 0))
            self.assertEqual(nic._ip(c.cast(dst, c.POINTER(nic._Sockaddr))[0]), destination)
            chosen = 2 if luid else 1
            c.cast(out_route, c.POINTER(nic._Route))[0] = route(chosen)
            c.cast(out_source, c.POINTER(nic._Sockaddr))[0] = source(chosen).address
            return 0

        with patch.object(nic, "_best", side_effect=query):
            natural, src = nic._best_route(destination)
            self.assertEqual((natural.link.index, str(src)), (1, "10.0.1.2"))
            pinned, src = nic._best_route(destination, nic._Link(102, 2))
            self.assertEqual((pinned.link.index, str(src)), (2, "10.0.2.2"))
        self.assertEqual(seen, [None, 102])
        with patch.object(nic, "_best", return_value=1168), self.assertRaises(OSError):
            nic._best_route(destination)

    def test_copy_before_release_and_reject_corrupt_counts(self):
        data = c.create_string_buffer(8 + c.sizeof(nic._Interface))
        count = c.c_uint32.from_buffer(data)
        count.value = 1
        first = nic._Interface.from_buffer(data, 8)
        first.index = 42

        def query(out):
            c.cast(out, c.POINTER(c.c_void_p))[0] = c.addressof(data)
            return 0

        with patch.object(nic, "_free") as free:
            result = nic._rows(query, nic._Interface)
            first.index = 0
            self.assertEqual(result[0].index, 42)
            count.value = 0xffffffff
            with self.assertRaises(OSError):
                nic._rows(query, nic._Interface)
            self.assertEqual(free.call_count, 2)


if __name__ == "__main__":
    unittest.main()
