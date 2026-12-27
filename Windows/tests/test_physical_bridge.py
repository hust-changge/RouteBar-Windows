"""Offline SOCKS5 tests. All successful dials end in a local socket pair."""
import base64
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

WINDOWS = Path(__file__).resolve().parents[1]
CORE = WINDOWS.parent / "build/Engine-Windows/mihomo.exe"
sys.path.insert(0, str(WINDOWS))
from routebar_win import physical_bridge

LOOPBACK = "127.0.0.1"
ADAPTER = "test-adapter"
PUBLIC = "1.1.1.1"


def _connect(port, timeout=3):
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        client.settimeout(timeout)
        client.connect((LOOPBACK, port))
        return client
    except OSError:
        client.close()
        raise


def _read(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            break
        data.extend(part)
    return bytes(data)


def _field(value):
    return bytes([len(value)]) + value


def _auth(proxy):
    return b"\x01" + _field(proxy["username"].encode()) + _field(proxy["password"].encode())


def _request(host=PUBLIC, port=443, *, domain=False):
    address = b"\x03" + _field(host.encode()) if domain else b"\x01" + socket.inet_aton(host)
    return b"\x05\x01\x00" + address + port.to_bytes(2, "big")


def _answer(ip):
    return socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)


class PhysicalBridge(unittest.TestCase):
    def setUp(self):
        self.resolve = self.enterContext(patch.object(socket, "getaddrinfo", return_value=[]))
        self.dial = Mock(side_effect=OSError("unreachable"))

    def bridge(self):
        return self.enterContext(physical_bridge.open_bridge(ADAPTER, self.dial))

    def pair(self):
        remote, peer = socket.socketpair()
        self.enterContext(remote)
        self.enterContext(peer)
        peer.settimeout(3)
        self.dial.side_effect = None
        self.dial.return_value = remote
        return remote, peer

    def authenticated(self, bridge):
        client = self.enterContext(_connect(bridge.proxy["port"]))
        client.sendall(b"\x05\x02\x00\x02" + _auth(bridge.proxy))
        self.assertEqual(_read(client, 4), b"\x05\x02\x01\x00")
        return client

    def closed(self, sock):
        try:
            self.assertEqual(sock.recv(1), b"")
        except ConnectionResetError:
            pass

    def test_proxy_lifetime_and_distinct_credentials(self):
        first = self.bridge()
        with physical_bridge.open_bridge(ADAPTER, self.dial) as other:
            proxy = other.proxy
            self.assertIs(other.alive(), True)
            self.assertEqual(other._listener.getsockname(), (LOOPBACK, proxy["port"]))
            self.assertTrue(0 < proxy["port"] <= 65535)
            self.assertEqual(set(proxy), {"name", "type", "server", "port", "username", "password", "udp"})
            self.assertEqual((proxy["name"], proxy["type"], proxy["server"], proxy["udp"]),
                             ("Exit", "socks5", LOOPBACK, False))
            for key in ("username", "password"):
                self.assertTrue(len(proxy[key]) >= 32 and proxy[key] != first.proxy[key])
            for key in ("username", "password"):
                with _connect(proxy["port"]) as client:
                    client.sendall(b"\x05\x01\x02" + _auth({**proxy, key: first.proxy[key]}))
                    self.assertEqual(_read(client, 4), b"\x05\x02\x01\x01")
                    self.closed(client)
        self.assertIs(other.alive(), False)
        with self.assertRaises(OSError):
            _connect(proxy["port"], .2)
        self.assertTrue(first.alive())
        self.dial.assert_not_called()

    def test_only_password_and_tcp_connect(self):
        bridge = self.bridge()
        for hello in (b"\x05\x00", b"\x05\x02\x00\x01", b"\x04\x00"):
            with _connect(bridge.proxy["port"]) as client:
                client.sendall(hello)
                self.assertEqual(_read(client, 2), b"\x05\xff")
                self.closed(client)
        with _connect(bridge.proxy["port"]) as client:
            client.sendall(b"\x05\x01\x02\x02" + _auth(bridge.proxy)[1:])
            self.assertEqual(_read(client, 4), b"\x05\x02\x01\x01")
        for header, status in ((b"\x05\x02\x00\x01", 7), (b"\x05\x03\x00\x01", 7),
                               (b"\x05\x01\x00\x04", 8), (b"\x05\x01\x00\x00", 8),
                               (b"\x05\x01\x01\x01", 1), (b"\x04\x01\x00\x01", 1)):
            with self.authenticated(bridge) as client:
                client.sendall(header)
                self.assertEqual(_read(client, 10)[:2], bytes([5, status]))
        self.resolve.assert_not_called()
        self.dial.assert_not_called()

    def test_non_public_literals_bad_ports_and_local_names_never_resolve_or_dial(self):
        bridge = self.bridge()
        blocked = ("0.0.0.0", "0.9.8.7", "10.1.2.3", "100.64.10.10", "127.1.2.3", "169.254.1.2",
                   "172.20.0.9", "192.0.2.1", "192.168.1.2",
                   socket.inet_ntoa(bytes((192, 0, 0, 8))), socket.inet_ntoa(bytes((192, 88, 99, 1))),
                   "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "239.1.1.1",
                   "240.1.2.3", "255.255.255.255")
        names = ("localhost", "printer", "a.LoCal.", "server.localhost", "foo.lan", "pc.home.arpa",
                 "cloud.internal", "ad.corp", "intranet.localdomain", "dev.intranet", "::1",
                 "::ffff:8.8.8.8", "[::1]", "127.1", "2130706433", "0177.0.0.1", "0x7f.0x1",
                 "", ".example.com", "bad..com", "bad-.com", "a\x00.b", "a.b:443", "a" * 64 + ".com")
        requests = [_request(port=0), _request("valid.example.org", 0, domain=True)]
        requests += [_request(ip) for ip in blocked]
        requests += [_request(name, domain=True) for name in blocked + names]
        for request in requests:
            with self.subTest(request=request), self.authenticated(bridge) as client:
                client.sendall(request)
                self.assertEqual(_read(client, 10)[:2], b"\x05\x02")
        self.resolve.assert_not_called()
        self.dial.assert_not_called()

    def test_system_ipv4_resolution_filters_every_answer_and_retries_only_via_dial(self):
        remote, peer = self.pair()
        self.resolve.return_value = [
            _answer("127.0.0.1"), _answer(PUBLIC), _answer("192.168.1.10"), _answer(PUBLIC),
            _answer("224.1.2.3"), _answer("bad"), _answer("::1"), _answer("198.18.1.1"),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:4860::1", 443, 0, 0)),
            _answer("8.8.8.8")]
        self.dial.side_effect = [TimeoutError(), remote]
        client = self.authenticated(self.bridge())
        client.sendall(_request("Web.Example.Org.", 65535, domain=True) + b"request")
        self.assertEqual(_read(client, 10)[:2], b"\x05\x00")
        self.assertEqual(_read(peer, 7), b"request")
        self.resolve.assert_called_once_with("web.example.org.", 65535, socket.AF_INET, socket.SOCK_STREAM)
        calls = [call.args for call in self.dial.call_args_list]
        self.assertEqual([args[:3] for args in calls], [(ADAPTER, PUBLIC, 65535), (ADAPTER, "8.8.8.8", 65535)])
        self.assertTrue(0 < calls[1][3] <= calls[0][3] <= physical_bridge._SETUP_TIMEOUT)

    def test_dns_and_dial_failure_do_not_fall_back(self):
        bridge = self.bridge()
        self.resolve.side_effect = [socket.gaierror(), [], [_answer("10.1.2.3")]]
        with patch.object(socket, "create_connection") as direct:
            for _ in range(3):
                with self.authenticated(bridge) as client:
                    client.sendall(_request("web.example.org", domain=True))
                    self.assertIn(_read(client, 10)[:2], (b"\x05\x04", b"\x05\x02"))
            self.dial.assert_not_called()
            self.dial.side_effect = [OSError(), RuntimeError("adapter changed"), None]
            for _ in range(3):
                with self.authenticated(bridge) as client:
                    client.sendall(_request())
                    self.assertIn(_read(client, 10)[:2], (b"\x05\x04", b"\x05\x01"))
                    self.closed(client)
            self.assertEqual(self.dial.call_count, 3)
            direct.assert_not_called()
        self.assertTrue(bridge.alive())

    def test_fragmented_handshake_bidirectional_data_and_half_close(self):
        _, peer = self.pair()
        bridge = self.bridge()
        client = self.enterContext(_connect(bridge.proxy["port"]))
        for byte in b"\x05\x01\x02" + _auth(bridge.proxy) + _request():
            client.sendall(bytes([byte]))
        self.assertEqual(_read(client, 14)[:6], b"\x05\x02\x01\x00\x05\x00")
        self.assertEqual(self.dial.call_args.args[:3], (ADAPTER, PUBLIC, 443))
        self.resolve.assert_not_called()
        payload = bytes(range(256)) * 1024
        client.sendall(payload)
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(_read(peer, len(payload)), payload)
        self.closed(peer)
        peer.sendall(b"after EOF")
        peer.shutdown(socket.SHUT_WR)
        self.assertEqual(_read(client, 9), b"after EOF")
        self.closed(client)

    def test_concurrency_limit_setup_timeout_and_idle_timeout(self):
        self.enterContext(patch.object(physical_bridge, "_LIMIT", 1))
        self.enterContext(patch.object(physical_bridge, "_SETUP_TIMEOUT", .6))
        self.enterContext(patch.object(physical_bridge, "_IDLE_TIMEOUT", .2))
        _, peer = self.pair()
        bridge = self.bridge()
        first = self.authenticated(bridge)
        with _connect(bridge.proxy["port"]) as excess:
            self.closed(excess)
        self.closed(first)
        self.dial.assert_not_called()
        client = self.authenticated(bridge)
        client.sendall(_request())
        self.assertEqual(_read(client, 10)[:2], b"\x05\x00")
        self.closed(client)
        self.closed(peer)

    def test_context_error_closes_active_and_unauthenticated_clients(self):
        remote, peer = self.pair()
        with self.assertRaisesRegex(RuntimeError, "core stopped"):
            with physical_bridge.open_bridge(ADAPTER, self.dial) as bridge:
                client = self.authenticated(bridge)
                client.sendall(_request())
                self.assertEqual(_read(client, 10)[:2], b"\x05\x00")
                partial = self.enterContext(_connect(bridge.proxy["port"]))
                partial.sendall(b"\x05\x01\x02")
                self.assertEqual(_read(partial, 2), b"\x05\x02")
                raise RuntimeError("core stopped")
        self.assertFalse(bridge.alive())
        self.assertEqual(remote.fileno(), -1)
        for sock in (client, peer, partial):
            self.closed(sock)

    def test_listener_failure_revokes_live_session(self):
        _, peer = self.pair()
        bridge = self.bridge()
        client = self.authenticated(bridge)
        client.sendall(_request())
        self.assertEqual(_read(client, 10)[:2], b"\x05\x00")
        bridge._listener.close()
        self.closed(client)
        self.closed(peer)
        self.assertIs(bridge.alive(), False)

    def test_shutdown_discards_late_dial(self):
        remote, peer = self.pair()
        entered, release = threading.Event(), threading.Event()

        def slow_dial(*args):
            entered.set()
            release.wait(3)
            return remote

        self.dial.side_effect = slow_dial
        try:
            with physical_bridge.open_bridge(ADAPTER, self.dial) as bridge:
                client = self.authenticated(bridge)
                client.sendall(_request())
                self.assertTrue(entered.wait(2))
            self.closed(client)
        finally:
            release.set()
        self.closed(peer)
        self.assertEqual(self.dial.call_count, 1)

    def test_stalled_resolution_expires_without_a_late_dial(self):
        self.enterContext(patch.object(physical_bridge, "_SETUP_TIMEOUT", .4))
        entered, release = threading.Event(), threading.Event()

        def resolve(*args):
            entered.set()
            release.wait(3)
            return [_answer(PUBLIC)]

        self.resolve.side_effect = resolve
        bridge = self.bridge()
        try:
            client = self.authenticated(bridge)
            client.sendall(_request("web.example.org", domain=True))
            self.assertTrue(entered.wait(2))
            self.closed(client)
        finally:
            release.set()
        deadline = time.monotonic() + 2
        while bridge._active and time.monotonic() < deadline:
            time.sleep(.01)
        self.assertFalse(bridge._active)
        self.dial.assert_not_called()

    def test_real_mihomo_loopback_with_injected_dial(self):
        if sys.platform != "win32" or not CORE.is_file():
            self.skipTest("needs build/Engine-Windows/mihomo.exe")
        _, peer = self.pair()
        bridge = self.bridge()
        folder = self.enterContext(tempfile.TemporaryDirectory())
        with socket.socket() as reservation:
            reservation.bind((LOOPBACK, 0))
            port = reservation.getsockname()[1]
        password = secrets.token_hex(24)
        listener = dict(name="Check", type="http", listen=LOOPBACK, port=port, proxy="Exit",
                        users=[dict(username="check", password=password)])
        cfg = {"allow-lan": False, "bind-address": LOOPBACK, "mode": "rule", "log-level": "silent",
               "ipv6": False, "tun": {"enable": False}, "dns": {"enable": False},
               "find-process-mode": "off", "external-controller": "", "profile": {"store-selected": False},
               "listeners": [listener], "proxies": [bridge.proxy], "rules": ["MATCH,REJECT"]}
        env = {key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "TEMP", "TMP")
               if key in os.environ}
        with subprocess.Popen([CORE, "-d", folder, "-f", "-"], cwd=folder, env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              creationflags=subprocess.CREATE_NO_WINDOW) as core:
            try:
                with core.stdin as stream:
                    stream.write(json.dumps(cfg).encode())
                deadline = time.monotonic() + 8
                while True:
                    try:
                        client = self.enterContext(_connect(port, .2))
                        break
                    except OSError:
                        if core.poll() is not None or time.monotonic() >= deadline:
                            self.fail("Mihomo failed to start its local HTTP listener")
                client.settimeout(4)
                auth = base64.b64encode(("check:" + password).encode())
                client.sendall(b"CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n"
                               b"Proxy-Authorization: Basic " + auth + b"\r\n\r\n")
                header = bytearray()
                while not header.endswith(b"\r\n\r\n") and len(header) < 4096:
                    part = client.recv(1)
                    if not part:
                        break
                    header.extend(part)
                self.assertTrue(header.startswith(b"HTTP/1.1 200 "))
                client.sendall(b"outbound")
                self.assertEqual(_read(peer, 8), b"outbound")
                peer.sendall(b"inbound")
                self.assertEqual(_read(client, 7), b"inbound")
                self.assertEqual(self.dial.call_count, 1)
                self.assertEqual(self.dial.call_args.args[:3], (ADAPTER, PUBLIC, 443))
                self.resolve.assert_not_called()
            finally:
                core.kill()
                core.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
