"""Antigravity proxy routing. Only the last test opens real sockets, all on loopback."""
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import ANY, MagicMock, Mock, patch

HOME = tempfile.TemporaryDirectory()
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with patch.dict(os.environ, ROUTEBAR_HOME=HOME.name):
    from routebar_win import antigravity_ipc as ipc, exclusive_proxy as proxy, instance_guard as guard, win32

LOOP = "127.0.0.1"
MAIN = Path(HOME.name) / "Antigravity.exe"
SERVER = MAIN.parent / "resources" / "bin" / "language_server.exe"
RECORD = dict(kind="antigravity", main=str(MAIN), helpers=[str(SERVER)], port=17900, ingress=19101)
REMOTE = b"CONNECT service.example.invalid:443 HTTP/1.1\r\nHost: service.example.invalid:443\r\n\r\n"
LOCAL = b"CONNECT localhost:23456 HTTP/1.1\r\nHost: localhost:23456\r\n\r\n"


def request(*parts):
    stream = Mock()
    stream.recv.side_effect = [*parts, b""]
    return ipc.route(stream)


class Requests(unittest.TestCase):
    def test_split_absolute_request_preserves_path_query_headers_and_body(self):
        parsed = request(b"PO", b"ST http://127.0.0.", b"1:23456/api/test?q=a%2Fb HTTP/1.1\r",
                         b"\nHost: localhost:23456\r\nConnec", b"tion: keep-alive\r\nContent-Length: 2\r\n\r",
                         b"\n{}")
        expected = (b"POST /api/test?q=a%2Fb HTTP/1.1\r\nHost: 127.0.0.1:23456\r\n"
                    b"Content-Length: 2\r\nConnection: close\r\n\r\n{}")
        self.assertEqual(parsed, (23456, expected, False))
        self.assertEqual(request(b"GET ws://LOCALHOST:12345 HTTP/1.0\r\n\r\n"),
                         (12345, b"GET / HTTP/1.0\r\nHost: LOCALHOST:12345\r\n\r\n", False))

    def test_query_without_slash_stays_local_and_is_not_decoded(self):
        for host in (b"localhost:34017", b"127.0.0.1:34017"):
            for query in (b"?", b"?q=a+b%2Fc&next=/ui/page?view=1"):
                with self.subTest(host=host, query=query):
                    parsed = request(b"GET http://" + host, query + b" HTTP/1.1\r\n\r\n")
                    expected = b"GET /" + query + b" HTTP/1.1\r\nHost: " + host + b"\r\nConnection: close\r\n\r\n"
                    self.assertEqual(parsed, (34017, expected, False))

    def test_replace_all_host_fields_and_remove_proxy_credentials_including_on_upgrade(self):
        for upgrade in (b"", b"Connection: Upgrade\r\nUpgrade: websocket\r\n"):
            with self.subTest(upgrade=upgrade):
                port, data, tunnel = request(
                    b"GET http://localhost:45678/path HTTP/1.1\r\n"
                    b"HOST: example.invalid\r\nHost: 127.0.0.1:4321\r\n"
                    b"pRoXy-Authorization: placeholder\r\nAuthorization: application\r\n"
                    b"Proxy-Connection: keep-alive\r\n" + upgrade + b"\r\n")
                self.assertEqual((port, tunnel), (45678, False))
                self.assertEqual(data.lower().count(b"\r\nhost:"), 1)
                self.assertIn(b"\r\nHost: localhost:45678\r\n", data)
                self.assertIn(b"\r\nAuthorization: application\r\n", data)
                self.assertNotIn(b"proxy-", data.lower())
                self.assertNotIn(b"placeholder", data)
                if upgrade:
                    self.assertIn(upgrade, data)
                    self.assertNotIn(b"Connection: close", data)

    def test_malformed_local_request_never_reaches_a_remote_core(self):
        for target in (b"localhost:0", b"127.0.0.1:123456", b"localhost:123:x", b"localhost",
                       b"localhost.:12345", b"localhost:12345@outside.invalid", b"localhost:12345\\other",
                       b"127.0.0.1:4321/x#fragment", b"127.0.0.1:4321/\x00"):
            with self.subTest(target=target), self.assertRaises(OSError):
                request(b"GET http://" + target + b"?x=1 HTTP/1.1\r\n\r\n")
        with self.assertRaises(OSError):
            request(b"CONNECT localhost:23456?x=1 HTTP/1.1\r\n\r\n")

    def test_malformed_local_headers_and_ambiguous_body_length(self):
        for field in (b"Host : localhost", b"X-Test: a\nHost: b", b"Bad Header: invalid", b"X-Test: \x00",
                      b"Content-Length: -1", b"Content-Length: 1\r\nContent-Length: 2",
                      b"Transfer-Encoding: chunked\r\nContent-Length: 1"):
            with self.subTest(field=field), self.assertRaises(OSError):
                request(b"POST http://localhost:23456/api HTTP/1.1\r\n" + field + b"\r\n\r\n")

    def test_close_replaces_proxy_and_connection_headers_without_rewriting_body(self):
        body = b"Connection: keep-alive\r\n\x00"
        length = b"Content-Length: %d\r\n" % len(body)
        for version in (b"HTTP/1.1", b"HTTP/1.0"):
            with self.subTest(version=version):
                raw = (b"POST http://localhost:23456/rpc " + version + b"\r\n"
                       b"pRoXy-cOnNeCtIoN: keep-alive\r\nX-Connection: retain\r\n"
                       b"CONNECTION: keep-alive\r\n" + length + b"\r\n" + body)
                expected = (b"POST /rpc " + version + b"\r\nHost: localhost:23456\r\nX-Connection: retain\r\n" + length +
                            b"Connection: close\r\n\r\n" + body)
                self.assertEqual(request(raw), (23456, expected, False))

    def test_only_a_complete_websocket_upgrade_keeps_the_connection(self):
        line = b"GET ws://localhost:23456/socket HTTP/1.1\r\n"
        headers = b"Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\r\n"
        self.assertEqual(request(line, headers[:11], headers[11:]),
                         (23456, b"GET /socket HTTP/1.1\r\nHost: localhost:23456\r\n" + headers, False))
        for partial in (b"Connection: Upgrade", b"Upgrade: websocket", b"Connection: Upgrade\r\nUpgrade: h2c"):
            with self.subTest(partial=partial):
                _, data, _ = request(line + partial + b"\r\n\r\n")
                self.assertIn(b"\r\nConnection: close\r\n", data)
                self.assertNotIn(b"Connection: Upgrade", data)

    def test_incomplete_local_headers_never_reach_the_helper(self):
        line = b"GET http://localhost:23456/rpc HTTP/1.1\r\n"
        for tail in (b"", b"Host: localhost:23456\r\n", b"X-Test: " + b"a" * ipc._LIMIT + b"\r\n\r\n"):
            with self.assertRaises(OSError):
                request(line, tail)

    def test_remote_requests_pass_to_core_unmodified(self):
        for raw in (REMOTE, b"GET http://localhost.example.invalid:23456/ HTTP/1.1\r\n\r\n",
                    b"GET http://remote.invalid?q=/ui HTTP/1.1\r\nHost: remote.invalid\r\n\r\n"):
            self.assertEqual(request(raw[:11], raw[11:]), (None, raw, False))

    def test_local_connect_consumes_all_headers_but_preserves_early_tunnel_bytes(self):
        hello = b"\x16\x03\x01test"
        self.assertEqual(request(LOCAL[:7], LOCAL[7:-1], LOCAL[-1:] + hello), (23456, hello, True))
        self.assertEqual(request(b"CONNECT 127.0.0.1:23456 HTTP/1.1\r\n\r\n"), (23456, b"", True))
        with self.assertRaises(OSError):
            request(LOCAL[:-2])

    def test_rejects_partial_malformed_oversized_and_invalid_ports(self):
        for raw in (b"", b"GET /relative HTTP/1.1\r\n", b"not-http\r\n", b"A" * ipc._LIMIT,
                    b"CONNECT localhost:443 HTTP/1.1\r\n\r\n",
                    b"GET http://127.0.0.1:65536/ HTTP/1.1\r\n\r\n"):
            with self.subTest(raw=raw[:50]), self.assertRaises(OSError):
                request(raw)


class Listener(unittest.TestCase):
    def setUp(self):
        self.row = win32.Tcp(win32.LISTEN, LOOP, 23456, "0.0.0.0", 0, 7)
        self.table = self.enterContext(patch.object(win32, "tcp_table", return_value=[self.row]))
        self.created = self.enterContext(patch.object(guard, "created", return_value=70))
        self.open = self.enterContext(patch.object(guard, "_open", return_value=71))
        self.stamp = self.enterContext(patch.object(guard, "_created", return_value=70))
        self.image = self.enterContext(patch.object(guard, "_image", return_value=os.path.normcase(SERVER)))
        self.close = self.enterContext(patch.object(win32, "CloseHandle"))

    def test_only_exact_bound_language_server_in_this_launch(self):
        self.assertEqual(ipc.listener(RECORD, 23456, {7: 70}), (7, 70))
        self.open.assert_called_once_with(7)
        self.close.assert_called_once_with(71)
        for other in (MAIN.parent / "language_server.exe", SERVER.with_name("agy-desktop-helper.exe")):
            self.image.return_value = os.path.normcase(other)
            with self.assertRaises(OSError):
                ipc.listener(RECORD, 23456, {7: 70})
        self.assertEqual(self.close.call_count, 3)

    def test_rejects_wrong_scope_outsiders_and_reused_pid(self):
        for rec, members in ((dict(RECORD, kind="other"), {7: 70}), (dict(RECORD, helpers=[]), {7: 70}),
                             (RECORD, {8: 70}), (RECORD, {7: 69})):
            with self.assertRaises(OSError):
                ipc.listener(rec, 23456, members)
        self.open.assert_not_called()
        self.stamp.return_value = 72
        with self.assertRaises(OSError):
            ipc.listener(RECORD, 23456, {7: 70})
        self.close.assert_called_once_with(71)

    def test_reserved_ports_wrong_address_or_duplicate_listener(self):
        for port in (RECORD["port"], RECORD["port"] + 1, RECORD["ingress"], 0, 443, 65536, "23456"):
            self.table.return_value = [self.row._replace(lport=port)]
            with self.assertRaises(OSError):
                ipc.listener(RECORD, port, {7: 70})
        for entries in ([], [self.row._replace(lport=23457)], [self.row._replace(local="0.0.0.0")],
                        [self.row._replace(state=win32.ESTABLISHED)], [self.row, self.row]):
            self.table.return_value = entries
            with self.assertRaises(OSError):
                ipc.listener(RECORD, 23456, {7: 70})
        self.open.assert_not_called()

    def test_verified_fixed_service_port_does_not_require_the_ephemeral_port_range(self):
        for port in (1024, 10301, 65535):
            self.table.return_value = [self.row._replace(lport=port)]
            with self.subTest(port=port):
                self.assertEqual(ipc.listener(RECORD, port, {7: 70}), (7, 70))
                with self.assertRaises(OSError):
                    ipc.listener(RECORD, port, {8: 70})

    def test_wait_for_new_member_then_verify_listener_again(self):
        stop = threading.Event()
        current = {}

        def admit(timeout):
            self.assertGreater(timeout, 0)
            current[7] = 70
            return False

        with patch.object(stop, "wait", side_effect=admit) as wait:
            self.assertEqual(ipc.wait_listener(RECORD, 23456, current.copy, stop), (7, 70))
        wait.assert_called_once()
        self.assertGreaterEqual(self.table.call_count, 2)
        self.image.assert_called_once_with(71)

    def test_wait_rejects_replacement_listener_even_if_both_are_members(self):
        stop = threading.Event()
        current = {}

        def replace(_):
            current.update({7: 70, 8: 70})
            self.table.return_value = [self.row._replace(pid=8)]
            return False

        with patch.object(stop, "wait", side_effect=replace) as wait, self.assertRaises(OSError):
            ipc.wait_listener(RECORD, 23456, current.copy, stop)
        wait.assert_called_once()

    def test_wait_stops_on_revocation_or_existing_member_with_wrong_stamp(self):
        stop = threading.Event()
        with patch.object(stop, "wait", return_value=True) as wait:
            with self.assertRaises(OSError):
                ipc.wait_listener(RECORD, 23456, lambda: {7: 69}, stop)
            self.table.return_value = []
            with self.assertRaises(OSError):
                ipc.wait_listener(RECORD, 23456, lambda: {}, stop)
            wait.assert_not_called()
            self.table.return_value = [self.row]
            with self.assertRaises(OSError):
                ipc.wait_listener(RECORD, 23456, lambda: {}, stop)
            wait.assert_called_once()
            stop.set()
            with self.assertRaises(OSError):
                ipc.wait_listener(RECORD, 23456, lambda: {7: 70}, stop)


class Forwarding(unittest.TestCase):
    def setUp(self):
        self.identity = (SimpleNamespace(child=SimpleNamespace(pid=9)), 1)
        self.enterContext(patch.object(proxy, "_active", return_value=self.identity))

    def forward(self, raw, peer, stamp=70, *, revoke=False, revoke_during_read=False):
        ingress = proxy.Ingress.__new__(proxy.Ingress)
        ingress.rec, ingress.stop, ingress.slots = RECORD, threading.Event(), Mock()
        ingress.permit({5: 50, 7: 70})
        client, upstream = MagicMock(), MagicMock()
        upstream.__enter__.return_value = upstream
        client.recv.side_effect = [raw, b"late data" if revoke_during_read else b""]
        upstream.recv.return_value = b""

        def dial(address, timeout):
            if revoke:
                ingress.permit({5: 50})
            return upstream

        def select_ready(peers, *_):
            if revoke_during_read:
                ingress.permit({5: 50})
            return peers, [], []

        with (patch.object(proxy, "_peer_pid", side_effect=[5, peer]),
              patch.object(guard, "created", side_effect=lambda pid: 50 if pid == 5 else stamp),
              patch.object(ipc, "wait_listener", return_value=(7, 70)) as listener,
              patch.object(socket, "create_connection", side_effect=dial) as connect,
              patch.object(proxy.select, "select", side_effect=select_ready)):
            ingress._serve(client)
        ingress.slots.release.assert_called_once()
        self.assertEqual(connect.call_count, 1)
        return client, upstream, listener, connect.call_args.args[0]

    def test_external_connect_never_enters_ipc(self):
        client, upstream, listener, endpoint = self.forward(REMOTE, 9)
        listener.assert_not_called()
        self.assertEqual(endpoint, (LOOP, RECORD["port"]))
        upstream.sendall.assert_called_once_with(REMOTE)
        client.sendall.assert_not_called()

    def test_only_verified_language_service_survives_outage(self):
        with patch.object(proxy, "_active", return_value=None):
            client, upstream, _, endpoint = self.forward(LOCAL + b"hello", 7)
            self.assertEqual(endpoint, (LOOP, 23456))
            upstream.sendall.assert_called_once_with(b"hello")
            ingress = proxy.Ingress.__new__(proxy.Ingress)
            ingress.rec, ingress.stop, ingress.slots = RECORD, threading.Event(), Mock()
            ingress.permit({5: 50})
            remote = MagicMock()
            remote.recv.return_value = REMOTE
            with (patch.object(proxy, "_peer_pid", return_value=5),
                  patch.object(guard, "created", return_value=50),
                  patch.object(socket, "create_connection") as dial):
                ingress._serve(remote)
                dial.assert_not_called()
                remote.sendall.assert_not_called()

    def test_local_connect_acknowledged_only_after_verification(self):
        client, upstream, _, endpoint = self.forward(LOCAL + b"payload", 7)
        self.assertEqual(endpoint, (LOOP, 23456))
        upstream.sendall.assert_called_once_with(b"payload")
        client.sendall.assert_called_once_with(b"HTTP/1.1 200 Connection Established\r\n\r\n")

    def test_server_revoked_while_waiting_prevents_forwarding_the_pending_read(self):
        client, upstream, _, _ = self.forward(LOCAL, 7, revoke_during_read=True)
        client.sendall.assert_called_once()
        upstream.sendall.assert_not_called()

    def test_recheck_connected_peer_before_acknowledgement_or_any_data(self):
        for pid, stamp, revoke in ((0, 70, False), (8, 70, False), (7, 71, False), (7, 70, True)):
            with self.subTest(pid=pid, stamp=stamp, revoke=revoke):
                client, upstream, listener, endpoint = self.forward(LOCAL + b"payload", pid, stamp, revoke=revoke)
                listener.assert_called_once_with(RECORD, 23456, ANY, ANY)
                self.assertTrue(callable(listener.call_args.args[2]))
                self.assertIsInstance(listener.call_args.args[3], threading.Event)
                self.assertEqual(endpoint, (LOOP, 23456))
                upstream.sendall.assert_not_called()
                client.sendall.assert_not_called()

    def test_real_loopback_owner_and_http_roundtrip(self):
        # Both endpoints are this test process. Only its binary path and core
        # state are simulated; socket ownership and creation times are real.
        pid = os.getpid()
        stamp = guard.created(pid)
        self.assertTrue(stamp)
        with (socket.socket() as server, socket.socket() as unused_core,
              patch.object(guard, "_image", return_value=os.path.normcase(SERVER))):
            for sock in (server, unused_core):
                sock.bind((LOOP, 0))
                sock.settimeout(3)
            # The reserved verification port is the core's port plus one.
            if server.getsockname()[1] > unused_core.getsockname()[1]:
                server, unused_core = unused_core, server
            server.listen(1)
            port = server.getsockname()[1]
            rec = dict(RECORD, ingress=0, port=unused_core.getsockname()[1])
            ingress = proxy.Ingress(rec, {pid: stamp})
            try:
                with socket.create_connection(ingress.listener.getsockname(), timeout=3) as client:
                    client.sendall(f"GET http://127.0.0.1:{port}/status HTTP/1.1\r\n\r\n".encode())
                    peer, _ = server.accept()
                    with peer, peer.makefile("rb") as stream:
                        peer.settimeout(3)
                        self.assertEqual(stream.readline(), b"GET /status HTTP/1.1\r\n")
                        self.assertEqual(stream.readline(), f"Host: 127.0.0.1:{port}\r\n".encode())
                        self.assertEqual(stream.readline(), b"Connection: close\r\n")
                        self.assertEqual(stream.readline(), b"\r\n")
                        peer.sendall(b"OK")
                        with client.makefile("rb") as reader:
                            self.assertEqual(reader.read(2), b"OK")
            finally:
                ingress.close()
                ingress.thread.join(2)


if __name__ == "__main__":
    unittest.main()
