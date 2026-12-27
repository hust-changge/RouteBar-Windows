"""A real Mihomo worker backed only by a loopback test proxy. No account or external service."""
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import compat, exclusive, exclusive_proxy as proxy, instance_guard
from routebar_win.compat import lanes

OPENSSL = shutil.which("openssl")
if not OPENSSL and (git := shutil.which("git")):
    OPENSSL = shutil.which("openssl", path=str(Path(git).parent.parent / "usr/bin"))


class LocalExit(BaseHTTPRequestHandler):
    """Both destination names are intercepted here, never resolved or forwarded."""

    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        self.connection.settimeout(6)
        if self.path not in {"check.invalid:443", "echo.invalid:9443"} or self.server.down:
            self.send_error(502)
            return
        self.send_response(200)
        self.end_headers()
        if self.path == "check.invalid:443":
            with self.server.tls.wrap_socket(self.connection, server_side=True) as stream:
                request = b""
                while b"\r\n\r\n" not in request:
                    part = stream.recv(4096)
                    if not part or len(request) > 8192:
                        return
                    request += part
                body = ("ip=" + self.server.ip + "\n").encode("ascii")
                stream.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
                               + str(len(body)).encode("ascii") + b"\r\n\r\n" + body)
        else:
            self.server.echoes += 1
            try:
                while data := self.connection.recv(1024):
                    self.connection.sendall(data)
            except OSError:
                pass


class ExclusiveLane(unittest.TestCase):
    def test_verify_failure_is_scoped_to_the_affected_app(self):
        manager = proxy.Manager()
        first, last = Mock(), Mock()
        manager.listeners = {"a": first, "b": last}
        manager.checked = {"a": 0, "b": 0}
        sessions = [dict(id=k, state="watching", pids={1: 2}) for k in ("a", "b")]
        with patch.object(instance_guard, "poll", return_value=sessions), \
                patch.object(instance_guard, "revoke") as revoke, \
                patch.object(proxy.apps, "load", return_value=sessions), \
                patch.object(exclusive, "read", side_effect=[first.rec, last.rec]), \
                patch.object(exclusive, "verify", side_effect=[ValueError(), True]):
            manager.tick()
        first.close.assert_called_once()
        revoke.assert_called_once_with("a")
        last.permit.assert_called_once_with({1: 2})
        self.assertEqual(manager.listeners, {"b": last})

    @unittest.skipUnless(OPENSSL and compat.CORE.is_file(), "needs the Windows engine and OpenSSL")
    def test_sealed_lane_disconnect_mismatch_recovery_and_core_loss(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cert, key = root / "test.crt", root / "test.key"
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                        "-out", cert, "-days", "1", "-subj", "/CN=check.invalid",
                        "-addext", "subjectAltName=DNS:check.invalid"], check=True, timeout=10,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, creationflags=compat.NO_WINDOW)
        self.enterContext(patch.object(compat, "tls", return_value=ssl.create_default_context(cafile=cert)))
        self.enterContext(patch.object(lanes, "PROBE", "https://check.invalid/trace"))
        self.enterContext(patch.object(lanes, "ROOT", root / "Lanes"))
        self.enterContext(patch.object(lanes, "HOME", root / "Legacy"))
        self.enterContext(patch.object(compat, "DATA", root))
        compat.prepare()
        server = self.enterContext(ThreadingHTTPServer((lanes.LOOPBACK, 0), LocalExit))
        server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.tls.load_cert_chain(cert, key)
        server.ip, server.down, server.echoes = "1.1.1.1", False, 0
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        port = next(p for p in reversed(lanes.PORTS) if compat._free(p) and compat._free(p + 1))
        info, cfg = lanes._configuration(dict(name="Loopback", kind="http", host=lanes.LOOPBACK,
                                               port=server.server_port, ip=server.ip), port)
        folder = lanes.ROOT / str(port)
        folder.mkdir()
        lanes._store(folder / "config.yaml", cfg)
        lanes._store(folder / "lane.json", info)
        rec = dict(port=port, ingress=0, pin=exclusive.lane_id(port))
        members = {os.getpid(): instance_guard.created(os.getpid())}
        entry = proxy.Ingress(rec, members)
        self.addCleanup(entry.close)
        address = entry.listener.getsockname()
        stop = threading.Event()
        errors = []

        def worker():
            try:
                compat._worker(port, stop.is_set)
            except Exception as exc:
                errors.append(exc)

        def wait(online):
            until = time.monotonic() + 11
            while time.monotonic() < until:
                entry.permit(members)
                if errors:
                    raise errors[0]
                if bool(proxy._active(rec)) == online:
                    return
                time.sleep(.05)
            self.fail(f"gate did not reach online={online}")

        def open_echo():
            entry.permit(members)
            stream = socket.create_connection(address, timeout=3)
            self.addCleanup(stream.close)
            stream.sendall(b"CONNECT echo.invalid:9443 HTTP/1.1\r\nHost: echo.invalid:9443\r\n\r\n")
            return stream

        def accepted():
            stream = open_echo()
            reply = http.client.HTTPResponse(stream, method="CONNECT")
            reply.begin()
            self.assertEqual(reply.status, 200)
            reply.close()
            stream.sendall(b"hello")
            self.assertEqual(stream.recv(5), b"hello")
            return stream

        def closed(stream):
            try:
                self.assertEqual(stream.recv(20), b"")
            except (ConnectionResetError, ConnectionAbortedError):
                pass

        def denied():
            count = server.echoes
            try:
                closed(open_echo())
            except (ConnectionResetError, ConnectionAbortedError):
                pass
            self.assertEqual(count, server.echoes)

        def refresh():
            lanes._write(folder / "check", str(time.monotonic_ns()))

        denied()
        run = threading.Thread(target=worker, daemon=True)
        run.start()
        try:
            wait(True)
            self.assertIsNone(proxy._active(dict(rec, pin="0" * 64)))
            stream = accepted()
            server.ip = "8.8.8.8"  # response text only
            refresh()
            wait(False)
            closed(stream)
            denied()
            server.ip = info["ip"]
            refresh()
            wait(True)
            stream = accepted()
            server.down = True
            refresh()
            wait(False)
            closed(stream)
            denied()
            server.down = False
            refresh()
            wait(True)
            stream = accepted()
            core, _ = proxy._active(rec)
            core.child.kill()
            wait(False)
            closed(stream)
            denied()
        finally:
            stop.set()
            run.join(10)
        self.assertFalse(run.is_alive())
        self.assertFalse(errors)
        self.assertIsNone(proxy._active(rec))


if __name__ == "__main__":
    unittest.main()
