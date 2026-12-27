"""Latency unit tests and private-pipe integration with a loopback-only proxy."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import compat, node_probe, win32  # noqa: E402

subscriptions = compat.subscriptions
SID = "a" * 32
KEYS = [SID + "." + f"{i:032x}" for i in range(10)]
OPENSSL = shutil.which("openssl")
if not OPENSSL and (git := shutil.which("git")):
    OPENSSL = shutil.which("openssl", path=str(Path(git).parent.parent / "usr/bin"))


class Latency(unittest.TestCase):
    def test_project_once_and_enforce_tls_on_disposable_copy(self):
        original = dict(name="DIRECT", type="http", server="127.0.0.1", port=12345,
                        **{"dialer-proxy": "DIRECT"})
        nodes = {KEYS[0]: original, KEYS[1]: dict(original, tls=True, **{"skip-cert-verify": True}),
                 KEYS[2]: dict(original, type="direct"), KEYS[3]: dict(original, port=0)}
        invalid = KEYS[2:5] + ["wrong-id"]
        results = []

        def receive(key, value):
            results.append((key, value))

        with patch.object(subscriptions, "_load", return_value={"nodes": nodes}) as load, \
                patch.object(node_probe, "_run", return_value=True) as run:
            node_probe.measure([KEYS[0]] * 2 + [KEYS[1]] + invalid, receive, threading.Event())
        load.assert_called_once_with(SID)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0], {
            KEYS[0]: dict(name="Probe0", type="http", server="127.0.0.1", port=12345, udp=False),
            KEYS[1]: dict(name="Probe1", type="http", server="127.0.0.1", port=12345, udp=False,
                          tls=True, **{"skip-cert-verify": False})})
        self.assertIs(nodes[KEYS[1]]["skip-cert-verify"], True)
        self.assertCountEqual(results, [(k, None) for k in invalid])

    def test_unified_delay_target_and_invalid_delay(self):
        pipe = Mock()
        target = node_probe.DELAY_URL
        self.assertNotEqual(target, compat.lanes.PROBE)
        self.assertEqual(target, "http://cp.cloudflare.com/generate_204")
        alive = json.dumps({"extra": {target: {"alive": True}}})
        pipe.request.side_effect = [b'{"delay": 40}', alive]
        self.assertEqual(node_probe._delay(pipe, "Probe0"), 40)
        method, path = pipe.request.call_args_list[0].args
        self.assertEqual(method, "GET")
        self.assertEqual(path, "/proxies/Probe0/delay?url=http%3A%2F%2Fcp.cloudflare.com"
                              "%2Fgenerate_204&timeout=10000&expected=204")
        for ms in (1, 6000, 9999):
            pipe.request.side_effect = [json.dumps({"delay": ms}), alive]
            self.assertEqual(node_probe._delay(pipe, "Probe0"), ms)
        for status in ({}, {"alive": True}, {"extra": {target: {"alive": 0}}}):
            pipe.request.side_effect = [b'{"delay": 5}', json.dumps(status)]
            self.assertIsNone(node_probe._delay(pipe, "Probe0"))
        for reply in (b'{"delay": 0}', b'{"delay": true}', b'{"delay": 10000}', b'{}',
                      b'not json', OSError(), TimeoutError()):
            pipe.request.side_effect = [reply]
            self.assertIsNone(node_probe._delay(pipe, "Probe0"))

    def test_cancelled_or_missing_core(self):
        cancel = threading.Event()
        cancel.set()
        with patch.object(subscriptions, "_load") as load:
            node_probe.measure(KEYS, self.fail, cancel)
            load.assert_not_called()
        cancel.clear()
        proxy = dict(type="http", server="127.0.0.1", port=12345)
        receive = Mock()
        with patch.object(subscriptions, "_load", return_value={"nodes": dict.fromkeys(KEYS, proxy)}), \
                patch.object(compat.relay, "start", side_effect=FileNotFoundError()):
            node_probe.measure(KEYS, receive, cancel)
        self.assertEqual([c.args for c in receive.call_args_list], [(k, None) for k in KEYS])

    def test_pipe_may_be_ready_before_the_proxy_table(self):
        pipe, child = Mock(), Mock()
        child.poll.return_value = None
        pipe.request.side_effect = [OSError("controller"), b"{}"]
        receive = Mock()
        with patch.object(win32, "Pipe", return_value=pipe), \
                patch.object(compat.relay, "start", return_value=child), \
                patch.object(node_probe, "_delay", return_value=30):
            node_probe._run({KEYS[0]: {"name": "Probe5"}}, receive, threading.Event())
        self.assertEqual(pipe.request.call_count, 2)
        pipe.request.assert_called_with("GET", "/proxies/Probe5", timeout=1)
        receive.assert_called_once_with(KEYS[0], 30)
        child.kill.assert_called_once()

    def test_cancel_during_stagger_does_not_start_more_probes(self):
        pipe, child, receive = Mock(), Mock(), Mock()
        child.poll.return_value = None
        stop = threading.Event()
        started = threading.Event()

        def delay(*args):
            started.set()
            return 15

        def cancel_on_stagger(seconds):
            self.assertEqual(seconds, node_probe._START_INTERVAL)
            self.assertTrue(started.wait(1))
            stop.set()
            return True

        batch = {key: {"name": f"Probe{i}"} for i, key in enumerate(KEYS)}
        with patch.object(win32, "Pipe", return_value=pipe), \
                patch.object(compat.relay, "start", return_value=child) as start, \
                patch.object(node_probe, "_delay", side_effect=delay) as probe, \
                patch.object(stop, "wait", side_effect=cancel_on_stagger):
            node_probe._run(batch, receive, stop)
        self.assertIs(start.call_args.args[2]["unified-delay"], True)
        probe.assert_called_once_with(pipe, "Probe0")
        receive.assert_not_called()
        child.kill.assert_called_once()


class _Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def finish(self):
        try:
            super().finish()
        finally:
            if self.server.tunnel_tls:
                self.request.close()

    def do_CONNECT(self):
        self.server.connects.append(self.path)
        # Only keep the tunnel open after a successful handshake.
        self.close_connection = True
        if self.server.cancel:
            self.server.cancel.set()
            self.server.release.wait(8)
            return
        self.send_response(200)
        self.end_headers()
        if self.server.tunnel_tls:
            try:
                self.request = self.server.tunnel_tls.wrap_socket(self.connection, server_side=True)
            except ssl.SSLError:
                return
            self.setup()
        self.close_connection = False

    def do_HEAD(self):
        # Serve the probe in the tunnel itself. No traffic leaves loopback.
        self.server.heads.append(self.path)
        time.sleep(0.02)
        self.send_response(self.server.status)
        self.end_headers()


@unittest.skipUnless(compat.CORE.is_file(), "Mihomo is unavailable")
class LocalMihomo(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(subscriptions, "ROOT", Path(temp) / "feeds"))
        proxy = self.proxy = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), _Proxy))
        proxy.status, proxy.connects, proxy.heads = 204, [], []
        proxy.tunnel_tls = None
        proxy.cancel, proxy.release = None, threading.Event()
        threading.Thread(target=proxy.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(proxy.shutdown)
        self.addCleanup(proxy.release.set)
        self.enterContext(patch.object(node_probe, "DELAY_URL", "http://127.0.0.1:1/check"))

    def feed(self, count=1, extra=None):
        entries = [dict(name=f"Node {i}", type="http", server="127.0.0.1", port=self.proxy.server_port)
                   for i in range(count)]
        if extra:
            entries.append(extra)
        sid = subscriptions.add("Local", text=json.dumps({"proxies": entries}))
        return list(subscriptions._load(sid)["nodes"])

    def test_concurrent_real_probes_no_public_listener(self):
        keys = self.feed(7)
        results, children = {}, []
        original = compat.relay.start

        def start(*args):
            children.append(original(*args))
            return children[-1]

        def receive(key, value):
            self.assertFalse(any(row.pid == children[-1].pid and row.state == win32.LISTEN
                                 for row in win32.tcp_table()))
            results[key] = value

        with patch.object(compat.relay, "start", side_effect=start):
            node_probe.measure(keys, receive, threading.Event())
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].poll())
        self.assertEqual(self.proxy.connects, ["127.0.0.1:1"] * len(keys))
        # Unified delay issues two requests on the same connection.
        self.assertEqual(self.proxy.heads, ["/check"] * (2 * len(keys)))
        self.assertCountEqual(results, keys)
        self.assertTrue(all(0 < ms < 10000 for ms in results.values()))

    def test_unexpected_status_is_timed_but_not_a_success(self):
        keys = self.feed()
        for status in (200, 302, 503):
            with self.subTest(status=status):
                self.proxy.status = status
                receive = Mock()
                node_probe.measure(keys, receive, threading.Event())
                receive.assert_called_once()
                key, sample = receive.call_args.args
                self.assertEqual(key, keys[0])
                self.assertIsInstance(sample, node_probe.UnexpectedResponse)
                self.assertGreater(sample.ms, 0)

    @unittest.skipUnless(OPENSSL, "OpenSSL required for temporary self-signed test certificates")
    def test_strict_tls_for_both_node_and_https_target(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cert, key = directory / "local.crt", directory / "local.key"
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                        "-out", cert, "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=IP:127.0.0.1"], check=True, timeout=10,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, creationflags=compat.NO_WINDOW)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        get_request, original = self.proxy.get_request, compat.relay.start
        rejected = threading.Event()

        def accept_tls():
            sock, addr = get_request()
            try:
                return ctx.wrap_socket(sock, server_side=True), addr
            except ssl.SSLError as exc:
                if exc.reason == "SSLV3_ALERT_BAD_CERTIFICATE":
                    rejected.set()
                raise

        def trusted(core, folder, cfg, pipe):
            # Mihomo uses this spelling. Trust the fixture in this child only.
            cfg["tls"] = {"custom-certifactes": [cert.read_text()]}
            return original(core, folder, cfg, pipe)

        result = {}
        self.proxy.get_request = accept_tls
        ids = self.feed(0, dict(name="TLS", type="http", server="127.0.0.1",
                                port=self.proxy.server_port, tls=True, **{"skip-cert-verify": True}))
        node_probe.measure(ids, result.__setitem__, threading.Event())
        self.assertIsNone(result[ids[0]])
        self.assertTrue(rejected.wait(1))

        self.proxy.get_request = get_request
        self.proxy.tunnel_tls = ctx
        self.enterContext(patch.object(node_probe, "DELAY_URL", "https://127.0.0.1:1/check"))
        ids = self.feed()
        node_probe.measure(ids, result.__setitem__, threading.Event())
        self.assertIsNone(result[ids[0]])
        with patch.object(compat.relay, "start", side_effect=trusted):
            node_probe.measure(ids, result.__setitem__, threading.Event())
        self.assertGreater(result[ids[0]], 0)

    def test_bad_cipher_cannot_poison_a_valid_node(self):
        keys = self.feed(extra=dict(name="Rejected", type="ss", server="127.0.0.1", port=1,
                                    cipher="unsupported", password="demo"))
        for order in (keys, keys[::-1]):
            with self.subTest(invalid_first=order[0] == keys[1]):
                results = {}
                node_probe.measure(order, results.__setitem__, threading.Event())
                self.assertGreater(results[keys[0]], 0)
                self.assertIsNone(results[keys[1]])

    def test_stop_interrupts_inflight_io(self):
        self.proxy.cancel = threading.Event()
        started = time.monotonic()
        receive = Mock()
        node_probe.measure(self.feed(7), receive, self.proxy.cancel)
        self.assertTrue(self.proxy.cancel.is_set())
        self.assertLess(time.monotonic() - started, 4)
        self.assertLessEqual(len(self.proxy.connects), node_probe._CONCURRENCY)
        receive.assert_not_called()


if __name__ == "__main__":
    unittest.main()
