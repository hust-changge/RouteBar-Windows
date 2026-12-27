"""End-to-end exit checks with ephemeral Windows cores and loopback-only fixtures."""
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
import unittest
from unittest.mock import patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import chain_probe, compat, win32

lanes = compat.lanes
EXIT = dict(kind="http", host="edge.example", port=3456, user="", password="", ip="")
PIN = "1.1.1.1"
KEY = "a" * 32 + "." + "b" * 32
OPENSSL = shutil.which("openssl")
if not OPENSSL and (git := shutil.which("git")):
    OPENSSL = shutil.which("openssl", path=str(Path(git).parent.parent / "usr/bin"))


class Chain(unittest.TestCase):
    def test_configuration_does_not_expose_an_application_listener(self):
        via = dict(type="anytls", name="DIRECT", server="relay.example", port=8888,
                   **{"dialer-proxy": "DIRECT"})
        cfg = chain_probe._config(EXIT, via)
        self.assertNotIn("port", cfg)
        self.assertEqual(cfg["rules"], ["MATCH,REJECT"])
        listener, = cfg["listeners"]
        self.assertEqual((listener["proxy"], listener["listen"]), ("Exit", "127.0.0.1"))
        self.assertTrue(listener["users"][0]["password"])
        final, relay = cfg["proxies"]
        self.assertEqual(final["dialer-proxy"], "Relay")
        self.assertEqual(relay["name"], "Relay")
        self.assertNotIn("dialer-proxy", relay)
        self.assertNotIn("dialer-proxy", chain_probe._config(EXIT, None)["proxies"][0])
        with self.assertRaises(ValueError):
            chain_probe._config(EXIT, dict(via, server=EXIT["host"], port=EXIT["port"]))

    def test_block_empty_stale_or_insecure_relay_and_missing_pin(self):
        with patch.object(chain_probe, "_measure") as measure, patch.object(lanes, "create") as create:
            with self.assertRaises(ValueError):
                chain_probe.create(EXIT)
            with self.assertRaises(ValueError):
                chain_probe.probe(EXIT, "")
            with self.assertRaises(ValueError):
                chain_probe.probe(dict(EXIT, relay="node"))
            with patch.object(compat.subscriptions, "node", return_value={"skip-cert-verify": True}):
                with self.assertRaises(ValueError):
                    chain_probe.probe(EXIT, KEY)
            with patch.object(compat.subscriptions, "node", return_value={"name": "relay"}), \
                    patch.object(compat.subscriptions, "_load", return_value={"updated": 4}):
                with self.assertRaises(ValueError):
                    chain_probe.create(dict(EXIT, ip=PIN), KEY, updated=3)
                with self.assertRaises(ValueError):
                    chain_probe.probe(EXIT, KEY, updated=3)
            measure.assert_not_called()
            create.assert_not_called()

    def test_committed_route_preserves_hops_and_exact_pin(self):
        route = dict(port=18080, name="Relay → Home 2", ip="1.1.*.*", online=True, chain="HTTP")
        with patch.object(lanes, "create", return_value=18080) as create, \
                patch.object(lanes, "list_lanes", side_effect=[[{"name": "Relay → Home"}], [route]]), \
                patch.object(chain_probe.exclusive, "lane_id", return_value="sealed-token"), \
                patch.object(compat.subscriptions, "node", return_value={"name": "Relay"}):
            saved = chain_probe.create(dict(EXIT, ip=PIN), KEY, title="Home")
            self.assertEqual(saved, dict(route, fingerprint="sealed-token"))
            create.assert_called_once_with(dict(EXIT, ip=PIN, name=saved["name"], relay="node", nodeID=KEY))

    def test_new_route_disappearing_or_offline_rolls_back(self):
        with patch.object(lanes, "create", return_value=18080), \
                patch.object(lanes, "list_lanes", side_effect=[[], [dict(port=18080, online=False)]]), \
                patch.object(lanes, "remove") as remove:
            with self.assertRaises(ValueError):
                chain_probe.create(dict(EXIT, ip=PIN))
            remove.assert_called_once_with(18080)

    def test_batch_excludes_failures_and_does_not_resubmit_cancelled(self):
        results, stop = {}, threading.Event()

        def run(_spec, key, signal, *, updated):
            self.assertIs(signal, stop)
            self.assertEqual(updated, 4)
            if key == "bad":
                raise ValueError()
            return PIN, 42

        versions = {"ok": 4, "bad": 4}
        with patch.object(chain_probe, "probe", side_effect=run) as probe:
            chain_probe.measure(EXIT, ["ok", "bad", "ok"], results.__setitem__, stop, versions)
            self.assertEqual(results, {"ok": 42, "bad": None})
            stop.set()
            chain_probe.measure(EXIT, ["ok"], results.__setitem__, stop, versions)
            self.assertEqual(probe.call_count, 2)


class _TwoHops(BaseHTTPRequestHandler):
    """The first CONNECT reaches the fixed proxy. Only the second reaches HTTPS."""
    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        self.server.trace.append(self.path)
        if self.server.block:
            self.send_error(403)
            return
        self.send_response(200)
        self.end_headers()
        self.close_connection = False
        if self.path == "trace.example:443":
            self.request = self.server.tls.wrap_socket(self.connection, server_side=True)
            self.setup()

    def do_GET(self):
        self.server.trace.append(self.path)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(("ip=" + PIN + "\n").encode())

    def finish(self):
        try:
            super().finish()
        finally:
            self.request.close()


@unittest.skipUnless(compat.CORE.is_file() and OPENSSL, "Requires Mihomo and OpenSSL")
class LocalMihomo(unittest.TestCase):
    def test_only_chained_https_succeeds_and_mismatch_fails(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cert, key = tmp / "trace.crt", tmp / "trace.key"
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                        "-out", cert, "-days", "1", "-subj", "/CN=trace.example",
                        "-addext", "subjectAltName=DNS:trace.example"], check=True, timeout=10,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, creationflags=compat.NO_WINDOW)
        server = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), _TwoHops))
        server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.tls.load_cert_chain(cert, key)
        server.trace, server.block = [], False
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.enterContext(patch.object(compat, "tls", side_effect=lambda: ssl.create_default_context(cafile=cert)))
        self.enterContext(patch.object(lanes, "PROBE", "https://trace.example/check"))
        self.enterContext(patch.object(compat.subscriptions, "ROOT", tmp / "feeds"))
        node = dict(name="Local", server="127.0.0.1", port=server.server_port, type="http")
        sid = compat.subscriptions.add("test", text=json.dumps({"proxies": [node]}))
        node_id, = compat.subscriptions._load(sid)["nodes"]
        cores, start = [], compat._start

        def capture(*args):
            cores.append(start(*args))
            return cores[-1]

        self.enterContext(patch.object(compat, "_start", side_effect=capture))
        actual, delay = chain_probe.probe(EXIT, node_id)
        self.assertEqual(actual, PIN)
        self.assertGreater(delay, 0)
        self.assertEqual(server.trace, ["edge.example:3456", "trace.example:443", "/check"])
        with self.assertRaisesRegex(ValueError, "不符"):
            chain_probe.probe(dict(EXIT, ip="8.8.8.8"), node_id)
        server.trace.clear()
        server.block = True
        with self.assertRaises(ValueError):
            chain_probe.probe(EXIT, node_id)
        self.assertEqual(set(server.trace), {"edge.example:3456"})
        self.assertEqual(len(cores), 3)
        self.assertTrue(all(p.poll() is not None for p in cores))
        self.assertFalse(any(r.state == win32.LISTEN and r.pid in {p.pid for p in cores}
                             for r in win32.tcp_table()))


if __name__ == "__main__":
    unittest.main()
