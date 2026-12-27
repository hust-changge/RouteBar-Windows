"""A real lane from creation to IP pin, failure and recovery. All sockets stay on loopback."""
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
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
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import compat, exclusive, exclusive_proxy, globalgate, mcp_server, physical, quickbind, service
from routebar_win.compat import lanes

KEY = "nic_2123456789abcdef"
LABEL = "Ethernet"
ADAPTER = dict(id=KEY, name=LABEL, available=True, reason="")
OPENSSL = shutil.which("openssl")
if not OPENSSL and (git := shutil.which("git")):
    OPENSSL = shutil.which("openssl", path=str(Path(git).parent.parent / "usr/bin"))


class PhysicalLane(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for obj, key, value in ((compat, "DATA", self.root), (lanes, "ROOT", self.root / "Lanes"),
                                (lanes, "AGENTS", self.root / "Agents"), (lanes, "HOME", self.root / "Legacy")):
            self.enterContext(patch.object(obj, key, value))
        self.cards = self.enterContext(patch.object(physical.physical_nic, "list_adapters",
                                                   return_value=[dict(ADAPTER)]))
        self.nic = self.enterContext(patch.object(physical.physical_nic, "require", return_value=None))
        self.enterContext(patch.object(service.force, "status", return_value={"locked": False}))
        self.port = next(p for p in reversed(lanes.PORTS) if compat._free(p) and compat._free(p + 1))
        self.spec = dict(adapterID=KEY, name="Ethernet", listenPort=self.port)
        compat.prepare()

    def test_rejects_invalid_combined_or_stale_selection_before_engine(self):
        with patch.object(compat, "_start") as start, patch.object(lanes, "_discover") as discover:
            for override in (dict(adapterID=5), dict(adapterID="eth0"), dict(backupNodeIDs=[]),
                             dict(exitPort=17900), dict(exitNodeID="ignored"), dict(relay="node"),
                             dict(kind="http"), dict(host="not-a-valid-host"), dict(listenPort=self.port + 1)):
                with self.assertRaises(lanes._Error):
                    service.perform("create", spec=self.spec | override)
            for cards in ([], [ADAPTER, ADAPTER], [dict(ADAPTER, available=False, reason="Blocked")]):
                self.cards.return_value = cards
                with self.assertRaises(lanes._Error):
                    service.perform("create", spec=self.spec)
            start.assert_not_called()
            discover.assert_not_called()
            self.assertFalse((lanes.ROOT / str(self.port)).exists())

    def test_disallows_reuse_global_proxy_and_ambiguous_marker(self):
        info, cfg = physical.configure(self.spec, self.port)
        info["ip"] = "1.1.1.1"
        folder = lanes.ROOT / str(self.port)
        folder.mkdir()
        lanes._store(folder / "lane.json", info)
        lanes._store(folder / "config.yaml", cfg)
        self.assertEqual(physical.identity(cfg, info), KEY)
        with self.assertRaises(lanes._Error):
            physical.ensure_pin(cfg, "2606:4700:4700::1111")
        self.assertEqual(lanes.list_lanes()[0]["adapterID"], KEY)
        self.assertEqual(mcp_server.Server().call("routebar_list_routes", {})["routes"][0]["adapter_id"], KEY)
        with self.assertRaises(lanes._Error):
            lanes._saved_exit(self.port)
        with self.assertRaises(ValueError):
            physical.identity(cfg, dict(info, adapterID="nic_" + "0" * 16))
        with self.assertRaises(ValueError):
            physical.identity(dict(cfg, proxies=[]), info)
        with patch.object(globalgate, "record", side_effect=AssertionError("must not touch system proxy")):
            with self.assertRaises(lanes._Error):
                globalgate.enable(self.port, [])
            with self.assertRaises(lanes._Error):
                globalgate.enable(17900, [("example", True, self.port)])

    def test_creation_failure_never_installs_or_keeps_a_route(self):
        with patch.object(lanes, "_discover", side_effect=OSError("secret")), \
                patch.object(lanes, "_install") as install, self.assertRaises(lanes._Error) as error:
            service.perform("create", spec=self.spec)
        install.assert_not_called()
        self.assertNotIn("secret", str(error.exception))
        self.assertFalse((lanes.ROOT / str(self.port)).exists())

    def test_missing_card_cannot_start_the_agent_or_use_a_stale_binding(self):
        with patch.object(service, "_route", return_value=dict(physicalExit=True, adapterID=KEY)), \
                patch.object(service.agent, "ensure") as start, patch.object(lanes, "verify") as verify:
            self.cards.return_value = []
            with self.assertRaises(lanes._Error):
                service._verified(self.port)
            start.assert_not_called()
            verify.assert_not_called()

    def test_app_first_wizard_can_select_physical_route(self):
        with patch.object(compat.subscriptions, "catalog", return_value=[]):
            self.assertEqual(quickbind.choices()["adapters"], [ADAPTER])
        current = dict(routes=[dict(physicalExit=True, name="Demo", port=17900,
                                    ip="masked", online=True, chain="Ethernet")], feeds=[])
        self.assertEqual([c["port"] for c in quickbind.exits(current)], [17900])
        current["routes"][0]["online"] = False
        self.assertFalse(list(quickbind.exits(current)))

    def test_mcp_preview_rechecks_availability_after_confirmation(self):
        read, control = mcp_server.Server(), mcp_server.Server(control=True)
        self.cards.return_value = [dict(ADAPTER, name="private@example.invalid", mac="PRIVATE")]
        shown = read.call("routebar_list_adapters", {})["adapters"]
        self.assertEqual(shown[0]["adapter_id"], KEY)
        self.assertNotIn("private", json.dumps(shown).lower())
        args = dict(name="Desktop", listen_port=self.port, adapter_id=KEY)
        name = "routebar_create_physical_route"
        with self.assertRaises(mcp_server.ToolError):
            read.call(name, args)
        self.assertTrue(control.call(name, args)["preview"])
        with self.assertRaises(mcp_server.ToolError):
            control.call(name, dict(args, relay_node_id=KEY))

        def change(*_):
            self.cards.return_value = []
            return True

        with patch("routebar_win.mcp_confirm.confirm", side_effect=change), patch.object(lanes, "create") as create:
            with self.assertRaises(mcp_server.ToolError):
                control.call(name, dict(args, apply=True))
            create.assert_not_called()

    @unittest.skipUnless(OPENSSL and compat.CORE.is_file(), "Windows engine and OpenSSL required")
    def test_real_core_loopback_bridge_pinning_and_adapter_loss(self):
        cert, key = self.root / "test.crt", self.root / "test.key"
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                        "-out", str(cert), "-days", "1", "-subj", "/CN=1.1.1.1",
                        "-addext", "subjectAltName=IP:1.1.1.1"], check=True, timeout=12,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, creationflags=compat.NO_WINDOW)

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = ("ip=" + self.server.exit_ip + "\n").encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), Handler))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.exit_ip = "1.1.1.1"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.enterContext(patch.object(compat, "tls", return_value=ssl.create_default_context(cafile=cert)))
        self.enterContext(patch.object(lanes, "PROBE", "https://1.1.1.1/trace"))
        observed = []

        def local_only(adapter_id, ip, port, timeout):
            observed.append((adapter_id, str(ip), port))
            if observed[-1] != (KEY, "1.1.1.1", 443):
                raise OSError("wrong synthetic destination")
            return socket.create_connection(server.server_address, timeout=timeout)

        self.enterContext(patch.object(physical.physical_nic, "connect", side_effect=local_only))
        errors, workers = [], []
        stop = threading.Event()

        def serve():
            try:
                compat._worker(self.port, stop.is_set)
            except Exception as exc:
                errors.append(exc)

        def start(folder, port):
            self.assertEqual(port, self.port)
            thread = threading.Thread(target=serve, daemon=True)
            workers.append(thread)
            thread.start()

        self.enterContext(patch.object(lanes, "_install", side_effect=start))
        folder = lanes.ROOT / str(self.port)
        try:
            service.perform("create", spec=self.spec)
            self.assertGreaterEqual(len(observed), 2)  # discovery, then production pin
            pin = exclusive.lane_id(self.port)
            rec = dict(port=self.port, pin=pin)
            self.assertTrue(exclusive_proxy._active(rec))
            cfg = lanes._read(folder / "config.yaml", require_sealed=True)
            self.assertEqual(cfg["proxies"], [physical._marker(KEY)])
            self.assertNotIn(KEY.encode(), (folder / "config.yaml").read_bytes())
            self.assertEqual(compat.trace_address(compat.fetch_via(self.port, lanes.PROBE)[0]), server.exit_ip)
            server.exit_ip = "8.8.8.8"
            self.assertFalse(lanes.verify(self.port))
            self.assertFalse(exclusive_proxy._active(rec))
            server.exit_ip = "1.1.1.1"
            self.assertTrue(lanes.verify(self.port))
            self.nic.side_effect = ValueError("lost")
            workers[0].join(6)
            self.assertFalse(workers[0].is_alive())
            self.assertFalse(lanes.list_lanes()[0]["online"])
            self.assertFalse(exclusive_proxy._active(rec))
            self.nic.side_effect = None
            start(folder, self.port)
            # The most recent explicit check token survives restarts.
            self.assertTrue(lanes._wait(folder, lanes._read(folder / "check")))
            self.assertEqual(exclusive.lane_id(self.port), pin)
            self.assertTrue(exclusive_proxy._active(rec))
        finally:
            stop.set()
            for worker in workers:
                worker.join(10)
        self.assertFalse(errors)
