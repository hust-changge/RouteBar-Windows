"""Windows MCP contract and local configuration, without contacting any proxy."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

WINDOWS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WINDOWS))
from routebar_win import mcp_server as m, mcp_confirm
from routebar_win.mcp_common import label

OFFICE = dict(state="connected", corplink_running=True, service_running=None, adapter_up=True,
              vpn_connected=True, dns_configured=False, full_tun_guard_blocked=False,
              route_scope="split", intranet_tested=False)


class WindowsServer(unittest.TestCase):
    def setUp(self):
        self.server = m.Server(control=True)
        self.home = self.enterContext(tempfile.TemporaryDirectory())
        root = Path(self.home)
        for mod, key, value in ((m.compat, "DATA", root), (m.lanes, "ROOT", root / "Lanes"),
                                (m.subscriptions, "ROOT", root / "Subscriptions"),
                                (m.apps, "FILE", root / "apps.json")):
            self.enterContext(patch.object(mod, key, value))
        self.enterContext(patch.object(m.globalgate, "owned", return_value=False))
        self.enterContext(patch.object(m.globalgate, "record", return_value=None))
        self.locked = self.enterContext(patch.object(m.force, "status", return_value={"locked": False}))
        self.confirm = self.enterContext(patch.object(mcp_confirm, "confirm", return_value=False))
        self.enterContext(patch.object(m.apps.win32, "processes", return_value=[]))
        self.verify = self.enterContext(patch.object(m.service, "_verified"))
        self.create = self.enterContext(patch.object(m.lanes, "create", return_value=17900))

    def call(self, tool, **args):
        return self.server.call("routebar_" + tool, args)

    def fixture_route(self):
        folder = m.lanes.ROOT / "17900"
        folder.mkdir(parents=True)
        self.config = folder / "lane.json"
        m.compat._write(self.config, dict(name="Route A", ip="192.0.2.3", chain="private chain",
                                          nodeExit=True, metadata="PRIVATE"))
        return self.call("list_routes")["routes"][0]["route_id"]

    def fixture_nodes(self):
        data = [dict(name="https://private.invalid", updated=41, nodes=[
            dict(name="HK", kind="ss", insecure=False, id="node-raw"),
            dict(name="US", kind="trojan", insecure=False, id="node-next"),
            dict(name="198.51.100.1", kind="trojan", insecure=True, id="node-insecure")])]
        self.enterContext(patch.object(m.subscriptions, "catalog", return_value=data))
        return self.call("list_nodes")["nodes"]

    def test_default_mode_and_validation(self):
        read = m.Server()
        self.assertEqual(len(read.tools()), 6)
        self.assertEqual(len(self.server.tools()), 11)
        self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in read.tools()))
        for name in ("create_route", "import_nodes", "remove_route", "set_app_route", "force", "global"):
            with self.assertRaises(m.ToolError):
                read.call("routebar_" + name, {})
        for name, args in (("list_apps", {"path": "hidden"}), ("list_nodes", {"limit": True}),
                           ("list_nodes", {"limit": 500}), ("list_nodes", {"offset": -1}),
                           ("import_nodes", {"url": "https://example.invalid"}),
                           ("set_app_route", {"app_id": "app_" + "0"*16, "expected_port": False,
                                              "route_id": "unbound"})):
            with self.assertRaises(m.ToolError):
                self.call(name, **args)
        self.confirm.assert_not_called()

    @patch("routebar_win.office", create=True)
    def test_office_is_local_read_only_in_both_modes(self, office):
        blocked = [self.enterContext(patch(target)) for target in
                   ("socket.socket", "socket.getaddrinfo", "subprocess.Popen",
                    "routebar_win.service._change", "routebar_win.compat.operation")]
        name = "routebar_check_office"
        for server in (m.Server(), self.server):
            tool, = [t for t in server.tools() if t["name"] == name]
            self.assertEqual(tool["inputSchema"], dict(type="object", properties={}, required=[],
                                                       additionalProperties=False))
            self.assertEqual(tool["annotations"], dict(readOnlyHint=True, destructiveHint=False,
                                                        openWorldHint=False, idempotentHint=True))
            for key in ("apply", "host", "probe", "path"):
                with self.assertRaises(m.ToolError):
                    server.call(name, {key: True})
            office.status.assert_not_called()
            office.status.return_value = dict(OFFICE, name="PRIVATE", path=r"C:\PRIVATE",
                                              address="192.0.2.1", metadata={"ignored": "PRIVATE"})
            result = m.mcp_stdio._invoke(server, name, {}, "2025-11-25", server.settings()[1])
            office.status.assert_called_once_with()
            office.status.reset_mock()
            self.assertFalse(result["isError"])
            self.assertEqual(result["structuredContent"], OFFICE)
            self.assertEqual(json.loads(result["content"][0]["text"]), OFFICE)
        self.assertEqual(os.listdir(self.home), [])
        for action in [self.confirm, self.verify, self.create, *blocked]:
            action.assert_not_called()

    @patch("routebar_win.office", create=True)
    def test_office_checks_types_enums_and_hides_provider_errors(self, office):
        for state in ("not_running", "running", "disconnected", "connected", "degraded", "unknown"):
            for scope in ("none", "split", "ipv4", "ipv6", "dual", "unknown"):
                data = dict(OFFICE, state=state, route_scope=scope)
                office.status.return_value = data
                self.assertEqual(self.call("check_office"), data)

        invalid = [None, [], {}, dict(OFFICE, state="PRIVATE"), dict(OFFICE, route_scope="192.0.2.1"),
                   dict(OFFICE, state=["connected"]), dict(OFFICE, route_scope=None),
                   dict(OFFICE, intranet_tested=True), dict(OFFICE, intranet_tested=0),
                   RuntimeError("PRIVATE"), m.ToolError("PRIVATE")]
        for key in OFFICE.keys() - {"state", "route_scope", "intranet_tested"}:
            invalid.extend({**OFFICE, key: value} for value in (0, 1, "PRIVATE", {"unexpected": "PRIVATE"}))
            invalid.append({k: v for k, v in OFFICE.items() if k != key})
        for value in invalid:
            with self.subTest(value=value):
                office.status.side_effect = [value]
                result = m.mcp_stdio._invoke(self.server, "routebar_check_office", {}, "2025-11-25", "control")
                self.assertEqual(result, dict(isError=True, content=[dict(type="text", text="无法读取本机飞连状态。")]))

    def test_only_safe_data_and_paginated_nodes(self):
        self.fixture_route()
        nodes = self.fixture_nodes()
        data = json.dumps([self.call("list_routes"), nodes])
        for secret in ("192.0.2", "PRIVATE", "198.51", "private", "node-raw", "node-next"):
            self.assertNotIn(secret, data)
        self.assertEqual(self.call("list_nodes", query="TROJAN", limit=1)["next_offset"], 1)
        self.assertFalse(nodes[2]["exit_allowed"])
        for value in ("http：／／example.com", "name\nattack", "user@domain", "token123", "C:\\a", "\u202eabc"):
            self.assertEqual(label(value, "safe"), "safe")
        self.assertEqual(label("日本 2", ""), "日本 2")
        self.assertIn("香港", label("🇭🇰 香港 | 专线 02", "节点"))

    def test_preview_decline_confirm_and_fixed_service_arguments(self):
        a, b, insecure = self.fixture_nodes()
        args = dict(name="香港 1", exit_node_id=a["node_id"], relay_node_id=b["node_id"], listen_port=17900)
        self.assertTrue(self.call("create_route", **args)["preview"])
        self.confirm.assert_not_called()
        self.assertEqual(os.listdir(self.home), [])
        for bad in (dict(name="http://server"), dict(listen_port=17952), dict(listen_port=17901),
                    dict(apply=1), dict(relay_node_id=a["node_id"]), dict(exit_node_id=insecure["node_id"]),
                    dict(exit_node_id="node_" + "3"*16), dict(path="bad")):
            with self.assertRaises(m.ToolError):
                self.call("create_route", **{**args, **bad})
        self.confirm.assert_not_called()
        with self.assertRaises(m.ToolError):
            self.call("create_route", apply=True, **args)
        self.create.assert_not_called()
        self.confirm.return_value = True
        self.assertTrue(self.call("create_route", apply=True, **args)["applied"])
        self.create.assert_called_once_with(dict(name="香港 1", exitNodeID="node-raw", relay="node",
                                                 nodeID="node-next", listenPort=17900))
        self.assertNotIn("node-raw", str(self.confirm.call_args))

    def test_real_local_binding_roundtrip_no_network(self):
        rid = self.fixture_route()
        path = Path(self.home) / "Demo.exe"
        path.touch()
        with patch.object(m.apps, "candidates", return_value=[dict(path=str(path), name="Demo")]):
            app = self.call("list_apps", include_candidates=True)["apps"][0]
            args = dict(app_id=app["app_id"], expected_port=0, route_id=rid)
            with self.assertRaisesRegex(m.ToolError, "严格保护"):
                self.call("set_app_route", **args)
            self.confirm.assert_not_called()
            path.with_name("chrome.dll").touch()
            self.assertTrue(self.call("set_app_route", **args)["preview"])
            self.verify.assert_not_called()
            self.confirm.return_value = True
            self.assertTrue(self.call("set_app_route", apply=True, **args)["applied"])
            self.verify.assert_called_once_with(17900)
            self.assertEqual(self.call("list_apps")["apps"][0]["port"], 17900)
            self.assertIs(m.apps.load()[0]["strict"], True)
            with self.assertRaises(m.ToolError):
                self.call("set_app_route", apply=True, **args)
            with self.assertRaises(m.ToolError):
                self.call("remove_route", route_id=rid, apply=True)
            self.call("set_app_route", app_id=app["app_id"], expected_port=17900,
                      route_id="unbound", apply=True)
            self.assertEqual(m.apps.load(), [])
            self.assertNotIn(str(path), str(self.confirm.call_args_list))

    def test_replaced_config_during_confirmation_does_not_remove(self):
        rid = self.fixture_route()

        def changed(*args):
            self.config.write_bytes(self.config.read_bytes() + b" ")
            return True

        self.confirm.side_effect = changed
        with patch.object(m.lanes, "remove") as remove, self.assertRaises(m.ToolError):
            self.call("remove_route", route_id=rid, apply=True)
        remove.assert_not_called()

    def test_tun_lock_no_confirmation(self):
        self.locked.return_value = {"locked": True}
        with self.assertRaises(m.ToolError):
            self.call("remove_route", route_id=self.fixture_route(), apply=True)
        self.confirm.assert_not_called()

    def test_no_exception_leak(self):
        with patch.object(m.subscriptions, "catalog", side_effect=RuntimeError("PRIVATE")):
            with self.assertRaises(m.ToolError) as error:
                self.call("list_nodes")
            self.assertNotIn("PRIVATE", str(error.exception))

    def test_cli_has_both_modes_and_no_profile_changes(self):
        for mode, count in (([], 6), (["--control"], 11)):
            requests = [dict(id=0, method="initialize", params={"protocolVersion": "2025-11-25"}),
                        dict(method="notifications/initialized"), dict(id=1, method="tools/list"),
                        dict(id=2, method="tools/call", params={"name": "routebar_status"})]
            payload = "".join(json.dumps(dict(jsonrpc="2.0", **item)) + "\n" for item in requests)
            proc = subprocess.run([sys.executable, "-IB", str(WINDOWS / "run.py"), "mcp", *mode],
                                  input=payload.encode(), env=dict(os.environ, ROUTEBAR_HOME=self.home),
                                  timeout=12, capture_output=True, check=True)
            replies = {item["id"]: item["result"] for item in map(json.loads, proc.stdout.splitlines())}
            self.assertEqual(len(replies[1]["tools"]), count)
            self.assertIn("routebar_check_office", {tool["name"] for tool in replies[1]["tools"]})
            self.assertFalse(replies[2]["isError"])
            self.assertEqual(os.listdir(self.home), [])
