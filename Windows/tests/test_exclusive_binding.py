"""DPAPI binding lifecycle using temporary files and an in-memory WFP engine.

The normal and elevated entry points run in-process. Never request elevation,
launch a target, open a network connection, or write a system filter.
"""
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from routebar_win import apps, chrome_policy, compat, exclusive, guard, guard_firewall, instance_guard, wfp, win32
from routebar_win import app_switch, service
from routebar_win.compat import lanes
from test_wfp import MemoryEngine


class ExclusiveBinding(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(compat, "DATA", self.base))
        self.enterContext(patch.object(lanes, "ROOT", self.base / "Lanes"))
        self.enterContext(patch.object(lanes, "HOME", self.base / "Legacy"))
        self.enterContext(patch.object(apps, "FILE", self.base / "apps.json"))
        self.enterContext(patch.object(compat, "FROZEN", True))
        self.enterContext(patch.dict(os.environ, ROUTEBAR_HOME=""))
        self.enterContext(patch.object(compat, "_free", return_value=True))
        self.enterContext(patch.object(socket, "socket"))  # elevated port reservation is also simulated
        self.enterContext(patch.object(guard.force, "elevated", return_value=False))
        self.enterContext(patch.object(guard.force, "status", return_value={"locked": False}))
        self.enterContext(patch.object(win32, "tcp_table", return_value=[]))
        self.processes = self.enterContext(patch.object(win32, "processes", return_value=[]))
        self.engine = MemoryEngine()
        self.enterContext(patch.object(wfp.native, "engine", self.engine.open))
        self.prompt = self.enterContext(patch.object(guard_firewall, "run_elevated", side_effect=self.elevate))
        self.host = self.base / "RouteBar.exe"
        self.host.touch()
        self.enterContext(patch.object(sys, "executable", str(self.host)))
        compat.prepare()
        self.exe = self.base / "Demo" / "示例.exe"
        self.exe.parent.mkdir()
        self.exe.touch()
        self.exe.with_name("chrome_100_percent.pak").touch()
        helper = self.exe.with_name("Helper.exe")
        helper.touch()
        self.helpers = [str(helper)]
        self.row = dict(apps.describe({"path": str(self.exe)}), strict=True, port=17900)
        apps.save([self.row])
        self.marker = guard._marker(self.row)
        self.folder = lanes.ROOT / str(self.row["port"])
        self.folder.mkdir()
        self.spec = dict(name="test-only", kind="socks5", host="exit.example.invalid", port=1080, ip="1.1.1.1")
        self.meta, self.cfg = lanes._configuration(self.spec, self.row["port"])
        self.store(self.meta, self.cfg)

    def store(self, meta, cfg):
        lanes._store(self.folder / "lane.json", meta)
        lanes._store(self.folder / "config.yaml", cfg)

    def elevate(self, exe, arguments):
        self.assertEqual(exe, self.host)
        self.assertRegex(arguments, r"^--wfp-change (install|remove|upgrade) [a-f0-9]{16} [a-f0-9]{64}$")
        with patch.object(guard.force, "elevated", return_value=True):
            exclusive.elevated_change(arguments.split())

    def enable(self):
        return guard.change(self.row, True, self.helpers, reviewed=self.helpers, exclusive_mode=True)

    def disable(self):
        return guard.change(self.row, False, self.helpers)

    def as_antigravity(self, *, legacy=False):
        from routebar_win import codex_signer
        self.exe = self.exe.rename(self.exe.with_name("Antigravity.exe"))
        contents = bytearray(256)
        contents[:2], contents[60], contents[96:100], contents[188] = b"MZ", 96, b"PE\0\0", 2
        self.exe.write_bytes(contents)
        self.enterContext(patch.object(codex_signer, "organization", return_value="Google LLC"))
        self.helpers = sorted(apps.codex.required(self.exe, []))
        for helper in self.helpers:
            Path(helper).parent.mkdir(parents=True, exist_ok=True)
            Path(helper).write_bytes(contents)
        self.row = dict(apps.describe({"path": str(self.exe)}), strict=True, port=17900)
        apps.save([self.row])
        self.marker = guard._marker(self.row)
        self.enable()
        rec = exclusive.read(self.row)
        if legacy:
            args = exclusive.paths(rec), rec["ingress"], rec["host"]
            wfp.remove(*args, **exclusive._service(rec))
            wfp.install(*args)
        return rec

    def test_upgrade_old_antigravity_in_place_preserves_binding(self):
        rec = self.as_antigravity(legacy=True)
        before = self.marker.read_bytes()
        state = guard.status(self.row)
        self.assertEqual(state["state"], "issue")
        self.assertTrue(state["serviceUpgrade"])
        with self.assertRaises(lanes._Error):
            guard.require_ready(self.row)
        self.prompt.reset_mock()
        exclusive.repair_service(self.row)
        self.assertEqual(guard.require_ready(self.row), self.exe)
        exclusive.repair_service(self.row)
        self.prompt.assert_called_once()
        self.assertEqual(self.marker.read_bytes(), before)
        self.assertEqual(exclusive.read(self.row), rec)
        self.disable()
        self.assertFalse(self.engine.db)

    def test_cancelled_repair_keeps_original_filters_and_removal(self):
        self.as_antigravity(legacy=True)
        db = self.engine.db.copy()
        self.prompt.side_effect = guard_firewall.Cancelled()
        with self.assertRaisesRegex(lanes._Error, "未授权"):
            exclusive.repair_service(self.row)
        self.assertEqual(self.engine.db, db)
        self.prompt.side_effect = self.elevate
        self.disable()
        self.assertFalse(self.engine.db)

    def test_service_port_collision_refused_before_prompt(self):
        self.as_antigravity(legacy=True)
        self.prompt.reset_mock()
        with patch.object(compat, "_free", return_value=False), self.assertRaisesRegex(lanes._Error, "占用"):
            exclusive.repair_service(self.row)
        self.prompt.assert_not_called()

    def test_service_port_only_given_to_guarded_desktop_child(self):
        from routebar_win import antigravity
        rec = self.as_antigravity()
        with (patch.object(antigravity, "require_safe_start"), patch.object(instance_guard, "launch") as launch,
              patch.object(win32.k32, "SetDllDirectoryW"), patch.dict(os.environ, JETSKI_LS_PORT="1234")):
            apps.launch(self.row["id"], supervisor=object())
            env = launch.call_args.args[3]
            self.assertEqual(env["JETSKI_LS_PORT"], str(rec["ingress"] + 1))
            self.assertEqual(env["HTTPS_PROXY"], apps.dns_guard.environment(rec["ingress"])["HTTPS_PROXY"])
            self.assertEqual(os.environ["JETSKI_LS_PORT"], "1234")

    def as_chrome(self):
        from test_chrome_policy import MemoryRegistry
        self.enterContext(patch.object(chrome_policy, "winreg", MemoryRegistry()))
        self.enterContext(patch.object(chrome_policy.codex_signer, "organization", return_value="Google LLC"))
        self.exe = self.exe.rename(self.exe.with_name("Chrome.exe"))
        self.row = dict(apps.describe({"path": str(self.exe)}), strict=True, port=17900)
        apps.save([self.row])
        self.marker = guard._marker(self.row)

    def enable_chrome(self):
        return guard.change(self.row, True, self.helpers, reviewed=self.helpers,
                            exclusive_mode=True, chrome_consent=True)

    def setup_switch(self):
        """Use real sealed lanes, fake only the exit verifier and global network settings."""
        self.alt = self.folder.with_name("17902")
        self.alt.mkdir()
        self.alt_meta, cfg = lanes._configuration(dict(self.spec, name="new"), 17902)
        lanes._store(self.alt / "lane.json", self.alt_meta)
        lanes._store(self.alt / "config.yaml", cfg)
        self.route = dict(name="new", port=17902)
        self.verified = self.enterContext(patch.object(service, "_verified"))
        self.global_record = self.enterContext(patch.object(service.globalgate, "record", return_value=None))
        self.enterContext(patch.object(service.agent, "ensure"))
        self.as_chrome()
        self.enable_chrome()
        self.prompt.reset_mock()
        self.before = self.marker.read_bytes()
        self.rec = exclusive.read(self.row)
        self.rules = app_switch.review(self.row)

    def test_switch_chrome_keeps_filters_policy_and_ingress_without_uac(self):
        self.setup_switch()
        filters = dict(self.engine.db)
        with patch.object(service, "_change") as launch:
            app_switch.change(self.row, self.route, self.rules)
        self.verified.assert_called_once_with(17902)
        launch.assert_called_once_with("launch", dict(id=self.row["id"], expectedPort=17902,
                                                       strict=True, verify=True))
        moved, = apps.load()
        self.assertEqual(moved, dict(self.row, port=17902))
        self.assertEqual(guard.require_ready(moved), self.exe)
        self.assertEqual(exclusive.read(moved), dict(self.rec, port=17902, pin=exclusive.lane_id(17902)))
        self.assertEqual(self.engine.db, filters)
        self.prompt.assert_not_called()
        chrome_policy.verify(self.rec)
        with self.assertRaises(lanes._Error):
            exclusive.read(self.row)
        self.assertEqual(len(lanes.list_lanes()), 2)

    def test_switch_abort_stale_running_or_failed_exit_leaves_guard_unchanged(self):
        self.setup_switch()
        def fail(_):
            raise lanes._Error("线路未通过核验。")

        def concurrent_launch(_):
            self.processes.return_value = [win32.Process(44, 1, "Helper.exe", self.helpers[0])]
        with patch.object(service, "_change") as launch:
            for probe in (fail, concurrent_launch):
                self.verified.side_effect = probe
                with self.assertRaises(lanes._Error):
                    app_switch.change(self.row, self.route, self.rules)
                self.processes.return_value = []
                self.assertEqual(self.marker.read_bytes(), self.before)
                self.assertEqual(apps.load(), [self.row])
            with self.assertRaises(lanes._Error):
                app_switch.change(self.row, dict(self.route, name="replaced"), self.rules)
            launch.assert_not_called()
        self.prompt.assert_not_called()

    def test_switch_sync_and_launch_failures_restore_old_sealed_binding(self):
        self.setup_switch()
        for action in ("_sync_global", "_change"):
            with self.subTest(action=action), patch.object(service, action, side_effect=[OSError(), None]):
                with self.assertRaisesRegex(lanes._Error, "已恢复原绑定"):
                    app_switch.change(self.row, self.route, self.rules)
                self.assertEqual(self.marker.read_bytes(), self.before)
                self.assertEqual(apps.load(), [self.row])
                self.assertEqual(guard.require_ready(self.row), self.exe)
        self.prompt.assert_not_called()

    def test_switch_lost_launch_response_with_live_process_keeps_new_pin(self):
        self.setup_switch()
        def started(*_):
            self.processes.return_value = [win32.Process(44, 1, "Chrome.exe", str(self.exe))]
            raise lanes._Error("启动超时")
        with patch.object(service, "_change", side_effect=started):
            with self.assertRaisesRegex(lanes._Error, "已切换到新线路"):
                app_switch.change(self.row, self.route, self.rules)
        moved, = apps.load()
        self.assertEqual(moved["port"], 17902)
        self.assertEqual(guard.require_ready(moved), self.exe)
        self.prompt.assert_not_called()

    def test_staged_marker_pins_only_selected_port_on_either_side_of_commit(self):
        self.setup_switch()
        _, _, pending, _ = app_switch._next_pin(self.row, 17902, self.rules)
        compat._write(self.marker, pending)
        self.assertEqual(exclusive.read(self.row), self.rec)
        with self.assertRaises(lanes._Error):
            exclusive.read(dict(self.row, port=17904))
        moved = dict(self.row, port=17902)
        apps.save([moved])
        self.assertEqual(guard.require_ready(moved), self.exe)
        self.assertEqual(exclusive.read(moved)["pin"], exclusive.lane_id(17902))
        lanes._store(self.alt / "lane.json", dict(self.alt_meta, name="altered"))
        with self.assertRaises(lanes._Error):
            guard.require_ready(moved)
        self.prompt.assert_not_called()

    def test_release_chrome_one_confirmation_removes_rules_policy_and_binding(self):
        self.setup_switch()
        self.assertTrue(self.rules.exclusive and self.rules.chrome)
        with patch.object(lanes, "remove") as remove:
            app_switch.release(self.row, self.rules)
            remove.assert_not_called()
        self.prompt.assert_called_once()
        self.assertFalse(self.engine.db)
        self.assertFalse(self.marker.exists())
        chrome_policy.preflight(self.rec)
        self.assertEqual(apps.load(), [])
        with patch.object(os, "startfile") as start:
            app_switch.reopen(self.row)
            start.assert_called_once_with(str(self.exe), cwd=str(self.exe.parent))

    def test_release_shared_application_and_global_route_retained_even_when_unchecked(self):
        self.setup_switch()
        other = dict(self.row, id="0" * 16, path=str(self.base / "other.exe"), name="other")
        apps.save([self.row, other])
        with patch.object(lanes, "remove") as remove:
            app_switch.release(self.row, self.rules, keep=False)
            self.assertEqual(apps.load(), [other])
            remove.assert_not_called()
            self.global_record.return_value = {"port": other["port"]}
            with patch.object(service, "_sync_global"):
                app_switch.release(other, app_switch.review(other), keep=False)
            remove.assert_not_called()

    def test_release_normal_binding_deletes_unused_lane_only_on_explicit_request(self):
        self.setup_switch()
        self.disable()
        self.prompt.reset_mock()
        with patch.object(lanes, "remove") as remove:
            app_switch.release(self.row, app_switch.review(self.row), keep=False)
            remove.assert_called_once_with(self.row["port"])
        self.prompt.assert_not_called()
        self.assertFalse(apps.load())

    def test_release_refuses_changed_consent_tun_or_running_application(self):
        self.setup_switch()
        with self.assertRaises(lanes._Error):
            app_switch.release(self.row, app_switch.Review())
        with patch.object(guard.force, "status", return_value=dict(locked=True)):
            with self.assertRaises(lanes._Error):
                app_switch.release(self.row, self.rules)
        self.processes.return_value = [win32.Process(44, 1, "Chrome.exe", str(self.exe))]
        with self.assertRaises(lanes._Error):
            app_switch.release(self.row, self.rules)
        self.prompt.assert_not_called()
        self.assertEqual(self.marker.read_bytes(), self.before)
        self.assertEqual(apps.load(), [self.row])

    def test_release_preflight_checks_writable_registry_before_uac(self):
        self.setup_switch()
        with patch.object(apps, "save", side_effect=PermissionError()):
            with self.assertRaisesRegex(lanes._Error, "原保护已保留"):
                app_switch.release(self.row, self.rules)
        self.prompt.assert_not_called()
        self.assertEqual(self.marker.read_bytes(), self.before)
        self.assertEqual(guard.require_ready(self.row), self.exe)

    def test_release_cleanup_retry_requires_removed_rule_and_never_prompts_twice(self):
        self.setup_switch()
        with patch.object(apps, "assign", side_effect=OSError()):
            with self.assertRaises(app_switch.CleanupPending):
                app_switch.release(self.row, self.rules)
        self.assertFalse(self.marker.exists())
        self.assertEqual(apps.load(), [self.row])
        with self.assertRaises(lanes._Error):
            app_switch.release(self.row, self.rules)
        app_switch.release(self.row, app_switch.Review())
        self.assertEqual(apps.load(), [])
        self.prompt.assert_called_once()

    def test_switch_stale_target_with_same_name_port_and_ip_rejected(self):
        self.setup_switch()
        choice = app_switch.preview(self.route)
        _, cfg = lanes._configuration(dict(self.spec, name="new"), 17902)
        lanes._store(self.alt / "config.yaml", cfg)
        with self.assertRaisesRegex(lanes._Error, "已变化"):
            app_switch.change(self.row, choice, self.rules)
        self.verified.assert_not_called()
        self.assertEqual(self.marker.read_bytes(), self.before)
        self.prompt.assert_not_called()

    def test_release_chrome_cancel_and_retry(self):
        self.setup_switch()
        self.prompt.side_effect = guard_firewall.Cancelled
        with self.assertRaises(lanes._Error):
            app_switch.release(self.row, self.rules)
        self.assertEqual(self.marker.read_bytes(), self.before)
        self.assertEqual(apps.load(), [self.row])
        self.assertEqual(guard.require_ready(self.row), self.exe)
        self.prompt.side_effect = self.elevate
        app_switch.release(self.row, self.rules)
        self.assertFalse(apps.load())
        self.assertFalse(self.marker.exists())

    def test_chrome_uses_creation_guard_after_binding_verification(self):
        from routebar_win import supervisor
        self.as_chrome()
        self.enable_chrome()
        rec = exclusive.read(self.row)
        with (patch.object(supervisor, "start") as start, patch.object(instance_guard, "launch") as controlled,
              patch.object(win32.k32, "SetDllDirectoryW"), patch.object(apps.agent, "clean_environment", return_value={})):
            for restore in (False, True):
                apps.launch(self.row["id"], restore_session=restore)
                start.assert_called_once_with(self.row["id"], restore_session=restore)
                start.reset_mock()
                controlled.assert_not_called()
                watcher = object()
                apps.launch(self.row["id"], supervisor=watcher, restore_session=restore)
                args, options = controlled.call_args
                self.assertIs(options["supervisor"], watcher)
                self.assertEqual(args[0]["exclusivePort"], rec["ingress"])
                self.assertEqual(args[4], self.helpers)
                self.assertEqual(apps.dns_guard.check_args(args[2], rec["ingress"]), (True, True))
                self.assertEqual("--restore-last-session" in args[2], restore)
                self.assertNotIn("JETSKI_LS_PORT", args[3])
                controlled.reset_mock()
            chrome_policy.remove(rec)
            with self.assertRaises(lanes._Error):
                apps.launch(self.row["id"], supervisor=object())
            controlled.assert_not_called()
            start.assert_not_called()

    def test_no_supervision_or_chrome_restore_for_other_apps(self):
        self.enable()
        with patch.object(instance_guard, "launch") as controlled:
            for options in (dict(supervisor=object()), dict(restore_session=True)):
                with self.assertRaises(lanes._Error):
                    apps.launch(self.row["id"], **options)
            controlled.assert_not_called()

    def test_chrome_denial_is_informational_while_watched_and_connected(self):
        from routebar_win import agent
        from types import SimpleNamespace
        self.as_chrome()
        self.enable_chrome()
        rec = exclusive.read(self.row)
        active = dict(mode="supervised", count=2, port=self.row["port"], exclusivePort=rec["ingress"],
                      state="watching", blocked=3, blockedSource="chatgpt", lastBlocked="cmd.exe")
        listener = SimpleNamespace(state=win32.LISTEN, local=lanes.LOOPBACK, lport=rec["ingress"], pid=1)
        with (patch.object(instance_guard, "status", return_value=active),
              patch.object(agent, "running", return_value=True),
              patch.object(compat, "_read", return_value={"pid": 1}),
              patch.object(win32, "tcp_table", return_value=[listener])):
            def status():
                return guard._exclusive_status(dict(self.row, running=True),
                                               dict(helpers=self.helpers, uncovered=[], chromePolicy=True))
            state = status()
            self.assertEqual((state["state"], state["blocked"], state["blockedSource"]), ("on", 3, "chatgpt"))
            self.assertIn("ChatGPT", state["message"])
            active.update(state="fault", reason="lost")
            self.assertEqual(status()["state"], "issue")

    def test_chrome_consent_is_required_and_policy_loss_blocks_restart(self):
        self.as_chrome()
        with self.assertRaisesRegex(lanes._Error, "确认"):
            self.enable()
        self.prompt.assert_not_called()
        self.assertFalse(self.marker.exists())
        self.enable_chrome()
        record = exclusive.read(self.row)
        self.assertTrue(guard.status(self.row)["chromePolicy"])
        self.assertEqual(guard.require_ready(self.row), self.exe)
        chrome_policy.remove(record)
        self.denied()
        self.disable()
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.engine.db)

    def test_old_chrome_binding_needs_upgrade_but_can_be_removed(self):
        self.as_chrome()
        self.enable_chrome()
        rec = exclusive.read(self.row)
        chrome_policy.remove(rec)
        del rec["chromePolicy"]
        compat._write(self.marker, win32.protect(json.dumps(rec).encode(), guard._entropy(self.row)))
        self.denied()
        self.assertIn("重新启用", guard.status(self.row)["message"])
        self.disable()
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.engine.db)

    def test_chrome_wfp_install_failure_reverts_policy(self):
        self.as_chrome()
        self.engine.fail = "Filter"
        with self.assertRaises(lanes._Error):
            self.enable_chrome()
        self.assertFalse(self.engine.db)
        chrome_policy.preflight(exclusive.read(self.row))
        self.disable()
        self.assertFalse(self.marker.exists())

    def test_chrome_cancel_and_interrupted_removal_can_be_retried(self):
        self.as_chrome()
        self.prompt.side_effect = guard_firewall.Cancelled
        with self.assertRaisesRegex(lanes._Error, "未授权"):
            self.enable_chrome()
        self.assertFalse(self.marker.exists())
        self.prompt.side_effect = self.elevate
        self.enable_chrome()
        rec = exclusive.read(self.row)
        with patch.object(chrome_policy, "remove", side_effect=OSError):
            with self.assertRaises(lanes._Error):
                self.disable()
        self.assertFalse(self.engine.db)
        self.assertTrue(chrome_policy.owned(rec))
        self.denied()
        self.disable()
        self.assertFalse(self.marker.exists())
        chrome_policy.preflight(rec)

    def denied(self):
        self.assertTrue(self.marker.is_file())
        self.assertEqual(guard.status(self.row)["state"], "issue")
        with self.assertRaises(lanes._Error):
            guard.require_ready(self.row)

    def test_dpapi_and_exact_scope_survive_uninstall_for_removal(self):
        self.enable()
        record = exclusive.read(self.row)
        self.assertEqual(exclusive.paths(record), [str(self.exe), *self.helpers])
        self.assertNotIn(record["nonce"].encode(), self.marker.read_bytes())
        self.assertNotIn(record["pin"].encode(), self.marker.read_bytes())
        with self.assertRaises(OSError):
            win32.unprotect(self.marker.read_bytes(), guard._entropy({"id": "0" * 16}))
        self.assertEqual(guard.require_ready(self.row), self.exe)
        state = guard.status(self.row)
        self.assertEqual(state["state"], "on")
        self.assertTrue(state["exclusive"])
        self.assertNotIn("nonce", state)
        self.assertNotIn("pin", state)
        self.exe.unlink()
        Path(self.helpers[0]).unlink()
        self.denied()
        self.assertEqual(guard.recorded_helpers(self.row), self.helpers)
        self.disable()
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.engine.db)

    def test_controlled_launch_uses_ingress_not_lane_port(self):
        self.enable()
        ingress = exclusive.read(self.row)["ingress"]
        with patch.object(instance_guard, "launch") as controlled, \
                patch.object(apps.subprocess, "Popen", side_effect=AssertionError("uncontrolled launch")), \
                patch.object(apps.agent, "clean_environment", return_value={}), \
                patch.object(win32.k32, "SetDllDirectoryW"):
            apps.launch(self.row["id"])
        (row, path, args, env, helpers), options = controlled.call_args
        self.assertEqual((row["port"], row["exclusivePort"]), (self.row["port"], ingress))
        self.assertEqual((path, helpers, options["interactive"]), (self.exe, self.helpers, False))
        self.assertIn(f"--proxy-server=http://127.0.0.1:{ingress}", args)
        self.assertEqual(env["HTTPS_PROXY"], f"http://127.0.0.1:{ingress}")

    def test_resealing_preserves_pin_recreating_same_port_does_not(self):
        self.enable()
        original = exclusive.read(self.row)["pin"]
        self.store(self.meta, self.cfg)
        self.assertEqual(exclusive.lane_id(self.row["port"]), original)
        self.store(*lanes._configuration(self.spec, self.row["port"]))
        self.assertNotEqual(exclusive.lane_id(self.row["port"]), original)
        self.denied()
        self.disable()

    def test_no_uac_for_backup_unverified_or_changed_gate(self):
        spec = dict(self.spec, relay="http", relayHost="relay.example.invalid", relayPort=8080,
                    backupNodeIDs=["test-only"])
        backup = dict(type="trojan", server="backup.example.invalid", port=443)
        with patch.object(compat.subscriptions, "node", return_value=backup):
            pooled = lanes._configuration(spec, self.row["port"])
        for label, data in (("backup", pooled), ("unknown exit", (dict(self.meta, ip=""), self.cfg)),
                            ("rules", (self.meta, dict(self.cfg, rules=["MATCH,REJECT"]))),
                            ("group", (self.meta, dict(self.cfg, **{"proxy-groups": []})))):
            with self.subTest(label=label):
                self.store(*data)
                with self.assertRaises(lanes._Error):
                    self.enable()
                self.assertFalse(self.marker.exists())
        self.prompt.assert_not_called()

    def test_protected_binding_rejects_reassignment_and_downgrade(self):
        self.enable()
        for port in (0, self.row["port"] + 2):
            with self.assertRaises(lanes._Error):
                apps.assign({"id": self.row["id"]}, port)
        with self.assertRaises(lanes._Error):
            apps.set_protection(self.row, False)
        self.assertEqual(apps.load(), [self.row])
        self.disable()
        apps.assign({"id": self.row["id"]}, 17902)
        self.assertEqual(apps.load(), [dict(self.row, port=17902)])

    def test_cancelled_install_and_removal_preserve_previous_state(self):
        self.prompt.side_effect = guard_firewall.Cancelled
        with self.assertRaisesRegex(lanes._Error, "未授权"):
            self.enable()
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.engine.db)
        self.prompt.side_effect = self.elevate
        self.enable()
        before = self.marker.read_bytes()
        self.prompt.side_effect = guard_firewall.Cancelled
        with self.assertRaisesRegex(lanes._Error, "未授权"):
            self.disable()
        self.assertEqual(before, self.marker.read_bytes())
        self.assertEqual(guard.require_ready(self.row), self.exe)

    def test_failed_install_retains_intent_until_absence_is_confirmed(self):
        self.engine.fail = "Filter"
        with self.assertRaises(lanes._Error):
            self.enable()
        self.assertFalse(self.engine.db)
        self.denied()
        self.prompt.reset_mock()
        self.disable()
        self.prompt.assert_not_called()
        self.assertFalse(self.marker.exists())

    def test_removal_failure_keeps_marker_and_all_filters(self):
        self.enable()
        before = self.marker.read_bytes()
        keys = set(self.engine.db)
        self.engine.fail = "Filter"
        with self.assertRaises(lanes._Error):
            self.disable()
        self.assertEqual(before, self.marker.read_bytes())
        self.assertEqual(keys, set(self.engine.db))
        self.engine.fail = None
        self.disable()
        self.assertFalse(self.engine.db)

    def test_corrupt_or_inconsistent_record_blocks_use_and_removal(self):
        self.enable()
        original = self.marker.read_bytes()
        raw = dict(exclusive.read(self.row), ingress=self.row["port"])
        malformed = win32.protect(json.dumps(raw).encode(), guard._entropy(self.row))
        self.prompt.reset_mock()
        for bad in (original[:-1], malformed):
            self.marker.write_bytes(bad)
            self.denied()
            with self.assertRaises(lanes._Error):
                self.disable()
            with self.assertRaisesRegex(lanes._Error, "无法核对防直连记录"):
                apps.assign({"id": self.row["id"]}, 17902)
            self.assertEqual(apps.load(), [self.row])
            self.assertTrue(self.engine.db)
            self.assertEqual(self.marker.read_bytes(), bad)
        self.prompt.assert_not_called()

    def test_record_swapped_during_prompt_rejected_by_elevated_entry(self):
        def swap(exe, args):
            record = exclusive.read(self.row)
            record["ingress"] = 19001 if record["ingress"] == 19000 else 19000
            self.marker.write_bytes(win32.protect(json.dumps(record).encode(), guard._entropy(self.row)))
            self.elevate(exe, args)

        self.prompt.side_effect = swap
        with self.assertRaises(lanes._Error):
            self.enable()
        self.assertFalse(self.engine.db)
        self.denied()

    def test_missing_filter_or_unsealed_lane_fails_closed(self):
        self.enable()
        self.engine.db.popitem()
        self.denied()
        self.disable()
        self.assertFalse(self.engine.db)
        compat._write(self.folder / "config.yaml", self.cfg)
        self.prompt.reset_mock()
        with self.assertRaises(lanes._Error):
            self.enable()
        self.prompt.assert_not_called()

    def test_lost_install_acknowledgement_retains_recovery_record(self):
        def no_confirmation(exe, args):
            self.elevate(exe, args)
            raise OSError("test-only")

        self.prompt.side_effect = no_confirmation
        with self.assertRaises(lanes._Error):
            self.enable()
        self.assertTrue(self.marker.exists())
        self.assertEqual(guard.require_ready(self.row), self.exe)
        self.prompt.side_effect = self.elevate
        self.disable()
        self.assertFalse(self.engine.db)

    def test_changed_route_during_approval_is_rechecked(self):
        def swap_lane(exe, args):
            self.store(*lanes._configuration(self.spec, self.row["port"]))
            self.elevate(exe, args)

        self.prompt.side_effect = swap_lane
        with self.assertRaises(lanes._Error):
            self.enable()
        self.assertFalse(self.engine.db)
        self.denied()

    def test_listener_owner_and_orphaned_status(self):
        from routebar_win import agent, instance_guard
        self.enable()
        ingress = exclusive.read(self.row)["ingress"]
        state = dict(state="watching", exclusivePort=ingress, count=1, port=self.row["port"])
        running = dict(self.row, running=True)
        with patch.object(instance_guard, "status", return_value=state), \
                patch.object(agent, "running", return_value=True), \
                patch.object(agent, "INFO", self.base / "agent.json"):
            compat._write(agent.INFO, {"pid": 101})
            for pid, expected in [(101, "on"), (202, "issue")]:
                win32.tcp_table.return_value = [win32.Tcp(win32.LISTEN, lanes.LOOPBACK, ingress, "", 0, pid)]
                self.assertEqual(guard.status(running)["state"], expected)
            win32.tcp_table.return_value = []
            self.assertEqual(guard.status(running)["state"], "issue")
        stale = instance_guard._record(self.row["id"])
        stale.write_bytes(b"damaged")
        self.assertEqual(guard.status(self.row)["state"], "issue")
        self.disable()
        self.assertFalse(stale.exists())

    def test_running_or_new_helper_rejected_before_prompt(self):
        self.processes.return_value = [win32.Process(42, 1, "Helper.exe", self.helpers[0])]
        with self.assertRaises(lanes._Error):
            self.enable()
        self.processes.return_value = []
        self.exe.with_name("Added.exe").touch()
        with self.assertRaises(lanes._Error):
            self.enable()
        self.prompt.assert_not_called()
        self.assertFalse(self.marker.exists())


if __name__ == "__main__":
    unittest.main()
