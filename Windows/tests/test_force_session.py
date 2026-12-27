"""Session, rollback and preflight tests. No elevation, route changes or network."""
import contextlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory(prefix="routebar-force-")
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import VERSION, agent, apps, compat, force, service, win32
from routebar_win.compat import lanes


class ForceSession(unittest.TestCase):
    def setUp(self):
        compat.prepare()
        self.exe = Path(HOME.name) / "sample.exe"
        self.exe.touch()
        self.rows = [dict(id="a", path=str(self.exe), name="QA", port=18080, forced=False)]
        self.state = dict(self.rows[0], running=False, proxied=0, direct=0, warning="")
        with self.subTest("isolated profile"):
            self.assertEqual(compat.DATA, Path(HOME.name))
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.addCleanup(self.clean)
        self.mock(apps, "load", self.rows)
        self.status = self.mock(apps, "status", [self.state])
        self.mock(agent, "running", True)
        compat._write(agent.INFO, dict(version=VERSION, pid=100))
        self.mock(lanes, "list_lanes", [dict(port=18080, online=True)])
        self.system = self.mock(force, "_system_clear", True)
        self.interface = self.mock(force, "_interface", None)
        self.conflict = self.mock(force.route_guard, "reason", "")
        self.mock(win32, "processes", [win32.Process(20, 100, "mihomo.exe", str(compat.CORE))])
        self.table = self.mock(win32, "tcp_table", [
            win32.Tcp(win32.LISTEN, "127.0.0.1", p, "", 0, 20) for p in (18080, 18081)])
        # These tests cannot accidentally launch an elevated app or core.
        self.prompt = self.mock(force, "_prompt", None)
        self.spawn = self.mock(compat, "_start", None)
        self.admin = self.mock(force, "elevated", False)

    def mock(self, obj, name, result):
        return self.stack.enter_context(patch.object(obj, name, return_value=result))

    def clean(self):
        for file in (force.STOP, force.REQUEST, force.HOST, force.READY):
            file.unlink(missing_ok=True)

    def test_no_implicit_elevation_or_run(self):
        self.assertEqual(force.status()["state"], "off")
        with self.assertRaises(lanes._Error):
            force.timed(60)
        with self.assertRaises(lanes._Error):
            force.host("unexpected")
        with self.assertRaises(lanes._Error):
            service.perform("force", mode="on")
        self.prompt.assert_not_called()
        self.spawn.assert_not_called()
        self.assertFalse(force.REQUEST.exists())

    def test_check_only(self):
        self.assertIn("未启用", service.perform("force", mode="check"))
        self.assertFalse(force.REQUEST.exists())
        self.spawn.assert_not_called()
        self.assertFalse(force.status()["enabled"])

    def test_conflicting_routes_block_before_consent_or_kernel(self):
        self.conflict.return_value = "conflicting defaults"
        with self.assertRaisesRegex(lanes._Error, "conflicting defaults"):
            force.check()
        with self.assertRaisesRegex(lanes._Error, "conflicting defaults"):
            force._prepare()
        self.assertFalse(force.REQUEST.exists())
        self.prompt.assert_not_called()
        self.spawn.assert_not_called()

    def test_conflict_and_unverified_owner(self):
        for blocked, value in [(self.system, False), (self.interface, 65), (self.table, self.table.return_value[:1]),
                               (self.status, [dict(self.state, running=True)])]:
            old = blocked.return_value
            blocked.return_value = value
            with self.assertRaises(lanes._Error):
                force._prepare()
            blocked.return_value = old
            self.assertFalse(force.REQUEST.exists())
        self.assertEqual(force._missing({18080}, 99), {18080})

    def test_foreign_listener_is_quarantined_without_switching_other_ports(self):
        controller = Mock()
        with patch.object(compat, "_choose") as choose:
            blocked = force._guard(controller, {18080, 18082}, 100, set())
            self.assertEqual(blocked, {18082})
            choose.assert_called_once_with(controller, "Guard18082", "REJECT")
            self.table.return_value += [win32.Tcp(win32.LISTEN, "127.0.0.1", p, "", 0, 20)
                                        for p in (18082, 18083)]
            self.assertFalse(force._guard(controller, {18080, 18082}, 100, blocked))
            choose.assert_called_with(controller, "Guard18082", "Lane18082")

    def test_preflight_timeout_is_sanitized(self):
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("sensitive", 10)):
            with self.assertRaises(lanes._Error) as caught:
                force.check()
            self.assertNotIn("sensitive", str(caught.exception))

    def test_pending_adapter_retains_stop_ticket(self):
        force._prepare()
        self.interface.return_value = 88
        with patch.object(force.time, "monotonic", side_effect=[0, 11]):
            with self.assertRaises(lanes._Error):
                force.stop()
        self.assertTrue(force.REQUEST.exists())
        self.interface.return_value = None
        force.stop()
        self.assertFalse(force.REQUEST.exists())

    def test_cancelled_consent_removes_ticket(self):
        self.prompt.side_effect = lanes._Error("cancel")
        with patch.object(compat, "FROZEN", True), patch.dict(os.environ):
            del os.environ["ROUTEBAR_HOME"]
            with self.assertRaisesRegex(lanes._Error, "cancel"):
                force.start()
        self.assertFalse(force.status()["locked"])
        self.assertFalse(force.STOP.exists())

    def test_stale_request_blocks_launch_and_assignment_until_stopped(self):
        token = force._prepare()
        self.assertTrue(force._matching(token))
        self.assertEqual(force.status()["state"], "pending")
        with patch.object(apps, "launch") as launch:
            for action, req in [("launch", {"id": "a"}), ("assign", {"port": 0}), ("global", {"enabled": True})]:
                with self.assertRaises(lanes._Error):
                    service.perform(action, **req)
            launch.assert_not_called()
        service.perform("force", mode="off")
        self.assertFalse(force._matching(token))
        self.assertEqual(force.status()["state"], "off")

    def test_active_requires_live_route_and_same_application(self):
        force._prepare()
        with force.HOST.open("rb") as host, force.READY.open("rb") as ready:
            for stream in (host, ready):
                win32.flock(stream, win32.LOCK_EX | win32.LOCK_NB)
            self.assertFalse(force.status()["enabled"])
            self.mock(force, "_routed", True)
            self.assertTrue(force.status()["enabled"])
            self.table.return_value = []
            self.assertEqual(force.status()["unavailable"], [18080])
            with self.assertRaises(lanes._Error), patch.object(agent, "ensure"):
                service.perform("launch", id="a")
            self.rows[0]["port"] = 18082
            self.assertFalse(force.status()["enabled"])
        self.assertEqual(force.status()["state"], "pending")

    def test_host_revalidates_before_any_core(self):
        token = force._prepare()
        self.admin.return_value = True
        with self.assertRaises(lanes._Error):
            force.host("stale")
        self.rows[0]["port"] = 18082
        with self.assertRaises(lanes._Error):
            force.host(token)
        self.spawn.assert_not_called()

    def test_running_session_and_controlled_stop(self):
        token = force._prepare()
        self.admin.return_value = True
        child = Mock()
        child.poll.return_value = None
        self.spawn.return_value = child
        controller = Mock()
        controller.request.return_value = json.dumps({"tun": {"enable": True, "device": force.DEVICE}})
        self.mock(win32, "Pipe", controller)
        routed = self.mock(force, "_routed", True)
        def stopping(_):
            self.assertTrue(force.status()["enabled"])
            force.STOP.touch()
            routed.return_value = False
        with patch.object(force.time, "sleep", stopping):
            force.host(token)
        self.assertTrue(self.spawn.call_args.kwargs["admin_pipe"])
        child.kill.assert_called_once()
        controller.request.assert_any_call("PATCH", "/configs", {"tun": {"enable": False}}, timeout=3)
        self.assertFalse(force.status()["enabled"])
        force.stop()

    def test_helper_death_releases_lock_and_freezes_launch(self):
        token = force._prepare()
        self.admin.return_value = True
        child = Mock()
        child.poll.return_value = 1
        self.spawn.return_value = child
        with self.assertRaises(lanes._Error):
            force.host(token)
        self.assertFalse(force._held(force.HOST))
        self.assertEqual(force.status()["state"], "pending")

    def test_invalid_timeout_no_side_effect(self):
        self.admin.return_value = True
        for seconds in (0, 5, 301, True):
            with self.assertRaises(lanes._Error):
                force.timed(seconds)
        self.spawn.assert_not_called()
        self.assertFalse(force.REQUEST.exists())


if __name__ == "__main__":
    unittest.main()
