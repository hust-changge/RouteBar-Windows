"""Offline status checks for a supervised desktop and its embedded Node worker."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import agent, apps, compat, dns_guard, exclusive, guard, instance_guard, win32


class ProtectedStatus(unittest.TestCase):
    def setUp(self):
        exe = Path(HOME.name) / "App" / "Antigravity.exe"
        server = exe.parent / "resources" / "bin" / "language_server.exe"
        self.row = dict(id="0123456789abcdef", path=str(exe), forced=True, port=18080)
        self.binding = dict(main=str(exe), kind="antigravity", helpers=[str(server)], ingress=19555)
        self.members = {10: 100, 20: 200, 30: 300}
        self.active = dict(id=self.row["id"], pid=10, created=100, pids=self.members.copy(),
                           count=3, state="watching", mode="supervised", port=18080, exclusivePort=19555)
        self.processes = [win32.Process(10, 1, exe.name, str(exe)),
                          win32.Process(20, 10, server.name, str(server)),
                          win32.Process(30, 99, exe.name, str(exe))]
        self.args = dns_guard.flags(19555, proxy_local=True)
        self.lines = {10: subprocess.list2cmdline([str(exe), *self.args]),
                      30: subprocess.list2cmdline([str(exe), "--import", "worker.mjs"])}
        self.enterContext(patch.object(apps, "load", return_value=[self.row]))
        self.enterContext(patch.object(exclusive, "read", return_value=self.binding))
        self.snapshot = self.enterContext(patch.object(instance_guard, "status", return_value=self.active))
        self.enterContext(patch.object(instance_guard, "created", side_effect=self.members.get))
        self.enterContext(patch.object(win32, "processes", return_value=self.processes))
        self.command = self.enterContext(patch.object(win32, "command_line", side_effect=self.lines.get))
        self.tcp = self.enterContext(patch.object(win32, "tcp_table", return_value=[]))

    def status(self):
        row, = apps.status()
        return row

    def guard_status(self):
        listener = SimpleNamespace(pid=90, state=win32.LISTEN, local="127.0.0.1", lport=19555)
        self.tcp.return_value = [listener]
        with patch.object(agent, "running", return_value=True), patch.object(compat, "_read", return_value={"pid": 90}):
            return guard._exclusive_status(dict(self.row, running=True), dict(helpers=[], uncovered=[]))

    def test_exact_supervised_snapshot_uses_the_real_root(self):
        row = self.status()
        self.assertEqual((row["launchState"], row["dnsState"], row["warning"]), ("matched", "applied", ""))
        self.command.assert_called_once_with(10)

    def test_no_legacy_or_unmanaged_shortcut(self):
        self.active.pop("mode")
        self.assertEqual(self.status()["launchState"], "mismatch")
        self.snapshot.return_value = None
        self.assertEqual(self.status()["launchState"], "mismatch")

    def test_scope_identity_and_complete_member_set_required(self):
        for changes in (dict(state="fault"), dict(id="1" * 16), dict(port=18081), dict(exclusivePort=19551),
                        dict(pid=20, created=200), dict(pid=77), dict(created=111), dict(count=2),
                        dict(pids=None), dict(pids={10: 100, 20: 200}),
                        dict(pids={**self.members, 50: 500}), dict(pids={**self.members, 30: 0})):
            with self.subTest(changes=changes):
                self.snapshot.return_value = dict(self.active, **changes)
                self.assertEqual(self.status()["launchState"], "mismatch")
        self.command.assert_not_called()

    def test_reused_or_disappeared_helper_pid_is_not_trusted(self):
        for stamp in (201, 0, None):
            self.members[20] = stamp
            self.assertTrue(self.status()["warning"])

    def test_outside_process_warns_even_with_matching_parent_and_flags(self):
        self.processes.append(win32.Process(40, 10, "Antigravity.exe", self.row["path"]))
        self.lines[40] = self.lines[10]
        self.assertEqual(self.status()["launchState"], "mismatch")

    def test_root_proxy_and_dns_still_checked(self):
        self.lines[10] = subprocess.list2cmdline([self.row["path"], *dns_guard.flags(18080, proxy_local=True)])
        self.assertEqual(self.status()["launchState"], "mismatch")
        self.lines[10] = subprocess.list2cmdline([self.row["path"], self.args[0], self.args[-1]])
        self.assertEqual(self.status()["dnsState"], "missing")
        self.lines[10] = None
        self.assertEqual(self.status()["launchState"], "unknown")

    def test_direct_connection_warning_survives_verified_launch(self):
        self.tcp.return_value = [SimpleNamespace(pid=30, state=win32.ESTABLISHED, remote="1.1.1.1", rport=443)]
        row = self.status()
        self.assertEqual(row["direct"], 1)
        self.assertIn("公网直连", row["warning"])

    def test_block_counts_and_safe_name_do_not_turn_into_a_session_fault(self):
        self.assertEqual(self.guard_status()["blocked"], 0)
        self.active.update(blocked=2, lastBlocked="shell.exe")
        status = self.guard_status()
        self.assertEqual((status["state"], status["blocked"], status["lastBlocked"]), ("on", 2, "shell.exe"))
        self.assertIn("2 次", status["message"])
        self.assertIn("shell.exe", status["message"])

    def test_no_path_or_argument_in_guard_message(self):
        for name in (r"C:\private\secret.exe", "shell.exe --arg", "test\n.exe", "x" * 65 + ".exe", 5):
            self.active.update(blocked=1, lastBlocked=name)
            status = self.guard_status()
            self.assertEqual(status["blocked"], 1)
            self.assertNotIn("lastBlocked", status)
            self.assertNotIn(str(name), status["message"])

    def test_fault_and_stale_listener_take_precedence_over_counters(self):
        self.active.update(blocked=2, lastBlocked="shell.exe", state="fault", reason="monitor unavailable")
        status = self.guard_status()
        self.assertEqual((status["state"], status["message"]), ("issue", "monitor unavailable"))
        self.active.update(state="watching", exclusivePort=19551)
        self.assertEqual(self.guard_status()["state"], "issue")

    def test_legacy_guard_has_no_supervisor_fields(self):
        self.active.update(blocked=2, lastBlocked="shell.exe")
        self.active.pop("mode")
        status = self.guard_status()
        self.assertNotIn("blocked", status)
        self.assertNotIn("lastBlocked", status)


if __name__ == "__main__":
    unittest.main()
