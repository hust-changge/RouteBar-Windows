"""Real Windows creation gate for our own disposable local processes."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import creation_events, instance_guard as guard, launch_policy, supervisor

ROW = dict(id="1234567890abcdef", port=17900, exclusivePort=29001)
PYTHON = sys._base_executable
HELPER = str(Path(PYTHON).with_name("pythonw.exe"))
SCRIPT = """
import subprocess, sys, os, time
from pathlib import Path
folder = Path(os.environ['ROUTEBAR_HOME'])
for i in range(3):
    worker = "from pathlib import Path;Path(" + repr(str(folder / str(i))) + ").touch()"
    child = subprocess.Popen([sys.argv[1], '-IB', '-c', worker],
                             creationflags=subprocess.DETACHED_PROCESS)
    rc = child.wait(timeout=6)
    (folder / ('result' + str(i))).write_text(str(rc))
(folder / 'alive').touch()
end = time.monotonic()+6
while time.monotonic()<end and not (folder / 'finish').exists():
    time.sleep(.02)
"""


class LaunchPolicy(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(guard.compat, "DATA", self.home))
        self.enterContext(patch.object(guard.agent, "INFO", self.home / "agent.json"))
        guard.compat._write(guard.agent.INFO, {"pid": os.getpid()})

    def exercise(self, approved):
        def worker():
            watcher = supervisor.Watcher()
            try:
                env = dict(os.environ, ROUTEBAR_HOME=str(self.home))
                child = guard.launch(ROW, PYTHON, ["-IB", "-c", SCRIPT, HELPER], env,
                                     [HELPER] if approved else [], supervisor=watcher)
                creation_events.watch(watcher.policy, lambda: None)
                return child.wait(4)
            finally:
                watcher.close()
        with ThreadPoolExecutor(1) as pool:
            task = pool.submit(worker)
            try:
                deadline = time.monotonic() + 9
                while time.monotonic() < deadline and not (self.home / "alive").exists():
                    guard.poll(lambda record: True)
                    if task.done():
                        self.fail(f"Early return {task.result()}")
                    time.sleep(.01)
                self.assertTrue((self.home / "alive").exists())
                snapshot, = guard.poll()
                self.assertEqual(snapshot["mode"], "supervised")
                self.assertEqual(snapshot["state"], "watching", snapshot["reason"])
                self.assertEqual(snapshot["blocked"], 0 if approved else 3)
                self.assertEqual(set(snapshot["pids"]), {snapshot["pid"]})
                if not approved:
                    self.assertEqual(snapshot["lastBlocked"].lower(), "pythonw.exe")
                for i in range(3):
                    self.assertEqual((self.home / str(i)).exists(), approved)
                    self.assertEqual((self.home / f"result{i}").read_text(), "0" if approved else "5")
            finally:
                (self.home / "finish").touch()
                code = task.result(10)
                guard.poll()
            self.assertEqual(code, 0)
            self.assertFalse(list(self.home.glob("admission-*.bin")))

    def test_denied_before_code_runs_without_interrupting_root(self):
        self.exercise(False)

    def test_covered_children_run_without_inheriting_other_process_membership(self):
        self.exercise(True)

    def test_reject_untrusted_supervisor_input(self):
        for args in ([], ["bad", "123"], [ROW["id"], "a"*48, "extra"]):
            self.assertEqual(supervisor.host(args), 2)

    def test_only_os_console_form_from_verified_server(self):
        policy = launch_policy.Policy.__new__(launch_policy.Policy)
        policy.console = ("host", "server")
        policy.listing, policy.job = None, 1
        host = r"C:\Windows\System32\conhost.exe"
        startup = "\\??\\" + host + " 0xffffffff"
        with (patch.object(launch_policy.antigravity_listing, "_owner", return_value=(5, 60, "server")) as owner,
              patch.object(guard, "_image", return_value=host),
              patch.object(guard.win32, "native_path", return_value="host"),
              patch.object(guard.win32, "command_line", return_value=startup) as command):
            self.assertTrue(policy.local(2, 3, 70, "host"))
            for cmd in ("", host, startup + " cmd", startup + " /c", startup.replace("0x", "-")):
                command.return_value = cmd
                self.assertFalse(policy.local(2, 3, 70, "host"))
            command.return_value = startup
            owner.return_value = (5, 60, "outsider")
            self.assertFalse(policy.local(2, 3, 70, "host"))

    def test_bridge_cleanup_never_closes_the_main_job(self):
        policy = launch_policy.Policy.__new__(launch_policy.Policy)
        policy.job, policy.bridges = 17, 81
        with patch.object(guard.win32, "CloseHandle") as close:
            policy.close_bridges()
            policy.close_bridges()
            close.assert_called_once_with(81)

    def test_lost_watcher_revokes_accounting(self):
        decisions = launch_policy.Decisions(dict(job="fixture", launcher=os.getpid(), launcherCreated=0))
        with self.assertRaises(OSError):
            decisions.reconcile(Mock(), 0)

    def test_bounded_receipts_do_not_grant_network_access(self):
        import threading
        record = dict(job="fixture", launcher=os.getpid(), launcherCreated=guard.created(os.getpid()),
                      members=[[1, 70]])
        reader = launch_policy.Decisions(record)
        history = Mock(seen=set(), changed=threading.Condition())
        with patch.object(launch_policy, "_LIMIT", 4):
            writer = launch_policy.Decisions(record)
            for i in range(12):
                writer.remember(42, i + 1, denied=i % 2 == 0, image=r"C:\folder\cmd.exe", source="chatgpt")
                reader.reconcile(history, i + 1)
            self.assertEqual(len(reader._read()[0]), 4)
            self.assertEqual(len(history.seen), 12)
            self.assertEqual(record["blocked"], 6)
            self.assertEqual(record["lastBlocked"], "cmd.exe")
            self.assertEqual(record["blockedSource"], "chatgpt")
            self.assertEqual(record["members"], [[1, 70]])
            writer.remember(43, 44, denied=True, image="user/secret?", source="untrusted")
            self.assertEqual(reader._read()[2:], ("", ""))

    def test_chrome_attribution_cannot_authorize_a_child_even_on_failure(self):
        import _winapi
        from routebar_win import chrome_native
        policy = launch_policy.Policy.__new__(launch_policy.Policy)
        policy.chrome, policy.console, policy.job = True, None, 15
        policy.network, policy.record, policy.receipts = {"chrome"}, {"pid": 2}, Mock()
        with (patch.object(guard, "_birth", return_value=55),
              patch.object(guard, "_image", return_value="cmd.exe") as image,
              patch.object(launch_policy.antigravity_console, "_in_job", return_value=True),
              patch.object(guard.win32, "OpenProcess", return_value=42),
              patch.object(guard.win32, "CloseHandle"),
              patch.object(_winapi, "TerminateProcess") as deny,
              patch.object(chrome_native, "classify", side_effect=["chatgpt", OSError()])):
            for tag in ("chatgpt", ""):
                policy.admit(7, 80)
                deny.assert_called_once_with(42, 5)
                deny.reset_mock()
                policy.receipts.remember.assert_called_with(7, 55, denied=True, image="cmd.exe", source=tag)
            image.return_value = "chrome"
            policy.admit(8, 90)
            deny.assert_not_called()
            policy.receipts.remember.assert_called_with(8, 55)
