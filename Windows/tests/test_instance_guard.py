"""Offline native-job exercises, restricted to our own short-lived Python fixtures."""
from concurrent.futures import ThreadPoolExecutor
import msvcrt
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routebar_win import instance_guard as guard
from routebar_win.compat import lanes

PYTHON = sys._base_executable
HELPER = str(Path(PYTHON).with_name("pythonw.exe"))
ROW = dict(id="1a2b3c4d5e6f7890", port=17900, exclusivePort=29001)
# Every child exits on its own even if the parent test is interrupted.
SCRIPT = """
import os, subprocess, sys, time
from pathlib import Path
home = Path(os.environ["ROUTEBAR_HOME"])
def await_file(name):
    end = time.monotonic() + 8
    while not (home / name).exists() and time.monotonic() < end:
        time.sleep(.01)
(home / "running").touch()
await_file("proceed")
mode = sys.argv[1]
if mode != "alone":
    worker = '''import os, sys, time
from pathlib import Path
home = Path(os.environ["ROUTEBAR_HOME"])
(home / "helper.tmp").write_text(str(os.getpid()))
(home / "helper.tmp").replace(home / "helper")
end = time.monotonic() + 8
if sys.argv[1] == "short":
    time.sleep(.06)
else:
    while not (home / "finish").exists() and time.monotonic() < end:
        time.sleep(.01)
'''
    child = subprocess.Popen([sys.argv[2], "-IB", "-c", worker, mode], creationflags=subprocess.DETACHED_PROCESS)
    if mode == "orphan":
        sys.exit(3)
    if mode == "short" and child.wait() == 0:
        (home / "ended").touch()
await_file("finish")
sys.exit(7)
"""


def eventually(condition):
    end = time.monotonic() + 6
    while not condition():
        if time.monotonic() >= end:
            raise AssertionError("Fixture did not reach expected state")
        time.sleep(.02)


class ChildDiagnostics(unittest.TestCase):
    def test_uncovered_reason_shows_only_short_plain_exe_names(self):
        folder = "\\Device\\HarddiskVolume3\\fixture\\private\\tools\\"
        for name in ("python.exe", "助手_2.4 x64-Win.EXE", "a" * 60 + ".exe"):
            with self.subTest(name=name):
                self.assertEqual(guard._uncovered_reason(folder + name),
                                 f"检测到未受保护的子进程「{name}」，已暂停代理。")
        for name in ("", ".exe", ".hidden.exe", " .exe", "x .exe", "a" * 61 + ".exe",
                     "child.dll", "child.exe.com", "child.exe.exe", "child.exe -p data.exe",
                     "child.exe --secret", "child\nname.exe", "child\u202ename.exe", "<b>child.exe",
                     "bad..stem.exe", "child.exe:stream.exe", "child.exe\x00", "child.exe\\"):
            with self.subTest(name=name):
                self.assertEqual(guard._uncovered_reason(folder + name), guard._UNCOVERED)

    def test_first_uncovered_identity_wins_even_for_same_basename(self):
        history = guard._History.__new__(guard._History)
        history.job = 1
        history.console = None
        history.changed = threading.Condition()
        history.allowed = {r"\device\volume\trusted\python.exe"}
        history.seen = set()
        history.fault = None

        def in_job(handle, job, result):
            result._obj.value = True
            return True

        paths = [r"\device\volume\external\python.exe", r"\device\volume\external\other.exe"]
        with (patch.object(guard, "_InJob", side_effect=in_job),
              patch.object(guard, "_birth", return_value=1),
              patch.object(guard, "_image", side_effect=paths)):
            history.identify(7, 8)
            history.identify(9, 10)
        self.assertEqual(history.check(2), "检测到未受保护的子进程「python.exe」，已暂停代理。")
        self.assertEqual(history.seen, set())


class InstanceGuard(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(guard.compat, "DATA", self.home))
        self.enterContext(patch.object(guard.agent, "INFO", self.home / "agent.json"))
        self.env = dict(os.environ, ROUTEBAR_HOME=str(self.home))
        guard.compat._write(guard.agent.INFO, {"pid": os.getpid()})
        self.addCleanup(self.finish)

    def finish(self):
        (self.home / "proceed").touch()
        (self.home / "finish").touch()
        eventually(lambda: not guard.poll() and not guard._sessions)

    def start(self, mode="helper", *, allowed=True, ready=None, script=SCRIPT, interactive=False):
        admissions = []

        def prepare(record):
            self.assertFalse((self.home / "running").exists())
            admissions.append(record)
            return True if ready is None else ready(record)

        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(guard.launch, ROW, PYTHON, ["-IB", "-X", "utf8", "-c", script, mode, HELPER], self.env,
                                 [HELPER] if allowed else [], interactive=interactive)
            eventually(lambda: future.done() or bool(guard.poll(prepare)))
            child = future.result(timeout=3)
        self.assertEqual(len(admissions), 1)
        self.assertEqual(admissions[0]["pids"], {child.pid: child.created})
        self.assertEqual(admissions[0]["port"], ROW["port"])
        self.assertEqual(admissions[0]["exclusivePort"], ROW["exclusivePort"])
        self.addCleanup(child.close)
        return child

    def test_root_and_helper_only_and_cleanup(self):
        child = self.start()
        self.assertEqual(guard.created(child.pid), child.created)
        (self.home / "proceed").touch()
        eventually((self.home / "helper").exists)
        pid = int((self.home / "helper").read_text())
        snapshot, = guard.poll()
        self.assertEqual(snapshot["state"], "watching")
        self.assertEqual(snapshot["pids"], {pid: guard.created(pid), child.pid: child.created})
        self.assertNotIn(os.getpid(), snapshot["pids"])  # same image, unrelated instance
        self.assertEqual(snapshot, guard.status(ROW))
        self.assertNotIn("allowed", snapshot)
        self.assert_session_closes(child)
        self.assertEqual(guard.created(child.pid), 0)

    def test_job_survives_parent_process(self):
        child = self.start("orphan")
        (self.home / "proceed").touch()
        self.assertEqual(child.wait(4), 3)
        eventually((self.home / "helper").exists)
        pid = int((self.home / "helper").read_text())
        snapshot, = guard.poll()
        self.assertEqual(snapshot["pids"], {pid: guard.created(pid)})

    def test_uncovered_child_latches_fault_without_terminating_it(self):
        child = self.start(allowed=False)
        (self.home / "proceed").touch()
        eventually((self.home / "helper").exists)
        pid = int((self.home / "helper").read_text())
        for _ in range(2):
            fault, = guard.poll()
            self.assertEqual(fault["state"], "fault")
            self.assertEqual(fault["reason"], "检测到未受保护的子进程「pythonw.exe」，已暂停代理。")
            self.assertEqual(fault["pids"], {})
        self.assertGreater(guard.created(pid), 0)
        self.assertEqual(guard.created(child.pid), child.created)

    def short_helper_between_polls(self, *, allowed):
        root = self.start("short", allowed=allowed)
        # Do not call poll until the real worker has exited. Only the asynchronous
        # job observer can identify its executable while it is still alive.
        (self.home / "proceed").touch()
        eventually((self.home / "ended").exists)
        self.assertNotEqual(int((self.home / "helper").read_text()), root.pid)
        return root

    def assert_session_closes(self, root):
        (self.home / "proceed").touch()
        (self.home / "finish").touch()
        self.assertEqual(root.wait(4), 7)
        eventually(lambda: not guard.poll() and not guard._sessions)
        self.assertIsNone(guard.status(ROW))
        self.assertFalse(guard._record(ROW["id"]).exists())

    def test_allowed_helper_exits_between_polls(self):
        root = self.short_helper_between_polls(allowed=True)
        observer = guard._sessions[ROW["id"]].history.thread
        self.assertTrue(observer.is_alive())
        for _ in range(2):
            record, = guard.poll()
            self.assertEqual(record["state"], "watching", record["reason"])
            self.assertEqual(record["pids"], {root.pid: root.created})
            self.assertEqual(record, guard.status(ROW))
        self.assert_session_closes(root)
        self.assertFalse(observer.is_alive())

    def test_observer_setup_failure_rejects_suspended_launch(self):
        with patch.object(guard, "_CreatePort", return_value=None):
            with self.assertRaises(lanes._Error):
                self.start("alone")
        self.assertFalse((self.home / "running").exists())
        self.assertNotIn(ROW["id"], guard._sessions)

    def test_observer_error_latches_fault_even_with_complete_snapshot(self):
        root = self.start("alone")
        history = guard._sessions[ROW["id"]].history
        with patch.object(guard, "_GetEvent", return_value=False):
            guard._Wake(history.port, 0, 0, None)
            eventually(lambda: not history.thread.is_alive())
        record, = guard.poll()
        self.assertEqual(record["state"], "fault")
        self.assertEqual(record["pids"], {})
        self.assert_session_closes(root)

    def test_uncovered_helper_exits_between_polls_and_latches_fault(self):
        root = self.short_helper_between_polls(allowed=False)
        for _ in range(2):
            record, = guard.poll()
            self.assertEqual(record["state"], "fault")
            self.assertEqual(record["reason"], "检测到未受保护的子进程「pythonw.exe」，已暂停代理。")
            self.assertEqual(record["pids"], {})
            self.assertEqual(record, guard.status(ROW))
        self.assert_session_closes(root)

    def test_unobserved_child_is_unverified_not_reported_as_a_leak(self):
        root = self.start("alone")
        query = guard._query

        def missed_event(job, kind, data):
            result = query(job, kind, data)
            if isinstance(result, guard._Accounting):
                result.total += 1  # One exit for which no identity was ever observed.
            return result

        with patch.object(guard, "_query", missed_event):
            record, = guard.poll()
        self.assertEqual(record["state"], "fault")
        self.assertIn("短时", record["reason"])
        self.assertNotIn("直连", record["reason"])
        self.assertEqual(record["pids"], {})
        self.assert_session_closes(root)

    def test_rejected_listener_never_runs_app(self):
        with self.assertRaises(lanes._Error):
            self.start(ready=lambda _: False)
        self.assertFalse((self.home / "running").exists())
        self.assertFalse(guard._sessions)

    def test_missing_agent_never_starts_suspended_process(self):
        guard.agent.INFO.unlink()
        with patch.object(guard, "_suspended") as start, self.assertRaises(lanes._Error):
            guard.launch(ROW, PYTHON, [], self.env, [])
        start.assert_not_called()

    def test_changed_root_creation_time_blocks_admission(self):
        original = guard._save

        def wrong_time(record):
            if record["state"] == "pending":
                record["created"] += 1
            original(record)

        with patch.object(guard, "_save", side_effect=wrong_time), self.assertRaises(lanes._Error):
            self.start()
        self.assertFalse((self.home / "running").exists())

    def test_launcher_exit_leaves_job_with_agent(self):
        launcher = f"""
import os, sys
sys.path.insert(0, {str(Path(__file__).resolve().parents[1])!r})
from routebar_win import instance_guard as guard
guard.launch({ROW!r}, {PYTHON!r}, ["-IB", "-c", {SCRIPT!r}, "alone"], dict(os.environ), [])
"""
        with subprocess.Popen([sys.executable, "-IB", "-c", launcher], env=self.env,
                              creationflags=subprocess.DETACHED_PROCESS) as gui:
            eventually(lambda: gui.poll() is not None or bool(guard.poll(lambda _: True)))
            self.assertEqual(gui.wait(5), 0)
        eventually((self.home / "running").exists)
        snapshot, = guard.poll()
        self.assertEqual(snapshot["state"], "watching")
        self.assertEqual(snapshot["pids"], {snapshot["pid"]: guard.created(snapshot["pid"])})

    def test_lost_record_revokes_access_without_stopping_app(self):
        child = self.start("alone")
        guard._record(ROW["id"]).unlink()
        record, = guard.poll()
        self.assertEqual(record["state"], "fault")
        self.assertEqual(guard.status(ROW)["pids"], {})
        self.assertEqual(guard.created(child.pid), child.created)

    def test_agent_restart_does_not_readmit_or_kill_old_job(self):
        child = self.start("alone")
        eventually((self.home / "running").exists)
        guard._sessions.pop(ROW["id"]).close()
        admissions = []
        fault, = guard.poll(lambda record: admissions.append(record) or True)
        self.assertFalse(admissions)
        self.assertEqual(fault["state"], "fault")
        self.assertEqual(fault["pids"], {})
        self.assertEqual(guard.created(child.pid), child.created)

    def test_interactive_io_cwd_and_exit_code(self):
        script = """import os, sys
print(os.getcwd(), input())
print("test-only", file=sys.stderr)
sys.exit(9)"""
        files = [self.enterContext((self.home / label).open("w+b")) for label in ("in", "out", "err")]
        files[0].write(b"sample\n")
        files[0].seek(0)
        handles = [msvcrt.get_osfhandle(stream.fileno()) for stream in files]
        with patch.object(guard._winapi, "GetStdHandle", side_effect=handles):
            child = self.start(script=script, interactive=True)
            self.assertEqual(child.wait(4), 9)
        files[1].seek(0)
        files[2].seek(0)
        self.assertEqual(files[1].read().decode().strip(), os.getcwd() + " sample")
        self.assertEqual(files[2].read().strip(), b"test-only")


if __name__ == "__main__":
    unittest.main()
