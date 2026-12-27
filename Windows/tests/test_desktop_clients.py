"""Offline desktop-client fixtures. All native starts and OS queries are mocked."""
from contextlib import ExitStack
from io import BytesIO, StringIO
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parent))
import desktop_clients as dc
from routebar_win import force, win32

DEST = "1.1.1.1"
EXITS = ("8.8.8.8", "8.8.4.4")


class DesktopTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.enter = self.stack.enter_context
        self.home = Path(self.enter(tempfile.TemporaryDirectory()))
        self.sources = []
        for browser in ("chrome", "msedge"):
            program = self.home / browser / "Application"
            ver = program / "1.2.3.4"
            (ver / "Locales").mkdir(parents=True)
            (ver / "Installer").mkdir()
            (program / "User Data").mkdir()
            exe = program / (browser + ".exe")
            for path in (exe, ver / (browser + ".dll"), ver / "Locales/en-US.pak",
                         ver / "Installer/setup.exe", program / "User Data/Cookies"):
                path.write_bytes(b"offline")
            self.sources.append(exe)
        self.enter(patch.object(dc, "_install", side_effect=self.sources))
        self.enter(patch.object(dc, "_version", return_value="1.2.3.4"))
        self.elevated = self.enter(patch.object(force, "elevated", return_value=False))
        self.job = self.enter(patch.object(win32, "CreateJob", return_value=555))
        self.enter(patch.object(win32, "SetJob", return_value=1))
        self.closed = self.enter(patch.object(win32, "CloseHandle"))
        self.assigned = self.enter(patch.object(win32, "AssignJob", return_value=1))
        self.processes = self.enter(patch.object(win32, "processes", return_value=[]))
        self.tcp = self.enter(patch.object(win32, "tcp_table", return_value=[]))
        self.children = [Mock(_handle=i, wait=Mock(return_value=0), poll=Mock(return_value=None),
                              stdin=BytesIO(), stdout=BytesIO(f"<pre>h=test\nip={addr}\n</pre>".encode()))
                         for i, addr in enumerate(EXITS)]
        self.launch = self.enter(patch.object(dc.subprocess, "Popen", side_effect=self.children))

    def test_copies_program_resources_only(self):
        with dc.stage(self.home) as clients:
            for source, path in zip(self.sources, clients):
                self.assertFalse(source.samefile(path))
                self.assertTrue((path.parent / "1.2.3.4/Locales/en-US.pak").is_file())
                self.assertFalse((path.parent / "1.2.3.4/Installer").exists())
                self.assertFalse((path.parent / "User Data").exists())
        self.assertFalse(any(p.exists() for p in clients))
        self.assertTrue(all(p.exists() for p in self.sources))
        with self.assertRaises(dc.Failure):
            dc.exit_pair(clients, EXITS, DEST, self.home)
        self.launch.assert_not_called()

    def test_subprocesses_and_profiles(self):
        with dc.stage(self.home) as clients, patch.dict(os.environ, HTTP_PROXY="private", SSLKEYLOGFILE="file"):
            dc.exit_pair(clients, EXITS, DEST, self.home)
        self.closed.assert_called_once_with(555)
        self.assertEqual(self.assigned.call_count, 2)
        self.assertEqual(len(self.launch.call_args_list), 2)
        profiles = set()
        for call, exe in zip(self.launch.call_args_list, clients):
            cmd = call.args[0]
            self.assertIn(str(exe), cmd)
            self.assertIn("--headless=new", cmd)
            self.assertIn("--dump-dom", cmd)
            self.assertNotIn("--no-sandbox", cmd)
            self.assertIn("--no-proxy-server", cmd)
            self.assertIn(f"--host-resolver-rules=MAP www.cloudflare.com {DEST}", cmd)
            self.assertNotIn("HTTP_PROXY", call.kwargs["env"])
            self.assertNotIn("SSLKEYLOGFILE", call.kwargs["env"])
            profiles.add(next(f.split("=", 1)[1] for f in cmd if f.startswith("--user-data-dir=")))
        self.assertEqual(len(profiles), 2)
        self.assertFalse(any(Path(p).exists() for p in profiles))

    def test_wrong_exit_no_disclosure(self):
        with dc.stage(self.home) as clients, self.assertRaises(dc.Failure) as failed:
            dc.exit_pair(clients, EXITS[::-1], DEST, self.home)
        self.assertIn("mismatch", str(failed.exception))
        self.assertNotIn(EXITS[0], str(failed.exception))
        self.closed.assert_called_once_with(555)

    def test_complete_dom_does_not_wait_for_edge_background_processes(self):
        child = Mock()
        child.stdout.read1.side_effect = [b"<html>Trace</ht", b"ml>"]
        sink = BytesIO()
        self.launch.side_effect = [child]
        with patch.object(sys, "stdin", SimpleNamespace(buffer=BytesIO(b"1"))), \
                patch.object(sys, "stdout", SimpleNamespace(buffer=sink)), \
                patch.object(sys, "argv", ["launcher", "msedge.exe", "--dump-dom"]):
            exec(dc._LAUNCHER, {})
        self.assertEqual(sink.getvalue(), b"<html>Trace</html>")
        child.wait.assert_not_called()

    def test_refuse_unstaged_or_elevated(self):
        with self.assertRaises(dc.Failure):
            dc.gui_pair(tuple(self.sources), DEST, self.home)
        self.elevated.return_value = True
        with self.assertRaises(dc.Failure), dc.stage(self.home):
            self.fail("elevation accepted")
        self.launch.assert_not_called()

    def test_job_failure_cannot_start_browser(self):
        self.assigned.side_effect = [1, OSError("sensitive")]
        self.children[0].stdin = Mock(closed=False)
        with dc.stage(self.home) as clients, self.assertRaises(dc.Failure) as failed:
            dc.exit_pair(clients, EXITS, DEST, self.home)
        self.children[0].stdin.write.assert_not_called()
        self.assertNotIn("sensitive", str(failed.exception))
        self.closed.assert_called_once_with(555)

    def test_headed_pair_records_samples_separately(self):
        with dc.stage(self.home) as clients:
            self.processes.side_effect = [[SimpleNamespace(pid=i, path=str(p)) for i, p in enumerate(clients)], []]
            self.tcp.return_value = [SimpleNamespace(pid=0, state=win32.ESTABLISHED, remote=DEST, rport=443)]
            sink = StringIO()
            with patch.object(dc.time, "monotonic", side_effect=[0, 0, 10, 12]), \
                    patch.object(dc.time, "sleep"), patch.object(sys, "stdout", sink):
                dc.gui_pair(clients, DEST, self.home)
            self.assertIn("1/2", sink.getvalue())
            for call in self.launch.call_args_list:
                cmd = call.args[0]
                self.assertNotIn("--headless=new", cmd)
                self.assertNotIn("--dump-dom", cmd)
                self.assertIn("--app=https://www.cloudflare.com/cdn-cgi/trace", cmd)

    def test_reject_private_trace_and_invalid_destination(self):
        self.children[0].stdout = BytesIO(b"<pre>ip=127.0.0.1</pre>")
        with dc.stage(self.home) as clients, self.assertRaises(dc.Failure):
            dc.exit_pair(clients, EXITS, DEST, self.home)
        with self.assertRaises(dc.Failure):
            dc._args(self.sources[0], self.home, "127.0.0.1", True)


if __name__ == "__main__":
    unittest.main()
