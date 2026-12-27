"""Synthetic Job members and Windows console associations. No process launches."""
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with tempfile.TemporaryDirectory() as sandbox, patch.dict(os.environ, ROUTEBAR_HOME=sandbox):
    from routebar_win import antigravity_console as console, instance_guard as guard, win32


MAIN = r"C:\Fixture\Antigravity.exe"
SERVER = r"C:\Fixture\resources\bin\language_server.exe"
HOST = r"\device\volume\windows\system32\conhost.exe"
NATIVE_SERVER = r"\device\volume\fixture\resources\bin\language_server.exe"


class ConsoleAssociation(unittest.TestCase):
    def test_expected_only_for_exact_pair_in_reviewed_paths(self):
        def native(path):
            return r"\device\volume" + os.path.normcase(path)[2:]

        with (patch.object(console, "_system_host", return_value=HOST),
              patch.object(win32, "native_path", side_effect=native)):
            self.assertEqual(console.expected([MAIN, SERVER]), (HOST, NATIVE_SERVER))
            for paths in ([], [MAIN], [SERVER, MAIN], [r"C:\Fixture\Example.exe", SERVER],
                          [MAIN, r"C:\Other\resources\bin\language_server.exe"],
                          [MAIN, r"C:\Fixture\language_server.exe"]):
                with self.subTest(paths=paths):
                    self.assertIsNone(console.expected(paths))

    def test_unverifiable_system_host_disables_the_exception(self):
        with patch.object(console, "_system_host", side_effect=OSError):
            self.assertIsNone(console.expected([MAIN, SERVER]))

    def check_attachment(self, *, parent=30, opened=40, image=NATIVE_SERVER, created=45,
                         in_job=True, host_pid=10):
        with (patch.object(console, "_parent", return_value=parent) as query_parent,
              patch.object(guard, "_open", return_value=opened) as open_parent,
              patch.object(guard, "_image", return_value=image) as query_image,
              patch.object(guard, "_created", return_value=created) as query_created,
              patch.object(console, "_in_job", return_value=in_job) as query_job,
              patch.object(console, "_host_pid", return_value=host_pid) as query_host,
              patch.object(win32, "CloseHandle") as close):
            attached = console.attached(1, 20, 10, 50, NATIVE_SERVER)
            query_parent.assert_called_once_with(20, 10)
            if parent:
                open_parent.assert_called_once_with(parent)
            else:
                open_parent.assert_not_called()
            if parent and opened:
                close.assert_called_once_with(opened)
            else:
                close.assert_not_called()
            if attached:
                query_image.assert_called_once_with(opened, native=True)
                query_created.assert_called_once_with(opened)
                query_job.assert_called_once_with(1, opened)
                query_host.assert_called_once_with(opened)
            return attached

    def test_attachment_requires_live_server_in_job_and_exact_console(self):
        self.assertTrue(self.check_attachment())
        self.assertTrue(self.check_attachment(created=50))
        for change in (dict(parent=0), dict(opened=0), dict(created=0), dict(created=51),
                       dict(image=r"\device\volume\other\language_server.exe"), dict(in_job=False),
                       dict(host_pid=0), dict(host_pid=11)):
            with self.subTest(change=change):
                self.assertFalse(self.check_attachment(**change))

    def test_failed_parent_image_query_releases_the_handle(self):
        with (patch.object(console, "_parent", return_value=30),
              patch.object(guard, "_open", return_value=40),
              patch.object(console, "_in_job", return_value=True),
              patch.object(guard, "_created", return_value=45),
              patch.object(guard, "_image", side_effect=OSError),
              patch.object(win32, "CloseHandle") as close):
            self.assertFalse(console.attached(1, 20, 10, 50, NATIVE_SERVER))
            close.assert_called_once_with(40)


class ConsoleHistory(unittest.TestCase):
    def setUp(self):
        self.history = guard._History.__new__(guard._History)
        self.history.job = 1
        self.history.changed = threading.Condition()
        self.history.allowed = {NATIVE_SERVER}
        self.history.console = HOST, NATIVE_SERVER
        self.history.hosts = set()
        self.history.seen = set()
        self.history.fault = None

        def in_job(handle, job, result):
            result._obj.value = True
            return True

        self.enterContext(patch.object(guard, "_InJob", side_effect=in_job))
        self.birth = self.enterContext(patch.object(guard, "_birth", return_value=50))
        self.image = self.enterContext(patch.object(guard, "_image", return_value=HOST))
        self.attached = self.enterContext(patch.object(console, "attached", return_value=True))
        self.enterContext(patch.object(guard.time, "sleep"))

    def test_console_counts_for_history_but_never_grants_proxy_membership(self):
        self.assertEqual(self.history.identify(10, 20), 0)
        self.attached.assert_called_once_with(1, 20, 10, 50, NATIVE_SERVER)
        self.assertEqual(self.history.seen, {(10, 50)})
        self.assertIsNone(self.history.fault)
        self.image.return_value = NATIVE_SERVER
        self.assertEqual(self.history.identify(30, 40), 50)
        self.assertEqual(self.history.seen, {(10, 50), (30, 50)})
        self.assertIsNone(self.history.check(2))
        self.attached.assert_called_once()

    def test_reused_pid_requires_new_association(self):
        self.assertEqual(self.history.identify(10, 20), 0)
        self.birth.return_value = 51
        self.attached.return_value = False
        self.history.identify(10, 21)
        self.assertNotIn((10, 51), self.history.seen)
        self.assertIn("conhost.exe", self.history.fault)

    def test_early_notification_and_later_snapshot_count_the_same_host_once(self):
        self.attached.side_effect = [False, True]
        self.assertEqual(self.history.identify(10, 20), 0)
        self.assertEqual(self.history.identify(10, 21), 0)
        self.assertEqual(self.history.seen, {(10, 50)})
        self.assertEqual(self.history.hosts, {(10, 50)})
        self.assertIsNone(self.history.fault)

    def test_unrelated_console_is_not_exempt(self):
        self.attached.return_value = False
        self.history.identify(10, 20)
        self.assertEqual(self.history.seen, set())
        self.assertIn("conhost.exe", self.history.fault)

    def test_other_app_has_no_console_exception(self):
        self.history.console = None
        self.history.identify(10, 20)
        self.attached.assert_not_called()
        self.assertIn("conhost.exe", self.history.fault)

    def test_same_name_outside_system_directory_and_python_are_uncovered(self):
        for name in ("conhost.exe", "python.exe"):
            with self.subTest(name=name):
                self.history.fault = None
                self.image.return_value = "\\device\\volume\\external\\" + name
                self.history.identify(10, 20)
                self.attached.assert_not_called()
                self.assertEqual(self.history.seen, set())
                self.assertIn(name, self.history.fault)


if __name__ == "__main__":
    unittest.main()
