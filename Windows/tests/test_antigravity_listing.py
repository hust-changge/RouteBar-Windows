"""Mock process identities only. Never run WSL or inspect a live process."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with tempfile.TemporaryDirectory() as sandbox, patch.dict(os.environ, ROUTEBAR_HOME=sandbox):
    from routebar_win import antigravity_console as console, antigravity_listing as listing, win32


MAIN = r"\device\volume\fixture\antigravity.exe"
SYSTEM = r"\device\volume\windows\system32\wsl.exe"
RELAY = r"\device\volume\program files\wsl\wsl.exe"
HOST = r"\device\volume\windows\system32\conhost.exe"
DOS = r"C:\Windows\System32\wsl.exe"
QUERY = " --list --verbose"
ROOT = (20, 100, MAIN)
LAUNCHER = (24, 150, SYSTEM)


def native(path):
    path = str(path)
    if path[1:3] != ":\\":
        raise ValueError("not a DOS path")
    return (r"\device\volume" + path[2:]).lower()


class ListingCommand(unittest.TestCase):
    def setUp(self):
        self.command_line = self.enterContext(patch.object(win32, "command_line"))
        self.enterContext(patch.object(win32, "native_path", side_effect=native))

    def test_local_listing_by_full_system_path(self):
        self.command_line.return_value = DOS + QUERY
        self.assertTrue(listing._command(24, SYSTEM))
        self.command_line.assert_called_once_with(24)
        self.command_line.return_value = f'"{DOS}"{QUERY}'
        self.assertTrue(listing._command(24, SYSTEM))

    def test_no_other_operation_or_extra_arguments(self):
        for args in ("", " --list", " --online", " --list --online", " -d Fixture",
                     " --exec fixture", QUERY + " --exec fixture", QUERY + " --online",
                     QUERY + " -d Fixture", QUERY + " extra", " --verbose --list"):
            with self.subTest(args=args):
                self.command_line.return_value = DOS + args
                self.assertFalse(listing._command(24, SYSTEM))

    def test_missing_or_unverified_path(self):
        for command in (None, "", "wsl.exe" + QUERY, r".\wsl.exe" + QUERY,
                        r"C:\Other\wsl.exe" + QUERY, r'"C:\Program Files\WSL\wsl.exe"' + QUERY):
            with self.subTest(command=command):
                self.command_line.return_value = command
                self.assertFalse(listing._command(24, SYSTEM))


class ListingOwner(unittest.TestCase):
    def test_owner_requires_live_parent_not_newer_than_child_in_same_job(self):
        guard = listing.instance_guard
        with (patch.object(console, "_parent", return_value=20),
              patch.object(guard, "_open", return_value=36),
              patch.object(guard, "_created") as created,
              patch.object(console, "_in_job") as member,
              patch.object(guard, "_image", return_value=MAIN) as image,
              patch.object(win32, "CloseHandle") as close):
            for stamp, inside, expected in ((100, True, ROOT), (150, True, (20, 150, MAIN)),
                                            (0, True, None), (151, True, None), (100, False, None)):
                with self.subTest(stamp=stamp, inside=inside):
                    created.return_value = stamp
                    member.return_value = inside
                    close.reset_mock()
                    self.assertEqual(listing._owner(1, 40, 24, 150), expected)
                    close.assert_called_once_with(36)
            image.assert_called_with(36, native=True)
            member.assert_called_with(1, 36)


class ListingIdentity(unittest.TestCase):
    def setUp(self):
        self.review = listing.Listing(MAIN, SYSTEM, RELAY, HOST)
        self.owner = self.enterContext(patch.object(listing, "_owner", return_value=ROOT))
        self.command = self.enterContext(patch.object(listing, "_command", return_value=True))
        self.attached = self.enterContext(patch.object(console, "attached", return_value=True))

    def launcher(self):
        return self.review.check(1, 40, 24, 150, SYSTEM)

    def child(self, image):
        return self.review.check(1, 44, 28, 160, image)

    def test_local_listing_requires_verified_main_parent_and_command(self):
        self.assertTrue(self.launcher())
        self.owner.assert_called_once_with(1, 40, 24, 150)
        self.command.assert_called_once_with(24, SYSTEM)
        self.attached.assert_not_called()

    def test_unverified_main_or_bad_command_cannot_authorize_descendants(self):
        for parent, valid in ((None, True), ((20, 100, r"\device\volume\other\antigravity.exe"), True),
                              (ROOT, False)):
            with self.subTest(parent=parent, valid=valid):
                self.owner.return_value = parent
                self.command.return_value = valid
                self.assertFalse(self.launcher())
                self.owner.return_value = LAUNCHER
                self.command.return_value = True
                self.assertFalse(self.child(RELAY))
                self.assertFalse(self.child(HOST))

    def test_relay_requires_checked_launcher_and_its_own_command(self):
        self.owner.return_value = LAUNCHER
        self.assertFalse(self.child(RELAY))
        self.owner.return_value = ROOT
        self.assertTrue(self.launcher())
        self.owner.return_value = LAUNCHER
        self.command.return_value = False
        self.assertFalse(self.child(RELAY))
        self.command.return_value = True
        self.assertTrue(self.child(RELAY))
        self.command.assert_called_with(28, SYSTEM)
        self.attached.assert_not_called()

    def test_console_requires_reverse_association_to_checked_launcher(self):
        self.owner.return_value = LAUNCHER
        self.assertFalse(self.child(HOST))
        self.owner.return_value = ROOT
        self.assertTrue(self.launcher())
        self.owner.return_value = LAUNCHER
        self.attached.return_value = False
        self.assertFalse(self.child(HOST))
        self.attached.return_value = True
        self.assertTrue(self.child(HOST))
        self.attached.assert_called_with(1, 44, 28, 160, SYSTEM)

    def test_parent_pid_stamp_and_image_must_all_match(self):
        self.assertTrue(self.launcher())
        for parent in (None, ROOT, (24, 151, SYSTEM), (32, 150, SYSTEM), (24, 150, RELAY)):
            with self.subTest(parent=parent):
                self.owner.return_value = parent
                self.assertFalse(self.child(RELAY))
                self.assertFalse(self.child(HOST))

    def test_unreadable_process_is_not_recorded(self):
        self.command.side_effect = OSError
        self.assertFalse(self.launcher())
        self.command.side_effect = None
        self.owner.return_value = LAUNCHER
        self.assertFalse(self.child(RELAY))
        self.assertFalse(self.child(HOST))

    def test_unreviewed_relay_and_other_executables_remain_excluded(self):
        self.review = listing.Listing(MAIN, SYSTEM, None, HOST)
        self.assertTrue(self.launcher())
        self.owner.return_value = LAUNCHER
        for image in (RELAY, r"\device\volume\other\wsl.exe", r"\device\volume\other\conhost.exe",
                      r"\device\volume\other\python.exe"):
            with self.subTest(image=image):
                self.assertFalse(self.child(image))


if __name__ == "__main__":
    unittest.main()
