"""Synthetic Chrome identities and inert native-messaging registrations."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import winreg

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with tempfile.TemporaryDirectory() as sandbox, patch.dict(os.environ, ROUTEBAR_HOME=sandbox):
    from routebar_win import chrome_native as cn


MAIN = r"C:\Browser\chrome.exe"
CMD = r"C:\Windows\System32\cmd.exe"
IMAGE = r"\device\volume\windows\system32\cmd.exe"
ROOT = r"\device\volume\browser\chrome.exe"
HOST = r"C:\Test Host\codex-chrome-native-host.exe"
ORIGIN = "chrome-extension://" + "a" * 32 + "/"
PIPE = r"\\.\pipe\chrome.nativeMessaging."
RECORD = dict(allowed=[MAIN], pid=1, created=10)
ARGS = RECORD, 7, 8, 2, 20, IMAGE
LINE = (f'{CMD} /d /s /c ""{HOST}" {ORIGIN} --parent-window=0" '
        f'< {PIPE}in.0123456789abcdef > {PIPE}out.0123456789abcdef')


class ChromeNativeTests(unittest.TestCase):
    def setUp(self):
        def mock(target, name, **options):
            return self.enterContext(patch.object(target, name, **options))

        self.shell = mock(cn.antigravity_console, "_system_file", return_value=IMAGE)
        self.belongs = mock(cn.antigravity_console, "_in_job", return_value=True)
        self.owner = mock(cn.antigravity_listing, "_owner", return_value=(1, 10, ROOT))
        self.birth = mock(cn.instance_guard, "_birth", return_value=20)
        self.live = mock(cn.instance_guard, "created", return_value=20)
        self.image = mock(cn.instance_guard, "_image",
                          side_effect=lambda handle, native=False: IMAGE if native else CMD.lower())
        mock(cn.win32, "native_path", return_value=ROOT)
        self.command = mock(cn.win32, "command_line", return_value=LINE)
        self.open = mock(winreg, "OpenKey", return_value=MagicMock())
        directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.path = directory / "sample.json"
        self.query = mock(winreg, "QueryValueEx", return_value=(str(self.path), winreg.REG_SZ))
        self.data = dict(name="com.openai.codexextension", type="stdio", path=HOST, allowed_origins=[ORIGIN])
        self.path.write_text(json.dumps(self.data), encoding="utf8")

    def test_exact_source_only_returns_diagnostic_tag(self):
        self.assertEqual(cn.classify(*ARGS), "chatgpt")
        self.assertEqual(RECORD, dict(allowed=[MAIN], pid=1, created=10))
        self.owner.assert_called_once_with(7, 8, 2, 20)
        self.open.assert_called_once_with(winreg.HKEY_CURRENT_USER, cn._KEY, 0,
                                          winreg.KEY_QUERY_VALUE | winreg.KEY_WOW64_32KEY)

    def test_wrong_parent_shell_or_child_lifetime_is_unknown(self):
        for target, values in ((self.owner, (None, (2, 10, ROOT), (1, 11, ROOT), (1, 10, IMAGE))),
                               (self.shell, (ROOT,)), (self.belongs, (False,)), (self.birth, (21,)),
                               (self.live, (0, 21))):
            original = target.return_value
            for value in values:
                with self.subTest(value=value):
                    target.return_value = value
                    self.assertEqual(cn.classify(*ARGS), "")
            target.return_value = original
        for record in ({}, dict(RECORD, allowed=[]), dict(RECORD, allowed=[r"C:\App\other.exe"])):
            self.assertEqual(cn.classify(record, *ARGS[1:]), "")
        self.assertEqual(cn.classify(*ARGS[:-1], r"\device\volume\tmp\cmd.exe"), "")
        self.image.side_effect = lambda handle, native=False: ROOT
        self.assertEqual(cn.classify(*ARGS), "")
        self.open.assert_not_called()

    def test_no_partial_match_or_other_command(self):
        for command in (None, LINE + " & extra", LINE.replace("/d ", ""), LINE.replace(CMD, "cmd.exe"),
                        LINE.replace("out.0", "out.1"), LINE.replace(".in.", ".out."),
                        LINE.replace("parent-window=0", "parent-window=-1"),
                        LINE.replace(HOST, r"C:\App\..\host.exe"), LINE.replace(HOST, r"\\server\x\host.exe"),
                        LINE.replace(ORIGIN, ORIGIN[:-2] + "/"), LINE.replace(ORIGIN, ORIGIN + "?x"),
                        LINE.replace("chrome-extension:", "example:")):
            self.command.return_value = command
            self.assertEqual(cn.classify(*ARGS), "")
        self.command.side_effect = OSError
        self.assertEqual(cn.classify(*ARGS), "")
        self.open.assert_not_called()

    def test_unknown_origin_or_registration_only_gets_generic_label(self):
        for change in (dict(name="other"), dict(path=r"C:\Other\codex-chrome-native-host.exe"),
                       dict(type="other"), dict(allowed_origins=ORIGIN), dict(allowed_origins=[ORIGIN + "2"])):
            self.path.write_text(json.dumps(dict(self.data, **change)), encoding="utf8")
            self.assertEqual(cn.classify(*ARGS), "native")
        self.command.return_value = LINE.replace(HOST, r"C:\App\another.exe")
        self.open.reset_mock()
        self.assertEqual(cn.classify(*ARGS), "native")
        self.open.assert_not_called()

    def test_bad_missing_or_remote_manifest_does_not_interrupt_denial(self):
        for content in (b"", b"null", b"{}", b"not json", b"x" * 65537):
            self.path.write_bytes(content)
            self.assertEqual(cn.classify(*ARGS), "native")
        with patch.object(Path, "lstat", side_effect=AssertionError("unexpected file lookup")):
            for path in (r"\\server\share\host.json", r"C:\dir\..\manifest.json", r"C:\not-json.exe"):
                self.query.return_value = path, winreg.REG_SZ
                self.assertEqual(cn.classify(*ARGS), "native")
        self.open.side_effect = FileNotFoundError
        self.assertEqual(cn.classify(*ARGS), "native")
        self.open.side_effect = PermissionError
        self.assertEqual(cn.classify(*ARGS), "native")


if __name__ == "__main__":
    unittest.main()
