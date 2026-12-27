"""Simulated job identities and a disposable, inert script file. No app launch."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import winreg

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with tempfile.TemporaryDirectory() as sandbox, patch.dict(os.environ, ROUTEBAR_HOME=sandbox):
    from routebar_win import antigravity_bridge as ab


MAIN = Path(r"C:\Fixture Apps\Antigravity\Antigravity.exe")
CMD = Path(r"C:\Windows\System32\cmd.exe")
SYSTEM = r"\device\volume\windows\system32\cmd.exe"
SERVER = r"\device\volume\fixture apps\antigravity\resources\bin\language_server.exe"
ARGS = (10, 20, 30, 40, SYSTEM)


class BridgeTests(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.dict(os.environ, APPDATA=str(folder)))
        self.enterContext(patch.object(Path, "home", return_value=Path(r"C:\Fixture")))
        self.script = folder / "Antigravity/bin/agy-node.cmd"
        self.script.parent.mkdir(parents=True)
        self.content = f'@echo off\nset ELECTRON_RUN_AS_NODE=1\n"{MAIN}" %*\n'.encode("utf-8")
        self.script.write_bytes(self.content)
        self.command = (f'{CMD} /c ""{self.script}" --import=file:///C:/Fixture/.gemini/'
                        'antigravity/lib/node_modules/sidecar_sdk/register_loader.js main.mjs"')
        self.system = self.enterContext(patch.object(ab.antigravity_console, "_system_file", return_value=SYSTEM))
        self.enterContext(patch.object(ab.win32, "native_path",
                                       side_effect=lambda path: r"\device\volume" + str(path)[2:].lower()))
        self.member = self.enterContext(patch.object(ab.antigravity_console, "_in_job", return_value=True))
        self.owner = self.enterContext(patch.object(ab.antigravity_listing, "_owner", return_value=(5, 6, SERVER)))
        self.birth = self.enterContext(patch.object(ab.instance_guard, "_birth", return_value=40))
        self.live = self.enterContext(patch.object(ab.instance_guard, "created", return_value=40))
        self.enterContext(patch.object(ab.instance_guard, "_image",
                                       side_effect=lambda h, native=False: SYSTEM if native else str(CMD)))
        self.line = self.enterContext(patch.object(ab.win32, "command_line", return_value=self.command))
        self.key = self.enterContext(patch.object(winreg, "OpenKey", return_value=MagicMock()))
        self.query = self.enterContext(patch.object(winreg, "QueryValueEx", side_effect=FileNotFoundError))
        self.bridge = ab.Bridge(str(MAIN).lower())
        self.addCleanup(self.bridge.close)

    def test_exact_wrapper_is_locked_until_session_close(self):
        self.assertTrue(self.bridge.accept(*ARGS))
        self.system.assert_called_once_with("cmd.exe")
        self.assertEqual(self.query.call_count, 4)
        self.assertEqual(self.script.read_bytes(), self.content)
        with self.assertRaises(PermissionError):
            self.script.open("ab").close()
        with self.assertRaises(PermissionError):
            self.script.rename(self.script.with_suffix(".other"))
        self.bridge.close()
        self.bridge.close()
        self.assertFalse(self.bridge.accept(*ARGS))
        self.script.write_bytes(b"closed")

    def test_concurrent_checks_share_one_file_handle_and_recheck_each_pid(self):
        with (patch.object(ab, "_open_script", wraps=ab._open_script) as opened,
              ThreadPoolExecutor(max_workers=4) as workers):
            self.assertTrue(all(workers.map(lambda _: self.bridge.accept(*ARGS), range(12))))
            self.assertEqual(opened.call_count, 1)
            self.assertEqual(self.live.call_count, 12)
        self.line.return_value = self.command + " "
        self.assertFalse(self.bridge.accept(*ARGS))

    def test_not_a_generic_cmd_exception(self):
        self.assertFalse(ab.Bridge(r"C:\Other\Editor.exe").accept(*ARGS))
        self.assertFalse(ab.Bridge(r"C:\Other\%Name%\Antigravity.exe").accept(*ARGS))
        self.assertFalse(self.bridge.accept(*ARGS[:4], r"\device\volume\other\cmd.exe"))
        self.system.side_effect = OSError()
        self.assertFalse(ab.Bridge(str(MAIN)).accept(*ARGS))
        self.line.assert_not_called()

    def test_reject_unrelated_or_reused_identities_before_command_read(self):
        self.member.return_value = False
        self.assertFalse(self.bridge.accept(*ARGS))
        self.member.return_value = True
        self.birth.return_value = 10
        self.assertFalse(self.bridge.accept(*ARGS))
        self.birth.return_value = 40
        for owner in (None, (7, 10, r"\device\volume\other\language_server.exe")):
            self.owner.return_value = owner
            self.assertFalse(self.bridge.accept(*ARGS))
        self.line.assert_not_called()

    def test_reject_reused_pid_at_end_of_check(self):
        self.live.return_value = 50
        self.assertFalse(self.bridge.accept(*ARGS))

    def test_exact_fixed_command_required(self):
        for bad in (None, "", self.command + " ", self.command + "\n",
                    self.command.replace(" /c ", " /d /c "), self.command.replace(" /c ", " /k "),
                    self.command.replace("main.mjs", "other.mjs"),
                    self.command.replace("main.mjs", "main.mjs & echo"),
                    self.command.replace("--import", "--require"),
                    self.command.replace("register_loader.js", "other.js"),
                    self.command.replace(str(CMD), "cmd.exe"),
                    self.command.replace("agy-node.cmd", "agy-node.cmd | foo"),
                    self.command.replace("agy-node.cmd", "test.cmd"),
                    self.command.replace("main.mjs", "main.mjs %test%")):
            with self.subTest(value=bad):
                self.line.return_value = bad
                self.assertFalse(self.bridge.accept(*ARGS))
        self.key.assert_not_called()

    def test_commands_in_either_autorun_view_are_rejected(self):
        for slot in range(4):
            self.query.side_effect = [FileNotFoundError()] * slot + [("echo", winreg.REG_SZ)]
            self.assertFalse(self.bridge.accept(*ARGS))
        self.query.side_effect = PermissionError()
        self.assertFalse(self.bridge.accept(*ARGS))
        self.query.side_effect = None
        self.query.return_value = ("", winreg.REG_EXPAND_SZ)
        self.assertTrue(self.bridge.accept(*ARGS))

    def test_reject_altered_or_missing_wrapper_and_release_handles(self):
        for changed in (b"", self.content + b"echo\n", self.content.replace(b"%*", b"%1"),
                        self.content.replace(b"Antigravity.exe", b"other.exe"),
                        self.content.replace(b"=1", b"=0"), b"\xff\xfe", b"x" * 50000):
            self.script.write_bytes(changed)
            self.assertFalse(self.bridge.accept(*ARGS))
        self.script.unlink()
        self.assertFalse(self.bridge.accept(*ARGS))

    def test_reject_command_metacharacters_in_real_paths(self):
        for ch in "&|<>^%!():*?":
            with self.subTest(ch=ch), patch.dict(os.environ, APPDATA="C:\\Demo" + ch + "folder"):
                self.assertFalse(ab.Bridge(str(MAIN)).accept(*ARGS))
        self.line.assert_not_called()

    def test_deny_unverifiable_script(self):
        with patch.object(ab.codex, "_plain", side_effect=ValueError):
            self.assertFalse(self.bridge.accept(*ARGS))
        with patch.object(ab, "_open_script", side_effect=PermissionError):
            self.assertFalse(self.bridge.accept(*ARGS))
