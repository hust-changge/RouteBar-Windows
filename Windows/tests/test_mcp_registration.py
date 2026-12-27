"""Exercise registration with fake executables and isolated Codex homes."""
import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "Tools"))
import connect_codex_windows as setup


class RegistrationTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(Path, "home", return_value=root))
        self.home = root / "test codex"
        self.enterContext(patch.dict(os.environ, CODEX_HOME=str(self.home)))
        self.config = self.home / "config.toml"
        self.exe = root / "测试 RouteBar" / "RouteBarCLI.exe"
        self.exe.parent.mkdir()
        self.exe.touch()

    def run_cli(self, *flags, exe=None, expected=0):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = setup.main(["--exe", str(exe or self.exe), *flags])
        self.assertEqual(code, expected)
        for forbidden in ("private", str(self.exe), str(self.home)):
            self.assertNotIn(forbidden, output.getvalue())

    def backups(self):
        return list(self.home.glob("config.toml.routebar-*.bak"))

    def test_default_read_only_and_idempotent(self):
        self.run_cli()
        old = self.config.read_bytes()
        server = tomllib.loads(old.decode("utf-8"))["mcp_servers"]["routebar"]
        self.assertEqual(server, dict(command=str(self.exe), args=["mcp"], startup_timeout_sec=20,
                                      tool_timeout_sec=240, enabled=True))
        with patch.object(setup, "_save_copy", side_effect=AssertionError):
            self.run_cli()
        self.assertEqual(self.config.read_bytes(), old)
        self.assertEqual(self.backups(), [])

    def test_control_preserves_original_and_creates_one_backup(self):
        old = '# 用户配置\r\n[mcp_servers.other]\r\ncommand = "private" # keep'.encode("utf-8")
        self.home.mkdir()
        self.config.write_bytes(old)
        self.run_cli("--control")
        self.run_cli("--control")
        new = self.config.read_bytes()
        self.assertTrue(new.startswith(old))
        self.assertNotIn(b"\n", new.replace(b"\r\n", b""))
        servers = tomllib.loads(new.decode("utf-8"))["mcp_servers"]
        self.assertEqual(servers["other"], {"command": "private"})
        self.assertEqual(servers["routebar"]["args"], ["mcp", "--control"])
        self.assertEqual([p.read_bytes() for p in self.backups()], [old])
        self.run_cli(expected=1)  # Do not silently replace another permission mode.
        self.assertEqual(self.config.read_bytes(), new)

    def test_fallback_home_is_used_when_env_missing(self):
        del os.environ["CODEX_HOME"]
        self.run_cli()
        self.assertTrue((Path.home() / ".codex" / "config.toml").is_file())
        self.assertFalse(self.config.exists())

    def test_conflicts_and_invalid_toml_are_untouched(self):
        self.home.mkdir()
        for old in (b"[private", b"private=\xff", b"mcp_servers = []",
                    b'mcp_servers = { other = {command = "private"} }',
                    b'[mcp_servers.RouteBar]\ncommand="private"',
                    b'[mcp_servers.routebar]\nenabled=false'):
            self.config.write_bytes(old)
            self.run_cli(expected=1)
            self.assertEqual(self.config.read_bytes(), old)
            self.assertEqual(list(self.home.iterdir()), [self.config])

    def test_missing_or_wrong_executable_never_creates_config(self):
        other = self.exe.with_name("other.exe")
        other.touch()
        for exe in (other, Path(self.exe.name), self.home / self.exe.name):
            self.run_cli(exe=exe, expected=1)
        self.assertFalse(self.home.exists())

    def test_backup_and_replace_failure_leave_original_intact(self):
        self.home.mkdir()
        self.config.write_bytes(b"# private")
        with patch.object(setup.os, "fsync", side_effect=OSError("private")):
            self.run_cli(expected=1)
        self.assertEqual(list(self.home.iterdir()), [self.config])
        with patch.object(setup.os, "replace", side_effect=OSError("private")):
            self.run_cli(expected=1)
        self.assertEqual(self.config.read_bytes(), b"# private")
        self.assertEqual([p.read_bytes() for p in self.backups()], [b"# private"])
        self.assertFalse(list(self.home.glob("*.tmp")))

    def test_concurrent_edit_not_overwritten(self):
        self.home.mkdir()
        self.config.write_bytes(b"# original")
        save_copy = setup._save_copy

        def edit(path, data, suffix):
            temporary = save_copy(path, data, suffix)
            path.write_bytes(b"# concurrent private")
            return temporary

        with patch.object(setup, "_save_copy", edit):
            self.run_cli(expected=1)
        self.assertEqual(self.config.read_bytes(), b"# concurrent private")
        self.assertEqual([p.read_bytes() for p in self.backups()], [b"# original"])
        self.assertFalse(list(self.home.glob("*.tmp")))


if __name__ == "__main__":
    unittest.main()
