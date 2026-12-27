"""Offline classification, exact assistant paths, and per-launch proxy settings."""
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

HOME = tempfile.TemporaryDirectory(prefix="routebar-codex-")
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import codex, codex_signer, dns_guard, guard_family
from routebar_win.compat import lanes


def exe(path, subsystem=3):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = bytearray(256)
    data[:2] = b"MZ"
    data[60] = 96
    data[96:100] = b"PE\0\0"
    data[96 + 24 + 68] = subsystem
    path.write_bytes(data)
    return path


class Codex(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory(dir=HOME.name))).resolve()
        self.local, self.roaming = self.base / "L", self.base / "R"
        self.enterContext(patch.dict(os.environ, LOCALAPPDATA=str(self.local), APPDATA=str(self.roaming)))
        self.main = exe(self.local / "Programs/orca/Orca.exe", 2)
        self.main.with_name("chrome_100_percent.pak").touch()
        self.launcher = exe(self.main.parent / "resources/bin/orca.exe")
        self.client = exe(self.roaming / "orca/agent-runtimes/codex/0.180.0/bin/codex.exe")
        profiles = self.local / "Orca/daemon-host-profiles"
        self.daemon = exe(profiles / "0123456789abcdef/1.4.323/build-abcdef012345/Orca.exe", 2)

    def signed(self):
        def issuer(path):
            return "OpenAI OpCo, LLC" if path.name.lower().startswith("codex") else "SignPath Foundation"
        self.enterContext(patch.object(codex_signer, "organization", side_effect=issuer))

    def test_name_and_pe_header_are_not_trusted(self):
        self.assertEqual(codex.kind(self.main), "")
        self.assertEqual(codex.kind(self.client), "")
        self.assertEqual(list(codex.cli_candidates()), [])
        with self.assertRaises(ValueError):
            codex.cli_argv(self.client, 18080)
        self.signed()
        self.assertEqual(codex.kind(self.client), "codex-cli")
        self.assertEqual(codex.kind(self.launcher), "")
        self.assertEqual(codex.kind(exe(self.base / "WindowsApps/codex.exe")), "")
        self.assertEqual(codex.kind(exe(self.base / "fake/codex.exe", 2)), "")

    def test_dedicated_helpers_only_and_offline_removal(self):
        self.signed()
        sidecar = exe(self.main.parent / "resources/bin/orca-sidecar.exe")
        runtime = exe(self.main.parent / "resources/runtime/bun-aot/orca-runtime.exe")
        deep = exe(self.main.parent / "resources/bin/codex.exe")
        optional = exe(self.client.with_name("codex-exec-server.exe"))
        unknown = exe(self.client.with_name("node.exe"))
        other = exe(self.roaming / "orca/agent-runtimes/codex/malicious/bin/codex.exe")
        unrelated = exe(self.main.parent / "resources/bin/private.exe")
        self.assertEqual(codex.kind(self.main), "orca")
        candidates = guard_family.discover(self.main, [])
        mandatory = {str(p) for p in (self.launcher, self.client, self.daemon, sidecar, runtime, deep)}
        self.assertEqual(set(candidates), mandatory | {str(optional)})
        self.assertEqual(codex.required(self.main, candidates), mandatory)
        for path in (unknown, other, unrelated):
            self.assertFalse(guard_family.in_scope(self.main, str(path)))
        for path in (self.main, self.client, self.daemon, deep):
            path.unlink()
        self.assertTrue(all(guard_family.in_scope(self.main, p) for p in candidates))

    def test_cli_discovery_arguments_and_environment_are_local(self):
        self.signed()
        npm = exe(self.roaming / "npm/node_modules/@openai/codex/vendor/x86_64-pc-windows-msvc/codex/codex.exe")
        self.assertEqual(set(codex.cli_candidates()), {self.client, npm})
        args = ["exec", "two words", "--", "a&b"]
        self.assertEqual(codex.cli_argv(npm, 18080, args), [str(npm), *args])
        with self.assertRaises(ValueError):
            codex.cli_argv(npm, 18080, ["a\0b"])
        with self.assertRaises(ValueError):
            codex.cli_argv(npm, 0)
        with patch.dict(os.environ, HTTPS_PROXY="old"):
            env = dns_guard.environment(18080)
            self.assertEqual(os.environ["HTTPS_PROXY"], "old")
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "WS_PROXY", "WSS_PROXY", "GRPC_PROXY"):
            self.assertEqual(env[key], "http://127.0.0.1:18080")
        self.assertEqual(env["NO_PROXY"], "localhost,127.0.0.1,::1")
        self.assertEqual(env["NODE_USE_ENV_PROXY"], "1")

    def test_invalid_or_conflicting_runtime_is_rejected(self):
        self.signed()
        with self.assertRaises(lanes._Error):
            guard_family.discover(self.main, [dict(path=str(self.client))])
        self.client.with_name("alias.exe").hardlink_to(self.client)
        with self.assertRaises(lanes._Error):
            guard_family.discover(self.main, [])

    def test_no_link_traversal_in_external_base(self):
        self.signed()
        original = Path.lstat
        linked = self.roaming / "orca"

        def inspect(path):
            if path == linked:
                return type("Linked", (), {"st_file_attributes": stat.FILE_ATTRIBUTE_REPARSE_POINT})
            if linked in path.parents:
                self.fail("followed a linked runtime directory")
            return original(path)
        with patch.object(Path, "lstat", inspect):
            with self.assertRaises(lanes._Error):
                guard_family.discover(self.main, [])

    def test_desktop_and_cli_are_distinct(self):
        self.signed()
        gui = exe(self.local / "Programs/Codex/Codex.exe", 2)
        gui.with_name("chrome_100_percent.pak").touch()
        cli = exe(gui.parent / "resources/codex.exe")
        self.assertEqual(codex.kind(gui), "codex")
        self.assertEqual(guard_family.discover(gui, []), [str(cli)])
        with self.assertRaises(ValueError):
            codex.cli_argv(gui, 18080)
        with patch.object(codex_signer, "organization", side_effect=lambda p: "OpenAI OpCo, LLC" if p == gui else ""):
            with self.assertRaises(lanes._Error):
                guard_family.discover(gui, [])


if __name__ == "__main__":
    unittest.main()
