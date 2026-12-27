"""Offline shortcut and process-state checks. Never writes to the real desktop."""
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import __main__, apps, shortcut


class Shortcuts(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())) / "应用 & 测试"
        self.root.mkdir()
        self.target = self.root / "RouteBar.exe"
        self.target.touch()
        exe = self.root / "My App.exe"
        exe.touch()
        self.row = dict(id="1234567890abcdef", name="Demo", path=str(exe), forced=True, port=18080)
        self.enterContext(patch.object(apps, "load", return_value=[self.row]))
        self.enterContext(patch.object(shortcut.agent.compat, "FROZEN", True))
        self.enterContext(patch.object(sys, "executable", str(self.target)))
        self.link = self.root / shortcut.suggested_name(self.row)

    def test_real_shell_link_has_binding_id_and_no_port(self):
        shortcut.create(self.row, self.link.with_suffix(""))
        data = self.link.read_bytes()
        self.assertEqual(data[:4], b"L\x00\x00\x00")
        self.assertIn(b"RouteBar.exe", data)
        self.assertIn("--open-app 1234567890abcdef".encode("utf-16le"), data)
        self.assertNotIn("18080".encode("utf-16le"), data)
        self.assertEqual(self.link.name, "RouteBar - Demo.lnk")

    def test_no_overwrite_including_race(self):
        self.link.write_bytes(b"original")
        with self.assertRaisesRegex(apps.lanes._Error, "未覆盖"):
            shortcut.create(self.row, self.link)
        self.assertEqual(self.link.read_bytes(), b"original")
        self.link.unlink()

        def race(tmp, *args):
            self.link.write_bytes(b"other")
            tmp.write_bytes(b"new")

        with patch.object(shortcut, "_save_link", side_effect=race):
            with self.assertRaisesRegex(apps.lanes._Error, "未覆盖"):
                shortcut.create(self.row, self.link)
        self.assertEqual(self.link.read_bytes(), b"other")
        self.assertFalse(list(self.root.glob(".routebar-*")))

    def test_reject_invalid_names_unbound_ids_and_unsafe_arguments(self):
        label = shortcut.suggested_name({"name": '../CD"|$\u202e'})
        self.assertNotIn("/", label)
        self.assertNotIn('"', label)
        self.assertNotIn("\u202e", label)
        with patch.object(shortcut, "_save_link") as write:
            for path in ("relative", r"\\server\share\demo", self.root / "a:b", self.root / "NUL.lnk"):
                with self.assertRaises(apps.lanes._Error):
                    shortcut.create(self.row, path)
            for key in (None, "12", self.row["id"] + " --tray", "0" * 16):
                with self.assertRaises(apps.lanes._Error):
                    shortcut.create({"id": key}, self.link)
            write.assert_not_called()

    def test_shortcut_launch_uses_current_binding_and_quiet_tray(self):
        with patch.object(shortcut.force, "elevated", return_value=False), \
                patch.object(shortcut.service, "perform") as perform, \
                patch.object(shortcut, "_tray", return_value=0) as tray:
            self.row["port"] = 18082
            self.assertEqual(__main__.main(["--open-app", self.row["id"]]), 0)
            perform.assert_called_once_with("launch", id=self.row["id"], verify=True)
            tray.assert_called_once_with()

    def test_restore_bundled_dll_search_path_even_if_app_unavailable(self):
        with patch.object(sys, "_MEIPASS", "test-runtime", create=True), \
                patch.object(apps.win32.k32, "SetDllDirectoryW") as directory, \
                patch.object(apps, "status", return_value=[dict(self.row, running=False)]), \
                patch.object(apps.subprocess, "Popen", side_effect=OSError):
            with self.assertRaises(apps.lanes._Error):
                apps.launch(self.row["id"])
            self.assertEqual(directory.call_args_list, [call(None), call("test-runtime")])

    def test_invalid_shortcut_and_failed_verification_do_not_fall_back(self):
        with patch.object(shortcut.force, "elevated", return_value=True) as elevated, \
                patch.object(shortcut.service, "perform") as perform, \
                patch.object(shortcut, "_warn", return_value=1) as warn, \
                patch.object(shortcut, "_tray") as tray:
            for args in ([], ["x"], [self.row["id"], "--show"], [self.row["id"]]):
                self.assertEqual(__main__.main(["--open-app", *args]), 1)
            perform.assert_not_called()
            elevated.return_value = False
            for error, expected in ((apps.lanes._Error("应用分配已改变，请刷新。"), "绑定已移除"),
                                    (apps.lanes._Error("固定 IP 核验失败"), "核验失败"),
                                    (OSError("secret"), "检查应用绑定")):
                perform.side_effect = error
                self.assertEqual(shortcut.open_app([self.row["id"]]), 1)
                self.assertIn(expected, warn.call_args.args[0])
                self.assertNotIn("secret", warn.call_args.args[0])
            tray.assert_not_called()

    def test_launch_state_real_argument_boundaries_and_conflicts(self):
        flag = apps.flag(18080)
        processes = {1: SimpleNamespace(pid=1, parent=0)}
        for line, state in ((None, "unknown"), ("demo.exe", "mismatch"),
                            (f'"my demo.exe" "{flag}"', "matched"),
                            (f'demo.exe "--text= {flag} "', "mismatch"),
                            (f"demo.exe -- {flag}", "mismatch"),
                            (f"demo.exe {flag} --no-proxy-server", "mismatch"),
                            (f"demo.exe {flag} {apps.flag(18082)}", "mismatch")):
            with patch.object(apps.win32, "command_line", return_value=line):
                self.assertEqual(apps._launch_state(self.row, processes), state)
        self.assertEqual(apps._launch_state(self.row, {}), "idle")
        self.assertEqual(apps._launch_state(dict(self.row, forced=False), processes), "environment")

    def test_helper_tcp_outside_exact_exe_and_tun_distinction(self):
        processes = [SimpleNamespace(pid=1, parent=0, path=self.row["path"]),
                     SimpleNamespace(pid=2, parent=1, path=str(self.root / "helper.exe"))]
        links = [SimpleNamespace(pid=i, remote="2001:4860::1", rport=443, state=apps.win32.ESTABLISHED)
                 for i in (1, 2)]
        with patch.object(apps.win32, "tcp_table", return_value=links), \
                patch.object(apps.win32, "processes", return_value=processes), \
                patch.object(apps.win32, "command_line", return_value="demo.exe"):
            normal, = apps.status()
            tun, = apps.status(tun=True)
        self.assertEqual((normal["launchState"], normal["outsidePublic"], normal["direct"]), ("mismatch", 1, 2))
        self.assertEqual((tun["launchState"], tun["outsidePublic"], tun["direct"]), ("tun", 1, None))


if __name__ == "__main__":
    unittest.main()
