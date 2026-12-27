"""Offline application routing checks. No real applications, registry or proxies."""
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

home = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = home.name
os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from PySide6.QtWidgets import QApplication, QWidget
from routebar_win import apps, compat, globalgate, service, app_ui, quickstart, guard_ui, guard, app_health

lanes = compat.lanes


class Routing(unittest.TestCase):
    def setUp(self):
        def replace(obj, name, **kwargs):
            p = patch.object(obj, name, **kwargs)
            self.addCleanup(p.stop)
            return p.start()

        self.proxy = replace(globalgate, "sysproxy")
        self.registry = replace(apps, "winreg")
        self.ensure = replace(service.agent, "ensure")
        self.processes = replace(apps.win32, "processes", return_value=[])
        self.tcp = replace(apps.win32, "tcp_table", return_value=[])
        self.start = replace(apps.subprocess, "Popen")
        replace(apps.agent, "clean_environment", return_value={})
        self.activate = replace(apps, "_activate")
        self.verify = replace(service, "_verified")
        self.routes = [dict(port=p, name=str(p), online=True, chain="中转 → HTTP", ip="192.0.*.*")
                       for p in (18080, 18082)]
        replace(lanes, "list_lanes", return_value=self.routes)
        compat.prepare()
        apps.FILE.unlink(missing_ok=True)
        self.exe = Path(home.name) / "demo.exe"
        self.exe.touch()
        self.target = dict(path=str(self.exe))

    def bind(self, port=18080, target=None):
        service.perform("assign", target=target or self.target, port=port, strict=False)
        return next(r for r in apps.load() if r["port"] == port) if port else None

    def test_switch_restart_unbind_and_stale_actions(self):
        first = self.bind()
        second = self.exe.with_name("other.exe")
        second.touch()
        self.bind(18082, dict(path=str(second)))
        self.assertEqual([r["port"] for r in apps.load()], [18080, 18082])
        target = dict(id=first["id"], expectedPort=18080)
        self.bind(18082, target)
        for stale in (target, dict(id="missing")):
            with self.assertRaises(lanes._Error):
                self.bind(0, stale)
        self.bind(0, dict(id=first["id"]))
        self.assertEqual([r["path"] for r in apps.load()], [str(second)])

    def test_running_blocks_new_switch_launch_and_removal(self):
        process = SimpleNamespace(path=str(self.exe), pid=7, parent=1)
        self.processes.return_value = [process]
        with self.assertRaises(lanes._Error):
            self.bind()
        self.processes.return_value = []
        first = self.bind()
        self.processes.return_value = [process]
        for port in (18082, 0):
            with self.assertRaises(lanes._Error):
                self.bind(port, dict(id=first["id"]))
        with self.assertRaises(lanes._Error):
            service.perform("launch", id=first["id"])
        self.start.assert_not_called()
        self.assertEqual(apps.load(), [first])

    def test_offline_and_unknown(self):
        row = self.bind()
        self.routes[0]["online"] = False
        for key in (row["id"], "missing"):
            with self.assertRaises(lanes._Error):
                service.perform("launch", id=key)
        self.start.assert_not_called()
        self.ensure.assert_not_called()

    def test_failure_preserves_file(self):
        with patch.object(service, "_sync_global", side_effect=OSError):
            with self.assertRaises(OSError):
                self.bind()
        self.assertFalse(apps.FILE.exists())
        row = self.bind()
        for port in (0, 18082):
            with patch.object(service, "_sync_global", side_effect=OSError):
                with self.assertRaises(OSError):
                    self.bind(port, dict(id=row["id"]))
            self.assertEqual(apps.load(), [row])
        with self.assertRaises(lanes._Error):
            self.bind(18082, dict(self.target, newOnly=True))
        self.verify.side_effect = lanes._Error("offline")
        with self.assertRaises(lanes._Error):
            self.bind(18082)
        self.assertEqual(apps.load(), [row])

    @patch.object(apps.codex, "cli_candidates", return_value=[])
    def test_discovery_with_mock_registry(self, cli_candidates):
        self.registry.QueryInfoKey.return_value = (1, 0, 0)
        self.registry.EnumKey.return_value = "demo.exe"
        self.registry.QueryValue.return_value = str(self.exe)
        with patch.dict(os.environ, LOCALAPPDATA=home.name), patch.object(apps, "_packages", return_value=[]):
            found = service.perform("candidates")
        self.assertEqual(found, [dict(self.target, name="demo", forced=False)])

    def test_signed_cli_candidate_requires_strict_mode(self):
        exe = self.exe.with_name("codex-x86_64-pc-windows-msvc.exe")
        exe.touch()
        self.registry.QueryInfoKey.return_value = (0, 0, 0)
        with patch.object(apps.codex, "cli_candidates", return_value=[exe]), \
                patch.object(apps.codex, "kind", return_value="codex-cli"), \
                patch.dict(os.environ, LOCALAPPDATA=home.name), patch.object(apps, "_packages", return_value=[]):
            target, = service.perform("candidates")
            self.assertTrue(target["codexCLI"])
            self.assertEqual(target["path"], str(exe.resolve()))
            self.assertRaises(lanes._Error, apps.assign, target, 18080, strict=False)
            self.assertEqual(apps.assign(target, 18080, strict=True)["port"], 18080)

    def test_gateway_load_failure_restores_both_files(self):
        row = self.bind()
        globalgate.FOLDER.mkdir(exist_ok=True)
        globalgate.PROFILE.write_bytes(b"old")

        def fail(*args):
            globalgate.PROFILE.write_bytes(b"changed")
            raise lanes._Error("offline")

        with patch.object(globalgate, "record", return_value=dict(port=18080, bypass=[])), \
                patch.object(globalgate, "_ours", return_value=True), \
                patch.object(globalgate, "_load", side_effect=fail):
            with self.assertRaises(lanes._Error):
                self.bind(18082, dict(id=row["id"]))
        self.assertEqual(globalgate.PROFILE.read_bytes(), b"old")
        self.assertEqual(apps.load(), [row])

    def test_disable_without_record(self):
        globalgate.disable()
        self.assertFalse(self.proxy.mock_calls)

    def test_environment_and_chromium(self):
        row = self.bind()
        service.perform("launch", id=row["id"])
        args, kwargs = self.start.call_args
        self.assertEqual(args[0], [str(self.exe)])
        self.assertEqual(kwargs["env"]["HTTPS_PROXY"], "http://127.0.0.1:18080")
        folder = self.exe.parent / "browser"
        folder.mkdir(exist_ok=True)
        (folder / "chrome.dll").touch()
        path = folder / "browser.exe"
        path.touch()
        row = self.bind(18082, dict(path=str(path)))
        service.perform("launch", id=row["id"])
        self.assertIn(apps.flag(18082), self.start.call_args.args[0])
        self.processes.return_value = [SimpleNamespace(pid=7, parent=1, path=str(path))]
        self.tcp.return_value = [SimpleNamespace(pid=7, state=apps.win32.ESTABLISHED,
                                                 remote=ip, rport=18082) for ip in ("127.0.0.1", "2001:4860::1")]
        with patch.object(apps.win32, "command_line", return_value="browser.exe"):
            state = next(r for r in apps.status() if r["id"] == row["id"])
        self.assertEqual((state["proxied"], state["direct"]), (1, 1))
        self.assertIn("未经", state["warning"])
        self.assertIn("直连", state["warning"])
        self.processes.return_value.append(SimpleNamespace(pid=8, parent=7, path=str(folder / "helper.exe")))
        self.tcp.return_value.append(SimpleNamespace(pid=8, state=apps.win32.ESTABLISHED,
                                                    remote="2001:4860::2", rport=443))
        tun = next(r for r in apps.status(tun=True) if r["id"] == row["id"])
        self.assertEqual((tun["proxied"], tun["direct"], tun["publicSockets"]), (1, None, 1))
        self.assertIn("其他未绑定程序有 1 条", tun["warning"])

    def strict_binding(self):
        folder = self.exe.parent / "strict"
        folder.mkdir(exist_ok=True)
        (folder / "chrome.dll").touch()
        path = folder / "app.exe"
        path.touch()
        service.perform("assign", target=dict(path=str(path), newOnly=True), port=18080)
        row, = apps.load()
        self.assertTrue(row["strict"])
        return row

    def test_strict_pending_and_rechecked_before_spawn(self):
        row = self.strict_binding()
        check = app_health.inspect(dict(row, guard={"state": "off"}), self.routes[0], {})
        self.assertTrue(check.alert)
        self.assertEqual(check.key, "strict")
        with self.assertRaisesRegex(lanes._Error, "严格保护"):
            service.perform("launch", id=row["id"], verify=True)
        with self.assertRaisesRegex(lanes._Error, "严格保护"):
            apps.launch(row["id"])
        self.start.assert_not_called()
        with patch.object(guard, "require_ready", return_value=Path(row["path"])) as verify:
            service.perform("launch", id=row["id"], expectedPort=18080, strict=True)
            verify.assert_called_once()
            self.start.assert_called_once()
        with self.assertRaisesRegex(lanes._Error, "严格保护"):
            service.force._bindings()

    def test_switch_preserves_strict_and_downgrade_is_explicit(self):
        row = self.strict_binding()
        key = row["id"]
        service.perform("assign", target=dict(id=key), port=18082)
        self.assertTrue(apps.load()[0]["strict"])
        for target in (dict(id=key), dict(path=row["path"])):
            with self.assertRaises(lanes._Error):
                service.perform("assign", target=target, port=18080, strict=False)
        for port in (18080, None):
            with self.assertRaises(lanes._Error):
                service.perform("protection", id=key, strict=False, expectedPort=port)
        req = dict(id=key, strict=False, expectedPort=18082)
        with patch.object(guard, "_managed", return_value=True), self.assertRaises(lanes._Error):
            service.perform("protection", **req)
        self.processes.return_value = [SimpleNamespace(path=row["path"], pid=5)]
        with self.assertRaises(lanes._Error):
            service.perform("protection", **req)
        self.processes.return_value = []
        self.assertTrue(apps.load()[0]["strict"])
        service.perform("protection", **req)
        with self.assertRaisesRegex(lanes._Error, "保护模式"):
            service.perform("launch", id=key, strict=True, expectedPort=18082)
        self.start.assert_not_called()
        service.perform("protection", **dict(req, strict=True))
        self.assertTrue(apps.load()[0]["strict"])

    def test_unsupported_needs_explicit_standard_and_old_rows_stay_usable(self):
        for options in ({}, {"strict": 0}, {"strict": True}):
            with self.assertRaises(lanes._Error):
                service.perform("assign", target=self.target, port=18080, **options)
            self.assertFalse(apps.load())
        row = self.bind()
        self.assertFalse(row.pop("strict"))
        apps.save([row])
        service.perform("assign", target=dict(id=row["id"]), port=18082)
        service.perform("launch", id=row["id"])
        self.start.assert_called_once()
        self.assertNotIn("strict", apps.load()[0])

    def test_version_upgrade_cannot_share_a_strict_target_with_an_old_shortcut(self):
        root = self.exe.parent / "squirrel"
        def version(n):
            path = root / f"app-{n}.0" / "app.exe"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
            path.with_name("chrome.dll").touch()
            return {"path": str(path)}
        first = self.bind(target=version(1))
        updated = version(2)
        with self.assertRaisesRegex(lanes._Error, "同一程序"):
            service.perform("assign", port=18082, target=updated)
        apps.save([first, dict(apps.describe(updated), port=18082, strict=True)])
        with self.assertRaisesRegex(lanes._Error, "同一程序"):
            service.perform("launch", id=first["id"], verify=True)
        self.start.assert_not_called()
        service.perform("assign", target=dict(id=first["id"]), port=0)
        self.assertEqual(len(apps.load()), 1)

    def test_strict_launch_without_verify_still_rechecks_exit(self):
        row = self.strict_binding()
        self.verify.reset_mock()
        self.verify.side_effect = lanes._Error("出口已变化")
        with self.assertRaisesRegex(lanes._Error, "出口已变化"):
            service.perform("launch", id=row["id"])
        self.verify.assert_called_once_with(18080)
        self.start.assert_not_called()

    def test_picker_store_and_confirmation(self):
        qt = QApplication.instance() or QApplication([])
        window = QWidget()
        window.data = dict(routes=self.routes, feeds=[], apps=[])
        window.background = lambda job, done: done(job(), None)
        window.notice, window.refresh, window.busy = Mock(), Mock(), False
        package = dict(aumid="Demo_pub!App", name="Store", folder=home.name)
        candidates = [dict(self.target, name="Desktop"), package]
        with patch.object(apps, "chromium", return_value=True), \
                patch.object(apps, "candidates", return_value=candidates), \
                patch.object(guard_ui, "confirm_basic", return_value=True) as confirm:
            dialog = quickstart.Wizard(window)
            dialog.items.setCurrentRow(0)
            dialog.search.setText("Store")
            self.assertFalse(dialog.ok.isEnabled())
            dialog.items.setCurrentRow(1)
            dialog.ok.click()
            self.assertEqual(dialog.record["aumid"], package["aumid"])
            self.assertFalse(dialog.strict.isChecked())
            dialog.items.setCurrentRow(1)
            self.assertIn("192.0.*.*", dialog.items.currentItem().text())
            dialog.save.click()
            confirm.assert_called_once()
        row, = apps.load()
        service.perform("launch", id=row["id"])
        self.activate.assert_called_once()
        page = Mock()
        page.confirm.return_value = False
        app_ui.AppsPage.change_route(page, row)
        page.run.assert_not_called()
        page.confirm.return_value = True
        app_ui.AppsPage.change_route(page, row)
        self.assertEqual(page.run.call_args.kwargs["port"], 0)


if __name__ == "__main__":
    unittest.main()
