"""Isolated first-run tests. No app launch, live subscriptions or network changes."""
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory(prefix="routebar-quick-")
os.environ["ROUTEBAR_HOME"] = HOME.name
os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import QMimeData, Qt, QUrl
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QDialog, QWidget
from routebar_win import apps, compat, guard_ui, quickbind, quickstart, service
from routebar_win.compat import lanes, subscriptions


class QuickStart(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def setUp(self):
        self.assertEqual(compat.DATA, Path(HOME.name))
        compat.prepare()
        apps.FILE.unlink(missing_ok=True)
        for feed in subscriptions.catalog():
            subscriptions.remove(feed["id"])

        def replace(owner, name, **kwargs):
            return self.enterContext(patch.object(owner, name, **kwargs))

        self.exe = Path(HOME.name) / "Sample.exe"
        self.exe.touch()
        self.target = dict(path=str(self.exe))
        self.routes = [dict(port=18080, name="Test", chain="HTTP", ip="192.0.*.*", online=True, nodeExit=False)]
        replace(lanes, "list_lanes", side_effect=lambda: list(self.routes))
        self.create = replace(lanes, "create", side_effect=self.create_lane)
        self.remove = replace(lanes, "remove")
        self.launch = replace(apps, "launch")
        self.running = replace(apps.win32, "processes", return_value=[])
        self.verify = replace(service, "_verified")
        replace(service.agent, "ensure")
        self.force = replace(service.force, "status", return_value={"locked": False, "enabled": False})
        self.scan = replace(apps, "candidates", return_value=[dict(self.target, name="Sample")])
        self.fetch = replace(subscriptions, "_fetch")
        self.confirm_basic = replace(guard_ui, "confirm_basic", return_value=True)
        self.change = replace(guard_ui.guard, "change")
        self.helpers = replace(guard_ui.guard, "candidates", create=True, return_value=[])
        self.consent = replace(guard_ui, "_consent", return_value=None)
        self.window = QWidget()
        self.addCleanup(self.window.deleteLater)
        self.window.background = self.run_job
        self.window.data = dict(routes=self.routes, apps=[], feeds=[])
        self.window.busy = False
        self.window.notice = Mock()
        self.window.refresh = Mock()
        self.window.render = Mock()

    @staticmethod
    def run_job(fn, done):
        try:
            result = fn()
        except service.ERRORS as exc:
            done(None, str(exc))
        else:
            done(result, None)

    def create_lane(self, spec):
        self.routes.append(dict(port=18082, name=spec["name"], chain="HTTP", ip="192.0.*.*", online=True, nodeExit=False))
        return 18082

    def test_search_hidden_row_and_save_only(self):
        w = quickstart.Wizard(self.window)
        w.items.setCurrentRow(0)
        w.search.setText("Other")
        self.assertFalse(w.ok.isEnabled())
        w.submit()
        self.assertIsNone(w.record)
        w.search.setText("sample")
        w.items.setCurrentRow(0)
        w.ok.click()
        self.assertIn("环境变量", w.note.text())
        w.search.setText("HTTP")
        w.back.click()
        self.assertIsNone(w.record)
        w.items.setCurrentRow(0)
        w.ok.click()
        w.save.click()
        self.confirm_basic.assert_called_once()
        self.verify.assert_called_once_with(18080)
        self.assertEqual(apps.load()[0]["port"], 18080)
        self.launch.assert_not_called()
        self.create.assert_not_called()

    def strict_wizard(self):
        self.enterContext(patch.object(apps, "chromium", return_value=True))
        w = quickstart.Wizard(self.window, self.exe)
        self.assertTrue(w.strict.isChecked())
        self.assertFalse(w.strict.isHidden())
        return w

    def test_choose_fixed_exit_and_relay_then_authorize_exact_new_route(self):
        w = self.strict_wizard()
        self.assertFalse(w.modes.isHidden())
        self.window.new_chain = Mock(return_value=None)
        w.fixed_tab.click()
        self.window.new_chain.assert_called_once_with(relay=False, app_name=w.record["name"])
        self.assertFalse(apps.load())
        self.confirm_basic.assert_not_called()
        route = dict(self.routes[0], port=18092, name="Relay → Private", chain="TROJAN → SOCKS5")
        self.routes.append(route)
        self.window.new_chain.return_value = route
        w.chain_tab.click()
        self.window.new_chain.assert_called_with(relay=True, app_name=w.record["name"])
        self.assertEqual(apps.load()[0]["port"], 18092)
        self.assertTrue(apps.load()[0]["strict"])
        self.verify.assert_called_once_with(18092)
        self.consent.assert_called_once()
        self.launch.assert_not_called()

    def test_missing_or_changed_new_exit_never_binds_an_older_route(self):
        w = self.strict_wizard()
        self.window.new_chain = Mock(return_value=dict(port=18094, name="New"))
        w.chain_tab.click()
        self.assertIn("尚未绑定", w.message.text())
        self.routes.append(dict(self.routes[0], name="Other", port=18094))
        w.chain_tab.click()
        self.assertIn("尚未绑定", w.message.text())
        self.verify.assert_not_called()
        self.assertFalse(apps.load())
        self.launch.assert_not_called()
        w.back.click()
        self.assertTrue(w.modes.isHidden())

    def test_automatic_binding_rejects_port_reuse_even_with_same_masked_ip(self):
        w = self.strict_wizard()
        self.window.new_chain = Mock(return_value=dict(self.routes[0], fingerprint="previous"))
        with patch("routebar_win.exclusive.lane_id", return_value="different"):
            w.chain_tab.click()
        self.assertIn("已被替换", w.message.text())
        self.assertFalse(apps.load())
        self.consent.assert_not_called()
        self.launch.assert_not_called()

    def test_fixed_exit_still_requires_plain_proxy_consent(self):
        w = quickstart.Wizard(self.window, self.exe)
        self.window.new_chain = Mock(return_value=dict(self.routes[0]))
        self.confirm_basic.return_value = False
        w.fixed_tab.click()
        self.confirm_basic.assert_called_once()
        self.assertFalse(apps.load())
        self.launch.assert_not_called()

    def test_plain_proxy_requires_explicit_consent_even_when_unsupported(self):
        self.confirm_basic.return_value = False
        w = quickstart.Wizard(self.window, self.exe)
        self.assertTrue(w.strict.isHidden())
        w.submit()
        self.confirm_basic.assert_called_once()
        self.assertFalse(apps.load())
        w = self.strict_wizard()
        w.strict.setChecked(False)
        w.submit(False)
        self.assertFalse(apps.load())
        self.verify.assert_not_called()
        self.confirm_basic.return_value = True
        w.submit()
        self.launch.assert_called_once()
        self.change.assert_not_called()

    def test_strict_save_only_does_not_request_permissions(self):
        w = self.strict_wizard()
        with patch.object(service, "_change", wraps=service._change) as change:
            w.save.click()
        self.assertTrue(change.call_args.args[1]["strict"])
        self.assertEqual(apps.load()[0]["port"], 18080)
        self.consent.assert_not_called()
        self.confirm_basic.assert_not_called()
        self.change.assert_not_called()
        self.launch.assert_not_called()

    def test_strict_cancel_keeps_assignment_and_never_opens(self):
        w = self.strict_wizard()
        w.submit()
        self.consent.assert_called_once()
        self.assertEqual(apps.load()[0]["id"], w.record["id"])
        self.assertIn("暂停启动", self.window.notice.call_args.args[0])
        self.change.assert_not_called()
        self.confirm_basic.assert_not_called()
        self.launch.assert_not_called()

    def test_guard_failure_keeps_assignment_and_never_opens(self):
        w = self.strict_wizard()
        self.consent.return_value = dict(helpers=[], reviewed=[])
        self.change.side_effect = lanes._Error("未授权")
        w.submit()
        self.assertEqual(apps.load()[0]["id"], w.record["id"])
        message, warning = self.window.notice.call_args.args
        self.assertIn("未授权", message)
        self.assertTrue(warning)
        self.assertFalse(self.window.busy)
        self.launch.assert_not_called()
        self.confirm_basic.assert_not_called()

    def test_strict_requests_launch_only_after_confirmed_rule_change(self):
        w = self.strict_wizard()
        paths = [str(self.exe.with_name(name)) for name in ("renderer.exe", "update.exe")]
        self.helpers.return_value = paths
        self.consent.return_value = dict(helpers=paths[:1], reviewed=paths)
        with patch.object(service, "perform", return_value="已打开") as perform:
            self.change.side_effect = lambda *a, **kw: perform.assert_not_called()
            w.submit()
        self.assertEqual(self.consent.call_args.args[3], paths)
        app = self.change.call_args.args[0]
        self.change.assert_called_once_with(app, True, helpers=paths[:1], reviewed=paths)
        perform.assert_called_once_with("launch", id=w.record["id"], expectedPort=18080, strict=True, verify=True)
        self.confirm_basic.assert_not_called()

    def test_import_pick_auto_create_and_open(self):
        self.routes.clear()
        w = quickstart.Wizard(self.window, self.exe)
        self.scan.assert_not_called()
        self.assertTrue(w.items.isHidden())
        self.assertFalse(w.ok.isEnabled())

        def import_example(dialog):
            self.assertTrue(dialog.name.text())
            dialog.preview("trojan://sample-pass@demo.example.invalid:443#Test")
            self.assertFalse(subscriptions.catalog())
            self.assertNotIn("sample-pass", dialog.result.text())
            dialog.submit()
            return QDialog.result(dialog)
        with patch.object(quickstart.SubscriptionDialog, "exec", import_example):
            w.add_feed.click()
        self.fetch.assert_not_called()
        self.assertIn("Test", w.items.item(0).text())
        self.assertNotIn("sample-pass", str(w.data))
        self.assertNotIn("demo.example", w.items.item(0).text())
        self.assertTrue(w.ok.isEnabled())
        self.create.assert_not_called()
        w.ok.click()
        row, = apps.load()
        self.assertEqual(row["port"], 18082)
        self.create.assert_called_once_with(dict(name="Test", exitNodeID=w.current()["node"]))
        self.verify.assert_called_once_with(18082)
        self.launch.assert_called_once_with(row["id"])

    def test_manual_route_returned_to_same_app(self):
        w = quickstart.Wizard(self.window, self.exe)

        def add(dialog):
            self.assertTrue(dialog.name.text())
            self.assertFalse(dialog.listen.text())
            self.create_lane(dict(name=dialog.name.text()))
            return QDialog.DialogCode.Accepted
        with patch.object(quickstart.LaneDialog, "exec", add):
            w.manual.click()
        self.assertEqual(w.current()["port"], 18082)
        self.assertEqual(w.record["path"], str(self.exe.resolve()))
        w.submit(False)
        self.verify.assert_called_once_with(18082)

    def test_preflight_and_no_silent_reassignment(self):
        w = quickstart.Wizard(self.window, self.exe)
        self.running.return_value = [SimpleNamespace(path=str(self.exe))]
        w.submit()
        self.assertIn("完全退出", w.message.text())
        self.running.return_value = []
        self.force.return_value["locked"] = True
        w.submit()
        self.assertIn("强制分流", w.message.text())
        self.force.return_value["locked"] = False
        apps.save([dict(w.record, port=18088)])
        w.submit()
        self.assertIn("已添加", w.message.text())
        self.assertEqual(apps.load()[0]["port"], 18088)
        self.verify.assert_not_called()
        self.launch.assert_not_called()

    def test_route_changed_and_verification_failure(self):
        w = quickstart.Wizard(self.window, self.exe)
        self.routes[0]["name"] = "changed"
        w.submit()
        self.verify.assert_not_called()
        self.routes[0]["name"] = "Test"
        self.verify.side_effect = lanes._Error("offline")
        w.submit()
        self.assertEqual(w.message.text(), "offline")
        self.assertFalse(apps.load())
        self.launch.assert_not_called()
        self.remove.assert_not_called()

    def test_failed_new_binding_removes_only_new_lane(self):
        subscriptions.add("Feed", text="trojan://sample-pass@demo.example.invalid:443#Test")
        w = quickstart.Wizard(self.window, self.exe)
        w.items.setCurrentRow(1)
        self.verify.side_effect = lanes._Error("offline")
        w.submit()
        self.assertFalse(apps.load())
        self.assertEqual(self.create.call_args.args[0]["name"], "Test 2")
        self.remove.assert_called_once_with(18082)
        self.assertEqual(len(subscriptions.catalog()), 1)
        self.launch.assert_not_called()

    def test_launch_failure_keeps_assignment_and_informs_user(self):
        self.launch.side_effect = lanes._Error("无法启动应用。")
        w = quickstart.Wizard(self.window, self.exe)
        w.submit()
        message, warning = self.window.notice.call_args.args
        self.assertTrue(warning)
        self.assertIn("已保存", message)
        self.assertEqual(apps.load()[0]["port"], 18080)

    def test_drag_path_filter_and_delayed_discovery(self):
        mime = QMimeData()
        event = Mock()
        event.mimeData.return_value = mime
        for url in ("https://example.invalid/x.exe", "file://example.invalid/demo/file.exe",
                    "file:///C:/demo.txt"):
            mime.setUrls([QUrl(url)])
            self.assertIsNone(quickstart.drop_path(event))
        mime.setUrls([QUrl.fromLocalFile(str(self.exe))])
        self.window.background = Mock()
        w = quickstart.Wizard(self.window)
        scan = self.window.background.call_args.args[1]
        self.window.background = self.run_job
        w.dropEvent(event)
        scan([dict(self.target, name="Delayed")], None)
        self.assertEqual(w.items.count(), 1)
        self.assertEqual(w.current()["port"], 18080)
        event.setDropAction.assert_called_once_with(Qt.DropAction.CopyAction)
        event.accept.assert_called_once()

    def test_exclude_insecure_and_offline(self):
        insecure = dict(id="f.n", name="One", kind="trojan", insecure=True)
        feed = dict(name="Feed", updated=1, nodes=[insecure])
        self.routes[0]["online"] = False
        self.assertFalse(list(quickbind.exits(dict(routes=self.routes, feeds=[feed]))))
        long = "示" * 24
        self.assertEqual(quickbind.unique_name(long, [dict(name=long)]), long[:22] + " 2")

    @staticmethod
    def feed(key, count=2):
        return dict(id=key, name="订阅 " + key, updated=1,
                    nodes=[dict(id=f"{key}.{i}", name="Test", kind="trojan", insecure=False)
                           for i in range(count)])

    def test_grid_navigation_filtering_and_back(self):
        w = self.strict_wizard()
        self.addCleanup(w.close)
        w.show()
        w.exit_page(dict(routes=self.routes, feeds=[self.feed("one", 8)]))
        self.qt.processEvents()
        rects = [w.items.visualItemRect(w.items.item(i)) for i in range(5)]
        self.assertEqual(len({r.top() for r in rects[:4]}), 1)
        self.assertEqual(len({r.left() for r in rects[:4]}), 4)
        self.assertGreater(rects[4].top(), rects[0].top())
        self.assertEqual(rects[4].left(), rects[0].left())
        self.assertLess(rects[3].right(), w.items.viewport().width())
        self.assertLessEqual(w.frameGeometry().width(), w.screen().availableGeometry().width())

        w.items.setCurrentRow(0)
        self.assertEqual(w.current()["port"], 18080)
        QTest.keyClick(w.items, Qt.Key.Key_Right)
        self.assertEqual(w.current()["node"], "one.0")
        QTest.keyClick(w.items, Qt.Key.Key_Down)
        self.assertEqual(w.current()["node"], "one.4")
        w.search.setText("trojan")
        self.assertEqual(w.current()["node"], "one.4")
        w.search.setText("HTTP")
        self.assertIsNone(w.current())
        self.assertFalse(w.ok.isEnabled())

        self.scan.return_value = [dict(self.target, name=name) for name in ("First", "Second")]
        w.back.click()
        self.qt.processEvents()
        self.assertIsNone(w.record)
        self.assertTrue(w.test_all.isHidden())
        self.assertGreater(w.items.visualItemRect(w.items.item(1)).top(),
                           w.items.visualItemRect(w.items.item(0)).top())
        self.create.assert_not_called()
        self.launch.assert_not_called()

    def test_routes_without_eligible_nodes_keep_list_layout(self):
        routes = self.routes + [dict(self.routes[0], port=18081, name="Other")]
        data = dict(routes=routes, feeds=[self.feed("one", 1)])
        w = self.strict_wizard()
        self.addCleanup(w.close)
        w.show()
        w.exit_page(data)
        data["feeds"][0]["nodes"][0]["insecure"] = True
        w.exit_page(data)
        self.qt.processEvents()
        self.assertTrue(w.test_all.isHidden())
        self.assertEqual(w.items.count(), 2)
        self.assertGreater(w.items.visualItemRect(w.items.item(1)).top(),
                           w.items.visualItemRect(w.items.item(0)).top())

    def test_source_and_search_clear_hidden_choices_without_fallback(self):
        data = dict(routes=self.routes, feeds=[self.feed("one"), self.feed("two")])
        w = self.strict_wizard()
        w.exit_page(data)
        self.assertIsNone(w.current())
        self.assertIn("已核验", w.items.item(0).text())
        self.assertIn("HTTP", w.items.item(0).toolTip())
        self.assertIn("待核验", w.items.item(1).text())
        w.items.setCurrentRow(0)
        w.source.setCurrentIndex(w.source.findData("one"))
        self.assertTrue(w.items.item(0).isHidden())
        self.assertIsNone(w.current())
        self.assertFalse(w.ok.isEnabled())
        w.items.setCurrentRow(2)
        self.assertEqual(w.current()["node"], "one.1")
        w.search.setText("trojan")
        self.assertEqual(w.current()["node"], "one.1")
        w.source.setCurrentIndex(w.source.findData("two"))
        self.assertIsNone(w.current())
        self.assertFalse(w.save.isEnabled())
        w.submit()
        self.verify.assert_not_called()
        w.search.setText("HTTP")
        self.assertFalse(w.no_results.isHidden())
        w.source.setCurrentIndex(0)
        self.assertTrue(w.no_results.isHidden())
        self.assertFalse(w.items.item(0).isHidden())
        self.assertIsNone(w.current())

    def test_duplicate_subscription_names_remain_distinct_at_confirmation(self):
        data = dict(routes=[], feeds=[dict(self.feed(k), name="Work") for k in ("one", "two")])
        w = self.strict_wizard()
        w.exit_page(data)
        self.assertNotEqual(w.source.itemText(1), w.source.itemText(2))
        w.source.setCurrentIndex(2)
        w.search.setText("test trojan")
        w.items.setCurrentRow(2)
        self.assertEqual(w.current()["node"], "two.0")
        self.assertIn("来源 2", w.summary.text())

    def test_new_source_with_multiple_or_unusable_nodes_never_picks_an_old_route(self):
        fresh = self.feed("fresh")
        data = dict(routes=self.routes, feeds=[self.feed("old"), fresh])
        w = self.strict_wizard()
        w.exit_page(data, {"fresh"})
        self.assertEqual(w.source.currentData(), "fresh")
        self.assertTrue(w.items.item(0).isHidden())
        self.assertIsNone(w.current())
        self.assertEqual(w.matches, 2)
        for node in fresh["nodes"]:
            node["insecure"] = True
        w.exit_page(data, {"fresh"})
        self.assertEqual(w.matches, 0)
        self.assertFalse(w.ok.isEnabled())
        self.assertIn("暂无可选出口", w.message.text())
        w.submit()
        self.verify.assert_not_called()
        self.launch.assert_not_called()
        self.create.assert_not_called()
        w.back.click()
        self.assertTrue(w.source.isHidden())
        self.assertFalse(w.items.item(0).isHidden())

    def test_filtered_node_revalidated_after_subscription_change(self):
        data = dict(routes=self.routes, feeds=[self.feed("old"), self.feed("added", 1)])
        w = self.strict_wizard()
        w.exit_page(data, {"added"})
        self.assertEqual(w.current(), list(quickbind.exits(data))[-1])
        data["feeds"][-1]["updated"] += 1
        with patch.object(quickbind, "choices", return_value=data):
            w.submit()
        self.assertIn("代理已更改", w.message.text())
        self.create.assert_not_called()
        self.change.assert_not_called()


if __name__ == "__main__":
    unittest.main()
