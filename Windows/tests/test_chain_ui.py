"""Exercise both wizard paths with an isolated fixed library, without network access."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory()
os.environ.update(QT_QPA_PLATFORM="offscreen", ROUTEBAR_HOME=HOME.name)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from PySide6.QtWidgets import QApplication, QLabel, QPushButton, QVBoxLayout, QWidget
from routebar_win import chain_ui, fixed_exits, lane_ui, ui


def feeds():
    return [dict(id="demo", name="演示", updated=9, nodes=[
        dict(id="demo." + str(i), name=name, kind="anytls", insecure=i == 8)
        for i, name in enumerate(["香港02", "东京", "英国", "首尔", "新加坡", "洛杉矶", "巴黎", "悉尼", "香港03"])
    ])]


class Wizard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])
        cls.qt.setStyle("Fusion")
        cls.qt.setStyleSheet(ui.stylesheet(ui.LIGHT))

    def setUp(self):
        self.probe = self.enterContext(patch.object(chain_ui.chain_probe, "probe", return_value=("1.1.1.1", 62)))
        self.measure = self.enterContext(patch.object(chain_ui.chain_probe, "measure"))
        self.create = self.enterContext(patch.object(chain_ui.chain_probe, "create",
                                                     return_value=dict(name="Home", port=18082)))
        self.confirm = self.enterContext(patch.object(chain_ui, "_confirm", return_value=True))
        self.remember = self.enterContext(patch.object(chain_ui.FixedExitEditor, "remember"))
        self.window = QWidget()
        self.window.data = dict(feeds=feeds())
        self.window.refresh = lambda: None
        self.window.background = lambda task, finish: finish(task(), None)
        self.addCleanup(self.window.deleteLater)

    def wizard(self, **kw):
        dlg = chain_ui.ChainDialog(self.window, **kw)
        dlg.show()
        self.addCleanup(dlg.hide)
        dlg.editor.raw.setText("http://edge.example:8080")
        self.qt.processEvents()
        return dlg

    def test_no_request_without_explicit_interaction_and_no_fallback(self):
        d = self.wizard(app_name="Chrome")
        d.ok.click()
        self.qt.processEvents()
        self.assertEqual(d.picker.items.count(), 8)
        rects = [d.picker.items.visualItemRect(d.picker.items.item(i)).y() for i in range(5)]
        self.assertTrue(all(i == rects[0] for i in rects[:4]))
        self.assertGreater(rects[4], rects[3])
        self.assertFalse(d.ok.isEnabled())
        self.assertNotIn("仅使用最终出口", d.picker.summary.text())
        d.submit()
        self.probe.assert_not_called()
        self.measure.assert_not_called()
        self.create.assert_not_called()
        d.picker.setCurrentIndex(0)
        self.confirm.return_value = False
        d.ok.click()
        self.probe.assert_called_once()
        self.assertEqual(self.probe.call_args.args[1], "demo.0")
        self.create.assert_not_called()
        self.remember.assert_not_called()
        self.confirm.return_value = True
        d.ok.click()
        self.assertEqual(d.route["port"], 18082)
        self.assertEqual(d.route["delay_ms"], 62)
        self.assertEqual(self.create.call_args.args[0]["ip"], "1.1.1.1")
        self.assertEqual(self.create.call_args.args[1], "demo.0")
        self.assertEqual(self.create.call_args.kwargs["updated"], 9)
        self.remember.assert_called_once_with("1.1.1.1")

    def test_latency_ranking_is_private_to_selected_exit(self):
        def measure(spec, keys, receive, stop, versions):
            self.assertEqual(spec["host"], "edge.example")
            for i, key in enumerate(keys):
                self.assertEqual(versions[key], 9)
                receive(key, None if i == 0 else 100 - i)
        self.measure.side_effect = measure
        d = self.wizard()
        d.ok.click()
        self.assertIn("链路延迟", d.note.text())
        self.assertIn("链路延迟", d.picker.items.itemDelegate().test_hint)
        self.assertIn("链路延迟", d.picker.items.accessibleDescription())
        d.picker.search.setText("东京")
        self.confirm.return_value = False
        d.picker.test_all.click()
        self.measure.assert_not_called()
        self.confirm.return_value = True
        d.picker.test_all.click()
        self.assertEqual(len(d.metrics.results), 8)
        self.assertEqual(d.picker.test_all.text(), "测试全部链路")
        self.assertIn("链路延迟", d.picker.test_all.toolTip())
        self.assertFalse(d.picker.currentData())
        self.assertEqual(d.metrics.best(), (93, "demo.7"))
        self.assertTrue(d.suggest.isVisible())
        d.suggest.click()
        self.assertEqual(d.picker.currentData(), "demo.7")
        self.assertTrue(d.ok.isEnabled())
        d.back.click()
        d.editor.raw.setText("socks5://different.example:1080")
        d.ok.click()
        self.assertEqual(d.metrics.results, {})
        self.assertIsNone(d.picker.currentData())

    def test_saved_route_shows_chain_delay_and_retests_only_selected_route(self):
        w = self.window
        w.busy = False
        w.head = Mock()
        w.run = Mock()
        w.timings = {18080: "62 ms"}
        w.data["routes"] = [dict(port=p, online=True, checked=0, name="Home", ip="192.0.*.*",
                                 chain="Tokyo → Home") for p in (18080, 18082)]
        lane_ui.LanesPage.lanes_page(w, QVBoxLayout(w))
        self.assertTrue(any("链路延迟 62 ms" in label.text() for label in w.findChildren(QLabel)))
        buttons = [b for b in w.findChildren(QPushButton) if b.text() == "测链路延迟"]
        self.assertEqual(len(buttons), 2)
        self.assertIn("中位数", buttons[0].toolTip())
        buttons[0].click()
        self.assertEqual(w.run.call_args.args[1], "latency")
        self.assertEqual(w.run.call_args.kwargs["port"], 18080)
        w.run.call_args.kwargs["then"]("38 ms")
        self.assertEqual(w.timings, {18080: "38 ms"})

    def test_explicit_ip_and_standalone_never_replace_pin(self):
        d = self.wizard(relay=False)
        d.editor.ip.setText("8.8.8.8")
        d.ok.click()
        self.probe.assert_not_called()
        self.assertEqual(self.create.call_args.args[0]["ip"], "8.8.8.8")
        self.assertIsNone(self.create.call_args.args[1])
        self.remember.assert_called_once_with("8.8.8.8")

    def test_import_at_empty_step(self):
        self.window.data["feeds"] = []
        d = self.wizard()
        d.ok.click()
        self.assertTrue(d.import_feed.isVisible())
        self.assertFalse(d.ok.isEnabled())
        with patch.object(chain_ui, "SubscriptionDialog") as sub, \
                patch.object(chain_ui.subscriptions, "catalog", return_value=feeds()):
            sub.return_value.exec.return_value = 1
            d.import_feed.click()
        self.assertEqual(d.picker.items.count(), 8)
        self.assertFalse(d.ok.isEnabled())

    def test_no_success_or_saved_pin_after_worker_error(self):
        d = self.wizard()
        d.ok.click()
        d.picker.setCurrentIndex(1)
        self.window.background = lambda task, finish: finish(None, "核验失败")
        d.ok.click()
        self.assertIn("失败", d.message.text())
        self.assertIsNone(d.route)
        self.assertTrue(d.isEnabled())
        self.assertFalse(d.busy)
        self.remember.assert_not_called()

    def test_close_waits_for_inflight_tests_and_creates_nothing(self):
        d = self.wizard()
        d.ok.click()
        pending = []
        self.window.background = lambda task, finish: pending.append((task, finish))
        d.picker.test_all.click()
        token = d.metrics.cancelled
        self.assertTrue(d.metrics.running)
        d.reject()
        self.assertTrue(token.is_set())
        self.assertTrue(d.isVisible())
        work, finish = pending.pop()
        finish(work(), None)
        self.qt.processEvents()
        self.assertFalse(d.metrics.running)
        self.assertFalse(d.isVisible())
        self.create.assert_not_called()

    def test_existing_selection_is_preserved(self):
        spec = dict(host="example.test", kind="http", user="", password="", ip="1.1.1.1", port=9090)
        key = fixed_exits.save(spec, "Home")
        d = self.wizard(exit_id=key)
        d.ok.click()
        d.picker.setCurrentIndex(0)
        d.ok.click()
        self.assertEqual(self.create.call_args.args[0], spec)
        self.assertEqual(self.create.call_args.kwargs["title"], "Home")
        self.probe.assert_not_called()


if __name__ == "__main__":
    unittest.main()
