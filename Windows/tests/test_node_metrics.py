"""Exercise node views with display-only samples and an isolated local data folder."""
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QWidget
from routebar_win import compat, node_library, node_metrics, node_picker, node_places, quickstart, ui


def feed(sid, title, insecure=False):
    return dict(id=sid, name="订阅", updated=10, refreshable=False,
                nodes=[dict(name=title, kind="trojan", id=sid + ".n",
                            insecure=insecure, relayEligible=False)])


class NodeViews(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(compat, "DATA", Path(home)))
        win = self.win = QWidget()
        self.addCleanup(win.deleteLater)
        win.busy = False
        win.data = dict(feeds=[feed("a", "🇯🇵 Tokyo 01"), feed("b", "东京 01"),
                               feed("c", "Private", True)], routes=[])
        win.background = lambda fn, done: done(fn(), None)
        win.notice = Mock()
        self.probe = self.enterContext(patch.object(node_metrics.node_probe, "measure"))
        self.probe.side_effect = lambda keys, callback, cancel: [callback(k, 42) for k in keys]
        self.view = v = node_library.NodeLibrary(win, win.data["feeds"], node_library.BrowseState())
        self.addCleanup(v.close)
        self.addCleanup(v.deleteLater)
        v.resize(730, v.sizeHint().height())
        v.show()
        self.app.processEvents()
        self.metrics = v.metrics

    def click_row_button(self, items, row):
        rect = items.visualRect(items.model().index(row, 0))
        pos = items.itemDelegate().button_rect(rect).center()
        QTest.mouseClick(items.viewport(), Qt.LeftButton, pos=pos)
        self.app.processEvents()

    def test_row_test_does_not_select_or_activate(self):
        v = self.view
        self.assertIn("统一延迟", v.items.itemDelegate().test_hint)
        v.items.setCurrentRow(0)
        v.search.setText("日本 东京 JP")
        self.assertEqual(v.visible_count, 2)
        self.assertEqual(v.items.item(0).data(node_picker.NODE_ROLE)[0], "JP")
        self.assertNotIn("🇯🇵", v.items.item(0).text())
        self.click_row_button(v.items, 1)
        self.assertEqual(self.probe.call_args.args[0], ["b.n"])
        self.assertEqual(v.items.currentRow(), 0)
        self.assertEqual(self.metrics.reading(("b.n", 10))[0], "42 ms")
        QTest.keyClick(v.items, Qt.Key_T, Qt.ControlModifier)
        self.assertEqual(self.probe.call_args.args[0], ["a.n"])
        v.search.clear()
        self.click_row_button(v.items, 2)
        self.assertEqual(self.probe.call_args.args[0], ["c.n"])
        v.items.setCurrentRow(2)
        self.assertFalse(v.create.isEnabled())

    def test_non_204_sample_is_marked_until_retested(self):
        key = ("a.n", 10)
        result = node_metrics.node_probe.UnexpectedResponse(145)
        self.probe.side_effect = lambda keys, receive, stop: receive(keys[0], result)
        self.metrics.start([key])
        self.assertEqual(self.metrics.reading(key), ("! 145 ms", "bad"))
        self.assertIn("204", self.metrics.warning(key))
        self.probe.side_effect = lambda keys, receive, stop: receive(keys[0], 70)
        self.metrics.start([key])
        self.assertEqual(self.metrics.reading(key), ("70 ms", "good"))
        self.assertFalse(self.metrics.warning(key))

    def test_every_node_despite_filter_and_freshness(self):
        v = self.view
        self.assertIn("统一延迟", v.test_all.toolTip())
        v.search.setText("Private")
        self.assertEqual(v.visible_count, 1)
        v.test_all.click()
        self.assertEqual(self.probe.call_args.args[0], ["a.n", "b.n", "c.n"])
        self.assertEqual(len(self.metrics.results), 3)
        feeds = self.win.data["feeds"]
        feeds[0]["updated"] = 11
        self.metrics.sync(feeds[:2])
        self.assertEqual(self.metrics.results, {("b.n", 10): 42})
        self.metrics.start([("a.n", 10)])
        self.assertEqual(self.probe.call_count, 1)

    def test_progress_stop_and_late_results(self):
        job = self.win.background = Mock()
        v = self.view
        v.test_all.click()
        work, finish = job.call_args.args
        self.click_row_button(v.items, 0)
        job.assert_called_once()
        token = self.metrics.cancelled
        self.metrics._record(token, "a.n", 19)
        self.assertIn("1/3", v.test_all.text())
        v.test_all.click()
        self.assertTrue(token.is_set())
        self.metrics._record(token, "b.n", 70)
        finish(None, None)
        self.assertEqual(self.metrics.results, {("a.n", 10): 19})
        v.test_all.click()
        self.metrics._record(token, "a.n", 99)
        self.assertEqual(len(self.metrics.pending), 3)
        self.metrics.sync([])
        self.assertTrue(self.metrics.cancelled.is_set())
        job.call_args.args[1](None, None)
        self.assertFalse(self.metrics.results)

    def test_background_delivery_and_failure(self):
        self.win.pending = set()
        self.win.background = ui.Window.background.__get__(self.win)
        threads = []

        def run(keys, report, cancelled):
            threads.append(threading.current_thread())
            report(keys[0], 30)
            report(keys[1], None)
            raise OSError("private detail")

        self.probe.side_effect = run
        self.view.test_all.click()
        deadline = time.monotonic() + 5
        while self.metrics.running and time.monotonic() < deadline:
            QTest.qWait(10)
        self.assertFalse(self.metrics.running)
        self.assertNotEqual(threads, [threading.current_thread()])
        self.assertEqual(self.metrics.results, {("a.n", 10): 30, ("b.n", 10): None, ("c.n", 10): None})
        self.assertEqual(self.metrics.reading(("b.n", 10)), ("失败", "bad"))
        self.win.notice.assert_not_called()

    def test_wizard_and_popup_share_results_keep_current_choice(self):
        self.metrics.start([("b.n", 10)])
        wizard = quickstart.Wizard(self.win)
        self.addCleanup(wizard.close)
        wizard.record = dict(name="Sample", forced=True)
        wizard.exit_page(self.win.data)
        wizard.show()
        self.app.processEvents()
        self.assertIs(wizard.metrics, self.metrics)
        self.assertEqual(len(wizard.test_all.keys), 2)
        wizard.items.setCurrentRow(0)
        self.click_row_button(wizard.items, 1)
        self.assertEqual(wizard.current()["node"], "a.n")
        dialog = ui.LaneDialog(wizard, initial_node="a.n")
        self.addCleanup(dialog.close)
        self.assertIs(dialog.metrics, self.metrics)
        dialog.show()
        self.app.processEvents()  # Finish the first layout before opening a separate popup.
        dialog.exit_node.showPopup()
        popup = dialog.exit_node.popup
        self.app.processEvents()
        popup.search.setText("日本")
        self.assertEqual(popup.matches.rowCount(), 2)
        self.assertTrue(popup.isVisible())
        self.click_row_button(popup.results, 1)
        self.assertTrue(popup.isVisible())
        self.assertEqual(dialog.exit_node.currentData(), "a.n")
        self.assertEqual(self.probe.call_args.args[0], ["b.n"])
        self.assertEqual(self.probe.call_count, 3)
        popup.test_all.click()
        self.assertEqual(self.probe.call_args.args[0], ["a.n", "b.n"])
        dialog.exit_node.hidePopup()

    def test_manual_location_is_local_encrypted_and_resettable(self):
        v = self.view
        item = v.items.item(2)
        self.assertIn("未知国家", item.text())
        self.assertEqual(item.data(node_picker.NODE_ROLE)[0], "")
        v.items.setCurrentRow(2)
        node = v.entries[2][1]
        dialog = node_places.LocationDialog(v, self.metrics.places, node)
        dialog.country.setEditText("ca")
        dialog.city.setText("多伦多")
        dialog.submit()
        self.assertTrue(dialog.result())
        places = node_places.Places()
        self.assertNotIn("多伦多".encode(), places.path.read_bytes())
        self.assertEqual(places.get("c.n", "Private"), node_places.Location("加拿大", "多伦多", "CA"))
        self.assertEqual(places.get("a.n", "东京").code, "JP")
        v._fill_row(item, node, "Test")
        v.search.setText("加拿大 多伦多")
        self.assertEqual(v.visible_count, 1)
        self.assertFalse(v.create.isEnabled())
        places.save("c.n", "", "")
        self.assertEqual(node_places.Places().get("c.n", "Private").code, "")


if __name__ == "__main__":
    unittest.main()
