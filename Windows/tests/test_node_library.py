"""Offline node catalog and selection tests, with synthetic public metadata only."""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtWidgets import QApplication, QWidget
from routebar_win import node_library as lib


def feed(i, name="旅行", unsafe=False):
    return dict(id=str(i), name=name, updated=1, refreshable=False, nodes=[
        dict(id=f"{i}.node", name="东京", kind="ss" if unsafe else "trojan", insecure=unsafe, relayEligible=False)])


class NodeCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def setUp(self):
        self.window = QWidget()
        self.window.notice = Mock()
        self.window.busy = False
        self.window.data = dict(feeds=[feed(1), feed(2), feed(3, "日常", True)], routes=[])
        self.addCleanup(self.window.deleteLater)
        self.state = lib.BrowseState()
        self.view = self.mount()
        self.dialog = self.enterContext(patch.object(lib, "LaneDialog"))

    def mount(self):
        view = lib.NodeLibrary(self.window, self.window.data["feeds"], self.state)
        self.addCleanup(view.deleteLater)
        return view

    def test_search_and_hidden_selection(self):
        v = self.view
        self.assertIn("3 个节点，2 个可作出口", v.summary.text())
        v.items.setCurrentRow(0)
        v.search.setText("troJan")
        self.assertTrue(v.create.isEnabled())
        self.assertTrue(v.items.item(2).isHidden())
        v.search.setText("日常")
        self.assertFalse(v.create.isEnabled())
        self.assertIsNone(v._current())
        v.search.setText("missing")
        self.assertFalse(v.empty.isHidden())
        v._create()
        self.dialog.assert_not_called()

    def test_duplicate_names_and_exact_exit(self):
        v = self.view
        self.assertNotEqual(v.source.itemText(1), v.source.itemText(2))
        v.source.setCurrentIndex(2)
        self.assertTrue(v.items.item(0).isHidden())
        self.assertFalse(v.items.item(1).isHidden())
        v.items.setCurrentRow(1)
        v.create.click()
        self.dialog.assert_called_once_with(self.window, initial_node="2.node")
        self.dialog.return_value.name.setText.assert_called_once_with("东京")
        self.dialog.return_value.exec.assert_called_once()

    def test_preserve_exact_row_and_reject_changed_feed(self):
        self.view.items.setCurrentRow(1)
        self.view.search.setText("东京")
        mounted = self.mount()
        self.assertTrue(mounted.create.isEnabled())
        self.assertEqual(mounted.search.text(), "东京")
        self.window.data["feeds"][1] = dict(feed(2), updated=2)
        mounted.create.click()
        self.window.notice.assert_called_once()
        self.dialog.assert_not_called()
        self.assertFalse(self.mount().create.isEnabled())

    def test_unrelated_query_cannot_restore_previous_selection(self):
        v = self.view
        v.items.setCurrentRow(0)
        v.search.setText("东京 trojan")
        self.assertEqual(v.visible_count, 2)
        self.assertTrue(v.create.isEnabled())
        v.source.setCurrentIndex(2)
        v.source.setCurrentIndex(0)
        self.assertFalse(v.create.isEnabled())
        self.assertIsNone(v._current())

    def test_insecure_exit_and_busy_never_open_dialog(self):
        v = self.view
        v.items.setCurrentRow(2)
        self.assertIn("证书", v.hint.text())
        self.assertFalse(v.create.isEnabled())
        v._create()
        v.items.setCurrentRow(1)
        self.window.busy = True
        v._create()
        self.dialog.assert_not_called()


if __name__ == "__main__":
    unittest.main()
