"""Offscreen four-column node library checks. Use synthetic entries and fake delays."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QWidget
from routebar_win import compat, node_library, node_probe, ui


class NodeGrid(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(compat, "DATA", Path(home)))
        self.probe = self.enterContext(patch.object(node_probe, "measure"))
        self.probe.side_effect = lambda ids, report, stop: report(ids[0], 37)
        win = QWidget()
        self.addCleanup(win.deleteLater)
        win.busy = False
        win.background = lambda work, finish: finish(work(), None)
        nodes = [dict(id=f"n{i}", name=("东京" if i % 5 == 1 else "大阪") + f" {i}",
                      kind="trojan", insecure=False, relayEligible=True) for i in range(25)]
        feeds = [dict(id="feed", name="示例", updated=7, refreshable=False, nodes=nodes)]
        win.data = dict(feeds=feeds, routes=[])
        self.view = node_library.NodeLibrary(win, feeds, node_library.BrowseState())
        self.addCleanup(self.view.deleteLater)
        self.addCleanup(self.view.close)
        self.items = self.view.items
        self.view.resize(740, self.view.sizeHint().height())
        self.view.show()

    def check_grid(self, rows):
        QTest.qWait(25)  # allow the scrollbar and delayed QListView layout to settle
        items = self.items
        viewport = items.viewport()
        rects = [items.visualItemRect(items.item(i)) for i in rows]
        first = rects[:4]
        self.assertEqual(len({r.top() for r in first}), 1)
        self.assertTrue(all(viewport.rect().contains(r) for r in first))
        self.assertTrue(all(a.right() < b.left() for a, b in zip(first, first[1:])))
        self.assertGreater(first[-1].right(), viewport.width() - 24)
        self.assertGreater(rects[4].top(), first[0].bottom())
        self.assertEqual(rects[4].left(), first[0].left())
        self.assertFalse(items.horizontalScrollBar().isVisible())
        return first[-1]

    def test_four_columns_after_resize_with_scrollbar(self):
        for theme, width in ((ui.LIGHT, 654), (ui.DARK, 1017), (ui.LIGHT, 729)):
            with self.subTest(width=width):
                self.view.setStyleSheet(ui.stylesheet(theme))
                self.view.resize(width, self.view.height())
                self.check_grid(range(5))
                self.assertTrue(self.items.verticalScrollBar().isVisible())

    def test_packed_filter_fourth_button_and_keyboard(self):
        self.view.search.setText("东京")
        self.assertEqual(self.view.visible_count, 5)
        self.items.setCurrentRow(1)
        self.check_grid([1, 6, 11, 16, 21])
        self.view.setStyleSheet(ui.stylesheet(ui.DARK))
        fourth = self.check_grid([1, 6, 11, 16, 21])
        self.assertFalse(self.items.verticalScrollBar().isVisible())
        button = self.items.itemDelegate().button_rect(fourth)
        self.assertTrue(fourth.contains(button))
        QTest.mouseClick(self.items.viewport(), Qt.LeftButton, pos=button.center())
        self.assertEqual(self.probe.call_args.args[0], ["n16"])
        self.assertEqual(self.items.currentRow(), 1)
        QTest.keyClick(self.items, Qt.Key_T, Qt.ControlModifier)
        self.assertEqual(self.probe.call_args.args[0], ["n1"])
        self.view.search.clear()
        self.check_grid(range(5))


if __name__ == "__main__":
    unittest.main()
