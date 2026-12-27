"""Offscreen lane selection with synthetic, display-only subscription records."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"
HOME = tempfile.TemporaryDirectory()
os.environ.setdefault("ROUTEBAR_HOME", HOME.name)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import QRect, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QListView, QWidget
from routebar_win import node_picker
from routebar_win.lane_ui import LaneDialog
from routebar_win.route_picker import _popup_rect
from routebar_win.ui import DARK, LIGHT, stylesheet


def node(key, name="东京", *, insecure=False, eligible=True):
    return dict(id=key, name=name, kind="trojan", insecure=insecure, relayEligible=eligible)


class RouteSelection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.window = QWidget()
        self.feeds = [dict(name="Alpha", nodes=[node("A"), node("B", "HK", insecure=True)]),
                      dict(name="Beta", nodes=[node("C"), node("D"), node("E", "Osaka", eligible=False)])]
        self.window.data = dict(feeds=self.feeds, routes=[])
        self.addCleanup(self.window.deleteLater)

    def dialog(self, key=None):
        dialog = LaneDialog(self.window, initial_node=key)
        self.addCleanup(dialog.close)
        dialog.show()
        self.app.processEvents()
        return dialog

    def open(self, picker):
        QTest.mouseClick(picker, Qt.LeftButton)
        self.app.processEvents()
        self.assertTrue(picker.popup.isVisible())
        self.assertTrue(picker.popup.search.hasFocus())
        return picker.popup

    def test_preselect_exact_identity_and_duplicate_names(self):
        dialog = self.dialog("D")
        self.assertEqual(dialog.request()[1]["spec"]["exitNodeID"], "D")
        self.assertIn("#4", dialog.preview.text())
        self.assertNotIn("东京", dialog.preview.text())
        self.assertIn("Beta", dialog.exit_node.currentText())
        self.assertNotEqual(dialog.exit_node.itemText(1), dialog.exit_node.itemText(2))
        self.feeds[0]["name"] = "Beta"
        other = self.dialog()
        popup = self.open(other.exit_node)
        self.assertEqual(popup.source.count(), 3)
        popup.source.setCurrentIndex(2)
        self.assertEqual(popup.matches.rowCount(), 3)

    def test_invalid_preselection_never_falls_back(self):
        for key in ("missing", "B", "", "a"):
            dialog = self.dialog(key)
            self.assertIsNone(dialog.exit_node.currentData())
            self.assertIn("重新选择", dialog.message.text())
            self.assertIsNone(dialog.request())
            dialog.exit_node.setCurrentIndex(1)
            self.assertEqual(dialog.request()[1]["spec"]["exitNodeID"], "C")
            self.assertFalse(dialog.message.text())
            dialog.close()
        self.feeds[1]["nodes"].append(node("A"))
        self.assertIsNone(self.dialog("A").request())
        self.feeds.clear()
        self.assertEqual(self.dialog().mode.currentData(), "manual")
        self.assertIsNone(self.dialog("A").request())

    def test_source_filter_and_keyboard_commit_by_id(self):
        dialog = self.dialog()
        box = dialog.exit_node
        popup = self.open(box)
        popup.source.setCurrentIndex(2)
        popup.search.setText("tRoJaN 东京")
        self.assertEqual(popup.matches.rowCount(), 2)
        self.assertEqual(box.currentData(), "A")
        QTest.keyClick(popup.search, Qt.Key_Down)
        QTest.keyClick(popup.search, Qt.Key_Return)
        self.assertFalse(popup.isVisible())
        self.assertEqual(box.currentData(), "D")
        self.assertEqual(dialog.request()[1]["spec"]["exitNodeID"], "D")
        self.assertFalse(dialog.busy)
        popup = self.open(box)
        self.assertEqual((popup.search.text(), popup.source.currentIndex()), ("", 0))
        self.assertEqual(popup.results.currentIndex().data(Qt.UserRole), "D")
        popup.search.setText("[.*]")
        self.assertEqual(popup.matches.rowCount(), 0)
        QTest.keyClick(popup.search, Qt.Key_Return)
        self.assertTrue(popup.isVisible())
        QTest.keyClick(popup.search, Qt.Key_Escape)
        self.assertEqual(box.currentData(), "D")
        self.assertTrue(dialog.isVisible())

    def test_shortcut_search_mouse_choice_in_both_themes(self):
        self.addCleanup(self.app.setStyleSheet, self.app.styleSheet())
        for colors in (LIGHT, DARK):
            self.app.setStyleSheet(stylesheet(colors))
            dialog = self.dialog()
            box = dialog.exit_node
            QTest.keyClick(box, Qt.Key_F, Qt.ControlModifier)
            self.app.processEvents()
            popup = box.popup
            self.assertTrue(popup.search.hasFocus())
            self.assertEqual(popup.palette().window().color(), box.palette().window().color())
            QTest.keyClicks(popup.search, "osaka")
            self.assertEqual(popup.matches.rowCount(), 1)
            target = popup.results.visualRect(popup.results.currentIndex()).center()
            QTest.mouseClick(popup.results.viewport(), Qt.LeftButton, pos=target)
            self.assertEqual(box.currentData(), "E")
            self.assertFalse(popup.isVisible())
            dialog.close()

    def test_role_eligibility_distinct_nodes_and_stale_catalog(self):
        dialog = self.dialog("D")
        dialog.relay.setCurrentIndex(dialog.relay.findData("node"))
        backup = dialog.backup[0]
        self.assertEqual(dialog.exit_node.findData("B"), -1)
        self.assertEqual(backup.findData("B"), -1)
        self.assertEqual(backup.findData("E"), -1)
        self.assertGreaterEqual(dialog.relay_node.findData("B"), 0)
        dialog.relay_node.setCurrentIndex(dialog.relay_node.findData("B"))
        dialog.backup_toggle.click()
        self.app.processEvents()
        popup = self.open(backup)
        popup.search.setText("alpha")
        QTest.keyClick(popup.search, Qt.Key_Return)
        self.assertEqual(dialog.request()[1]["spec"]["backupNodeIDs"], ["A"])
        for conflict in ("A", "D"):
            dialog.backup[1].setCurrentIndex(dialog.backup[1].findData(conflict))
            self.assertIsNone(dialog.request())
            self.assertIn("不同", dialog.message.text())
        dialog.backup[1].setCurrentIndex(0)
        self.feeds[0]["nodes"][0]["relayEligible"] = False
        self.assertIsNone(dialog.request())
        backup.setCurrentIndex(0)
        self.feeds[1]["nodes"][1]["insecure"] = True
        self.assertIsNone(dialog.request())

    def test_imported_relays_are_visible_without_changing_the_default_route(self):
        dialog = self.dialog()
        picker = dialog.relay_node
        self.assertEqual(dialog.relay.currentData(), "node")
        self.assertTrue(picker.items.isVisible())
        self.assertFalse(dialog.rhost.isVisible())
        self.assertIsNone(picker.currentData())
        self.assertEqual(dialog.request()[1]["spec"], dict(name="", exitNodeID="A"))
        self.assertNotIn("中转", dialog.preview.text())
        rects = [picker.items.visualItemRect(picker.items.item(i)) for i in range(5)]
        self.assertEqual(len({r.x() for r in rects[:4]}), 4)
        self.assertEqual(len({r.y() for r in rects[:4]}), 1)
        self.assertGreater(rects[4].top(), rects[0].bottom())
        picker.setCurrentIndex(picker.findData("A"))
        self.assertFalse(dialog.ok.isEnabled())
        self.assertIsNone(dialog.request())
        self.assertIn("不同", dialog.message.text())
        picker.clear.click()
        self.assertTrue(dialog.ok.isEnabled())
        self.assertNotIn("relay", dialog.request()[1]["spec"])

    def test_single_relay_search_return_selects_but_does_not_create(self):
        self.window.data["feeds"] = [dict(name="Solo", nodes=[node("Only")])]
        dialog = self.dialog()
        picker = dialog.relay_node
        self.assertFalse(picker.source.isVisible())
        self.assertIsNone(picker.currentData())
        self.assertEqual(dialog.request()[1]["spec"], dict(name="", exitNodeID="Only"))
        dialog.mode.setCurrentIndex(dialog.mode.findData("manual"))
        with patch.object(self.window, "background", create=True) as work:
            for query, selected in (("no match", None), ("东京", "Only")):
                picker.search.setText(query)
                QTest.keyClick(picker.search, Qt.Key_Return)
                self.assertEqual(picker.currentData(), selected)
            work.assert_not_called()
        self.assertEqual(dialog.request()[1]["spec"]["nodeID"], "Only")
        dialog.relay.setCurrentIndex(dialog.relay.findData("none"))
        self.assertFalse(picker.isVisible())
        self.assertNotIn("nodeID", dialog.request()[1]["spec"])

    def test_exit_marker_tracks_the_exit_without_editing_search_or_relay(self):
        dialog = self.dialog("A")
        picker = dialog.relay_node
        first = picker.items.item(picker.findData("A"))
        other = picker.items.item(picker.findData("C"))
        self.assertIn("当前出口", first.data(node_picker.ROW_ROLE)[1])
        self.assertNotIn("当前出口", first.text())
        picker.setCurrentIndex(picker.findData("D"))
        dialog.exit_node.setCurrentIndex(dialog.exit_node.findData("C"))
        self.assertNotIn("当前出口", first.data(node_picker.ROW_ROLE)[1])
        self.assertIn("当前出口", other.data(node_picker.ROW_ROLE)[1])
        dialog.mode.setCurrentIndex(dialog.mode.findData("manual"))
        self.assertNotIn("当前出口", other.data(node_picker.ROW_ROLE)[1])
        self.assertEqual(picker.currentData(), "D")

    def test_inline_relay_search_source_latency_and_selection_are_independent(self):
        dialog = self.dialog("A")
        picker = dialog.relay_node
        items = picker.items
        picker.source.setCurrentIndex(picker.source.findText("Beta"))
        picker.search.setText("tRoJaN 东京")
        self.app.processEvents()
        self.assertEqual([i for i in range(items.count()) if not items.item(i).isHidden()],
                         [picker.findData("C"), picker.findData("D")])
        rect = items.visualItemRect(items.item(picker.findData("D")))
        with patch.object(dialog.metrics, "start") as start:
            pos = items.itemDelegate().button_rect(rect).center()
            QTest.mouseClick(items.viewport(), Qt.LeftButton, pos=pos)
            start.assert_called_once_with([dialog.metrics.targets["D"]])
            self.assertIsNone(picker.currentData())
            start.reset_mock()
            picker.test_all.click()
            start.assert_called_once()
            self.assertCountEqual(start.call_args.args[0], dialog.metrics.targets.values())
        QTest.mouseClick(items.viewport(), Qt.LeftButton, pos=rect.center())
        self.assertEqual(picker.currentData(), "D")
        picker.search.setText("no match")
        picker.source.setCurrentIndex(picker.source.findText("Alpha"))
        self.app.processEvents()
        self.assertEqual(picker.currentData(), "D")
        self.assertEqual(dialog.request()[1]["spec"], dict(name="", exitNodeID="A", relay="node",
                                                           nodeID="D", backupNodeIDs=[]))
        self.assertNotIn("东京", dialog.preview.text())
        picker.clear_selection()
        self.assertIsNone(picker.currentData())
        self.assertEqual(dialog.request()[1]["spec"], dict(name="", exitNodeID="A"))

    def test_relay_backups_and_physical_exit_reset(self):
        nic = dict(id="nic_0123456789abcdef", name="无线", available=True, reason="")
        self.window.data["adapters"] = [nic]
        dialog = self.dialog("D")
        picker = dialog.relay_node
        picker.setCurrentIndex(picker.findData("C"))
        self.assertFalse(any(box.isVisible() for box in dialog.backup))
        dialog.backup_toggle.click()
        self.assertTrue(all(box.isVisible() for box in dialog.backup))
        first = dialog.backup[0]
        first.setCurrentIndex(first.findData("A"))
        self.assertEqual(dialog.request()[1]["spec"]["backupNodeIDs"], ["A"])
        dialog.backup_toggle.click()
        self.assertFalse(any(box.isVisible() for box in dialog.backup))
        self.assertIsNone(first.currentData())
        self.assertEqual(dialog.request()[1]["spec"]["backupNodeIDs"], [])
        dialog.backup_toggle.click()
        first.setCurrentIndex(first.findData("A"))
        picker.clear_selection()
        self.assertEqual(dialog.request()[1]["spec"], dict(name="", exitNodeID="D"))
        picker.setCurrentIndex(picker.findData("C"))
        self.assertEqual(dialog.request()[1]["spec"]["backupNodeIDs"], [])
        dialog.mode.setCurrentIndex(dialog.mode.findData("physical"))
        self.assertFalse(picker.isVisible())
        self.assertIsNone(picker.currentData())
        self.assertEqual(dialog.request()[1]["spec"], dict(name="", adapterID=nic["id"]))
        dialog.mode.setCurrentIndex(dialog.mode.findData("node"))
        self.assertEqual(dialog.request()[1]["spec"], dict(name="", exitNodeID="D"))

    def test_no_unique_nodes_keeps_manual_relays_available(self):
        for feeds in ([], [dict(name="重复", nodes=[node("A"), node("A")])]):
            self.window.data["feeds"] = feeds
            dialog = self.dialog()
            self.assertEqual(dialog.relay.currentData(), "none")
            self.assertFalse(dialog.relay_node.isVisible())
            for kind in ("socks5", "http"):
                dialog.relay.setCurrentIndex(dialog.relay.findData(kind))
                self.assertTrue(dialog.rhost.isVisible())
                dialog.rhost.setText("relay.invalid")
                self.assertEqual(dialog.request()[1]["spec"]["relay"], kind)
            dialog.relay.setCurrentIndex(dialog.relay.findData("none"))
            self.assertFalse(dialog.rhost.isVisible())
            self.assertNotIn("relayHost", dialog.request()[1]["spec"])
            dialog.close()

    def test_wizard_uses_its_fresh_catalog_after_reattaching_to_main_window(self):
        main = QWidget()
        self.addCleanup(main.deleteLater)
        main.data = dict(feeds=[], routes=[])
        self.window.window_ = main
        dialog = self.dialog("A")
        dialog.window_ = main  # Wizard.add_source reattaches for background work.
        picker = dialog.relay_node
        picker.setCurrentIndex(picker.findData("D"))
        self.assertEqual(dialog.request()[1]["spec"]["nodeID"], "D")
        self.feeds[1]["nodes"][1]["id"] = "replacement"
        self.assertEqual(picker.currentData(), "D")
        self.assertIsNone(dialog.request())
        self.feeds[1]["nodes"][1]["id"] = "D"
        self.window.data = dict(feeds=self.feeds[:1], routes=[])
        self.assertIsNone(dialog.request())
        self.assertEqual(picker.currentData(), "D")

    def test_four_columns_scroll_and_navigate_partial_last_row(self):
        self.addCleanup(self.app.setStyleSheet, self.app.styleSheet())
        self.app.setStyleSheet(stylesheet(LIGHT))
        self.feeds[0]["nodes"] = [node(f"X{i}") for i in range(11)]
        box = self.dialog().exit_node
        popup = self.open(box)
        view = popup.results
        rects = [view.visualRect(popup.matches.index(i, 0)) for i in range(5)]
        self.assertEqual([r.y() for r in rects[:4]], [0] * 4)
        self.assertGreater(rects[3].x(), rects[2].x())
        self.assertEqual(rects[4].y(), node_picker.CELL_HEIGHT)
        self.assertLessEqual(view.viewport().height(), 3 * node_picker.CELL_HEIGHT)
        self.assertGreater(view.verticalScrollBar().maximum(), 0)
        for key, expected in [(Qt.Key_Right, 1), (Qt.Key_Down, 5), (Qt.Key_Left, 4),
                              (Qt.Key_Up, 0), (Qt.Key_Right, 1), (Qt.Key_Right, 2),
                              (Qt.Key_Down, 6), (Qt.Key_Down, 10), (Qt.Key_Down, 13)]:
            QTest.keyClick(popup.search, key)
            self.assertEqual(view.currentIndex().row(), expected)
        self.assertEqual(box.currentData(), "X0")
        QTest.keyClick(popup.search, Qt.Key_Return)
        self.assertEqual(box.currentData(), "E")
        popup = self.open(box)
        self.assertTrue(view.viewport().rect().contains(view.visualRect(view.currentIndex()).center()))
        popup.source.setCurrentIndex(1)
        popup.search.setText("东京")
        self.app.processEvents()
        target = view.visualRect(popup.matches.index(3, 0))
        self.assertEqual(target.y(), 0)
        QTest.mouseClick(view.viewport(), Qt.LeftButton, pos=target.center())
        self.assertEqual(box.currentData(), "X3")

    def test_popup_on_left_monitor_and_short_screen(self):
        left = QRect(-1360, 50, 1300, 720)
        anchor = QRect(-335, 672, 240, 32)
        popup = _popup_rect(anchor, left, 888, 448, 212)
        self.assertEqual(popup.width(), 888)
        self.assertTrue(left.contains(popup))
        self.assertLess(popup.bottom(), anchor.top())
        short = QRect(8, 20, 520, 400)
        anchor = QRect(23, 40, 260, 32)
        popup = _popup_rect(anchor, short, 888, 448, 212)
        self.assertEqual(popup.width(), short.width())
        self.assertTrue(short.contains(popup))
        self.assertGreater(popup.top(), anchor.bottom())

    def test_existing_exit_search_by_port(self):
        self.window.data["routes"] = [dict(name="固定", nodeExit=False, port=p) for p in (17900, 17902)]
        dialog = self.dialog()
        dialog.mode.setCurrentIndex(2)
        self.app.processEvents()
        QTest.keyClicks(dialog.saved, "17902")
        self.app.processEvents()
        popup = dialog.saved.popup
        self.assertFalse(popup.source.isVisible())
        self.assertEqual(popup.results.viewMode(), QListView.ViewMode.ListMode)
        QTest.keyClick(popup.search, Qt.Key_Return)
        self.assertEqual(dialog.request()[1]["spec"]["exitPort"], 17902)


if __name__ == "__main__":
    unittest.main()
