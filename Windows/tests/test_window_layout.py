"""Exercise the minimum-size window offscreen with synthetic state."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

os.environ["QT_QPA_PLATFORM"] = "offscreen"
HOME = tempfile.TemporaryDirectory(prefix="routebar-layout-")
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication, QComboBox, QPushButton
from routebar_win import glass, ui


class WindowLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_desktop_icon(self):
        icon = QIcon(str(ui.icon_path()))
        sizes = {s.width() for s in icon.availableSizes() if s.width() == s.height()}
        self.assertTrue({16, 20, 24, 32, 40, 48, 64, 128, 256}.issubset(sizes))
        for color in (None, ui.LIGHT["good"], ui.LIGHT["bad"]):
            self.assertFalse(ui.tint(icon, color).pixmap(16, 16).isNull())

    def test_glass_and_opaque_fallback(self):
        self.addCleanup(self.app.setStyleSheet, self.app.styleSheet())
        self.enterContext(patch.object(ui, "transparency_enabled", return_value=True))
        window = ui.Window(QIcon())
        window.timer.stop()
        self.addCleanup(window.deleteLater)
        window.data = dict(routes=[], feeds=[], apps=[], issue="", agent=False, engine=True,
                           globalProxy=dict(enabled=False, owned=False))
        window.render()
        window.show()
        self.addCleanup(window.hide)
        for dark, colors in ((False, ui.LIGHT), (True, ui.DARK)):
            with self.subTest(dark=dark):
                self.app.setStyleSheet(ui.stylesheet(colors))
                self.app.processEvents()
                image, blur = glass._artwork(dark)
                self.assertFalse(image.isNull() or blur.isNull())
                self.assertLess(blur.width(), image.width())
                window.glass_enabled = True
                frosted = window.grab().toImage()
                window.glass_enabled = False
                with patch.object(glass, "_artwork", side_effect=AssertionError("Unexpected glass draw")):
                    opaque = window.grab().toImage()
                self.assertNotEqual(frosted, opaque)
                self.assertEqual(window.area.horizontalScrollBar().maximum(), 0)

    def test_accessibility_preferences(self):
        with patch.object(glass.QApplication, "styleHints") as hints:
            preferences = hints.return_value.accessibility.return_value
            preferences.contrastPreference.return_value = Qt.ContrastPreference.HighContrast
            preferences.motionPreference.return_value = Qt.MotionPreference.ReducedMotion
            self.assertFalse(glass.transparency_enabled())
            self.assertFalse(glass.motion_enabled())

    def test_compact_navigation(self):
        self.addCleanup(self.app.setStyleSheet, self.app.styleSheet())
        self.enterContext(patch.object(ui.sysproxy, "startup", return_value=None))
        for scheme, colors in ((Qt.ColorScheme.Light, ui.LIGHT), (Qt.ColorScheme.Dark, ui.DARK)):
            with self.subTest(scheme=scheme), patch.object(self.app.styleHints(), "colorScheme", return_value=scheme):
                self.app.setStyleSheet(ui.stylesheet(colors))
                window = ui.Window(QIcon())
                window.timer.stop()
                try:
                    self.check_pages(window)
                finally:
                    window.hide()
                    window.deleteLater()

    def check_pages(self, window):
        window.resize(820, 500)
        window.data = dict(routes=[], apps=[], feeds=[], issue="", agent=False, engine=True,
                           globalProxy=dict(enabled=False, owned=False, port=0, note=""))
        window.render()
        window.show()
        self.app.processEvents()
        self.assertEqual(window.area.horizontalScrollBar().maximum(), 0)
        window.go_to("全局代理")
        selector = window.area.widget().findChild(QComboBox)
        self.assertFalse(selector.isEnabled())
        self.assertTrue(selector.placeholderText())
        # Returning to Settings reopens the last section that the user visited.
        window.go_to("保护状态")
        window.go_to("我的应用")

        window.data.update(agent=True, routes=[dict(name="W" * 24, port=18080, checked=0, online=True,
                                                    ip="203.0.113.42", chain="Tokyo")],
                           apps=[dict(id="demo", name="DesktopApplicationWithALongUnbrokenName.exe",
                                      path="C:/Demo/" + "x" * 96 + ".exe", port=18080, running=False, warning="",
                                      forced=True, direct=0, proxied=0)])
        window.render()
        for row, sections in enumerate(ui.SECTIONS):
            window.nav.setCurrentRow(row)
            for index, page in enumerate(sections):
                with self.subTest(page=page):
                    if index:
                        window.area.widget().findChildren(QPushButton, "tab")[index].click()
                    self.app.processEvents()
                    self.assertEqual(window._shown_page, page)
                    self.assertEqual(window.nav.selectedItems(), [window.nav.item(row)])
                    self.assertEqual(window.area.horizontalScrollBar().maximum(), 0)
                    if page == "全局代理":
                        selector = window.area.widget().findChild(QComboBox)
                        self.assertTrue(selector.isEnabled())
                        self.assertEqual(selector.currentData(), 18080)
                    if len(sections) > 1:
                        tabs = window.area.widget().findChildren(QPushButton, "tab")
                        self.assertEqual(len(tabs), len(sections))
                        self.assertEqual([i for i, tab in enumerate(tabs) if tab.isChecked()], [index])
