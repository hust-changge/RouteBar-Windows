"""The node flags must render without network access or Unicode flag fonts."""
import os
from pathlib import Path
import sys
import unittest

os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import QSize
from PySide6.QtWidgets import QApplication
from routebar_win.node_flags import _sheet, flag_pixmap


class NodeFlags(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_complete_local_sheet(self):
        image, positions = _sheet()
        self.assertEqual(image.size(), QSize(16 * 96, 16 * 64))
        self.assertEqual(len(positions), 254)
        self.assertTrue({"US", "JP", "HK", "TW", "MO", "CN", "DE", "GB", "SG", "KR"} <= positions.keys())
        for code in positions:
            tile = flag_pixmap(code, 30).toImage()
            self.assertGreater(tile.pixelColor(9, 10).alpha(), 240, code)

    def test_french_tricolor_is_ordered_and_has_rounded_corners(self):
        tile = flag_pixmap("FR", 30).toImage()
        self.assertLess(tile.pixelColor(0, 0).alpha(), 5)
        self.assertGreater(tile.pixelColor(5, 10).blue(), tile.pixelColor(5, 10).red())
        self.assertEqual(tile.pixelColor(15, 10).name(), "#ffffff")
        self.assertGreater(tile.pixelColor(25, 10).red(), tile.pixelColor(25, 10).blue())

    def test_dpi_and_cached_copy(self):
        for scale in (1.0, 1.25, 1.5, 2.0):
            flag = flag_pixmap("JP", 30, scale)
            self.assertEqual(flag.size(), QSize(round(30 * scale), round(20 * scale)))
            self.assertEqual(flag.devicePixelRatio(), scale)
            self.assertEqual(flag.cacheKey(), flag_pixmap("jp", 30, scale).cacheKey())

    def test_unknown_is_one_neutral_globe(self):
        globe = flag_pixmap("", 30).toImage()
        self.assertEqual(globe, flag_pixmap("ZZ", 30).toImage())
        self.assertNotEqual(globe, flag_pixmap("US", 30).toImage())
        self.assertGreater(globe.pixelColor(15, 10).alpha(), 0)
        self.assertEqual(globe.pixelColor(3, 10).alpha(), 0)


if __name__ == "__main__":
    unittest.main()
