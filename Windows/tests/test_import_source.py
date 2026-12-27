"""Synthetic, offline Windows import tests."""
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import zxingcpp
from PySide6.QtGui import QImage, QPainter
from PySide6.QtWidgets import QApplication, QWidget

from routebar_win import service
from routebar_win.feed_ui import SubscriptionDialog, read_text_file
from routebar_win.node_library import BrowseState, NodeLibrary
from routebar_win.import_source import classify, read_qr_file, read_qr_image, subscriptions

URL = "https://example.invalid/feed?token=private-test"
NODE = "trojan://private-test@example.invalid:443#Test"


def qr(text):
    code = zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode)
    data = memoryview(zxingcpp.write_barcode_to_image(code, scale=5))
    height, width = data.shape
    return QImage(data, width, height, width, QImage.Format.Format_Grayscale8).copy()


class ImportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_sources(self):
        self.assertEqual(classify(" \n" + URL), {"url": URL})
        yaml = "proxies:\n  - {type: trojan, server: example.invalid, port: 443, password: test}"
        config = json.dumps({"proxies": [dict(type="trojan", server="example.invalid",
                                              port=443, password="demo-password")]})
        for text in (NODE, NODE + "\n" + NODE.replace("#Test", "#Second"),
                     base64.b64encode(NODE.encode()).decode(), yaml, config):
            self.assertEqual(classify(text), {"text": text})

    def test_reject_private_input(self):
        for bad in ("", None, URL.replace("https", "http"), URL + "\n" + NODE,
                    "https://private-test@example.invalid", "https://example.invalid:private-test",
                    "private-test", "proxies: &private-test [*private-test]",
                    NODE + "?x" * (2 * 1024 * 1024), NODE + "\n" + "x\n" * 4096):
            with self.assertRaises(ValueError) as error:
                classify(bad)
            self.assertNotIn("private-test", str(error.exception))

    def test_files(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "private-test.png")
            self.assertTrue(qr(URL).save(str(path)))
            self.assertEqual(read_qr_file(path), URL)
            path.write_text(NODE, encoding="utf-8-sig")
            self.assertEqual(classify(read_text_file(path)), {"text": NODE})
            with self.assertRaises(ValueError) as error:
                read_qr_file(path)
            self.assertNotIn("private-test", str(error.exception))
            with path.open("wb") as stream:
                stream.truncate(16 * 1024 * 1024 + 1)
            for read in (read_qr_file, read_text_file):
                with self.assertRaises(ValueError):
                    read(path)

    def test_images(self):
        self.assertEqual(read_qr_image(qr(NODE)), NODE)
        blank = QImage(800, 400, QImage.Format.Format_RGB32)
        blank.fill(0xffffffff)
        for image in (QImage(), blank, QImage(8193, 1, QImage.Format.Format_Grayscale8),
                      QImage(4000, 3100, QImage.Format.Format_Grayscale8)):
            with self.assertRaises(ValueError):
                read_qr_image(image)
        painter = QPainter(blank)
        painter.drawImage(0, 0, qr(NODE))
        painter.drawImage(400, 0, qr(URL))
        painter.end()
        with self.assertRaisesRegex(ValueError, "多个"):
            read_qr_image(blank)

    def test_confirmation(self):
        parent = QWidget()
        parent.background = lambda fn, finish: finish(fn(), None)
        dialog = SubscriptionDialog(parent)
        dialog.name.setText("Test")
        with patch.object(subscriptions, "_fetch") as fetch:
            dialog.preview(lambda: read_qr_image(qr(URL)))
            self.assertIn("example.invalid", dialog.result.text())
            self.assertNotIn("private-test", dialog.result.text())
            self.assertEqual(dialog.request(), ("subscribe", dict(name="Test", url=URL)))
            dialog.url.setText(NODE)
            self.assertFalse(dialog.ok.isEnabled())
            dialog.preview(dialog.url.text())
            self.assertIn("TROJAN", dialog.result.text())
            self.assertEqual(dialog.request(), ("subscribe", dict(name="Test", text=NODE)))
            dialog.preview(lambda: "private-test")
            self.assertIsNone(dialog.request())
            fetch.assert_not_called()

    def test_static_roundtrip(self):
        with (tempfile.TemporaryDirectory() as folder,
              patch.object(service.compat, "operation"),
              patch.object(subscriptions, "ROOT", Path(folder) / "Subscriptions"),
              patch.object(subscriptions, "_fetch") as fetch):
            service.perform("subscribe", name="Test", **classify(NODE))
            feed, = subscriptions.catalog()
            self.assertFalse(feed["refreshable"])
            self.assertEqual(feed["nodes"][0]["kind"], "trojan")
            self.assertNotIn("private-test", str(feed))
            fetch.assert_not_called()

    def test_json_escaped_flag_and_label(self):
        node = dict(type="trojan", server="example.invalid", port=443, password=r"test\ud83c",
                    name="🇯🇵 Tokyo 01")
        source = json.dumps({"proxies": [node]})
        self.assertIn(r"\ud83c", source)
        parsed, = subscriptions._parse(source, "a" * 32).values()
        self.assertEqual(parsed["name"], node["name"])
        self.assertEqual(parsed["password"], node["password"])
        for name in ("\ud83c", "🇯🇵" * 9000):
            with self.assertRaises(subscriptions._Error):
                subscriptions._extract(json.dumps({"proxies": [dict(node, name=name)]}))

    def test_search(self):
        window = QWidget()
        window.busy = False
        nodes = [dict(id="a", name="One", kind="trojan", relayEligible=True, insecure=False),
                 dict(id="b", name="Two", kind="ss", relayEligible=False, insecure=True)]
        view = NodeLibrary(window, [dict(id="f", name="Test", updated=1, nodes=nodes)], BrowseState())
        view.search.setText("Trojan")
        items = view.items
        self.assertFalse(items.item(0).isHidden())
        self.assertTrue(items.item(1).isHidden())


if __name__ == "__main__":
    unittest.main()
