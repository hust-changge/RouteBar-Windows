"""Offline checks for the three input modes, cancellation and late results."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLineEdit, QWidget

from routebar_win import feed_ui, service

URL = "https://demo.example.invalid:8443/private-path?token=sample-secret"
NODE = "trojan://sample-secret@demo.example.invalid:443#One"


class ImportDialog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.fetch = self.enterContext(patch.object(service.subscriptions, "_fetch"))
        self.perform = self.enterContext(patch.object(service, "perform", return_value="已导入"))
        self.host = QWidget()
        self.host.background = lambda run, finish: finish(run(), None)
        self.host.notice = Mock()
        self.host.refresh = Mock()
        self.dialog = feed_ui.SubscriptionDialog(self.host)
        self.dialog.name.setText("示例")
        self.dialog.show()
        self.app.processEvents()
        self.addCleanup(self.host.deleteLater)
        self.addCleanup(self.dialog.reject)

    def tearDown(self):
        self.fetch.assert_not_called()

    def test_preview_is_local_and_confirmation_is_explicit(self):
        d = self.dialog
        self.assertEqual(d.tabs.checkedId(), 0)
        self.assertEqual(d.url.echoMode(), QLineEdit.EchoMode.Password)
        d.url.setText(URL)
        self.assertFalse(d.ok.isEnabled())
        QTest.qWait(500)
        self.assertTrue(d.ok.isEnabled())
        self.assertIn("demo.example.invalid:8443", d.result.text())
        for secret in ("sample-secret", "private-path"):
            self.assertNotIn(secret, d.result.text() + d.message.text() + d.url.displayText())
        QTest.keyClick(d.url, Qt.Key.Key_Return)
        self.perform.assert_not_called()
        d.ok.click()
        self.perform.assert_called_once_with("subscribe", name="示例", url=URL)
        self.assertIsNone(d.source)

    def test_changing_source_clears_preview_and_undo_history(self):
        d = self.dialog
        d.url.setText(URL)
        d.preview(URL)
        for index in (1, 2, 0):
            d.tabs.button(index).click()
            self.assertEqual(d.pages.currentIndex(), index)
            self.assertFalse(d.ok.isEnabled())
            self.assertIsNone(d.request())
            self.assertFalse(d.result.text())
            self.assertFalse(d.url.text())
            self.assertFalse(d.url.isUndoAvailable())
        d.preview(NODE)
        d.cancel.click()
        self.assertIsNone(d.request())
        self.perform.assert_not_called()

    def test_paste_multiple_nodes_and_reject_bad_input(self):
        d = self.dialog
        batch = NODE + "\n" + NODE.replace("One", "Two").replace(":443", ":8443")
        with patch.object(feed_ui.QApplication, "clipboard") as clipboard:
            clipboard.return_value.text.return_value = batch
            d.paste_text()
        self.assertEqual(d.request(), ("subscribe", dict(name="示例", text=batch)))
        self.assertIn("2 个节点", d.result.text())
        self.assertNotIn("sample-secret", d.result.text())
        d.preview("http://demo.example.invalid/private-path?token=sample-secret")
        self.assertIn("HTTPS", d.message.text())
        self.assertNotIn("sample-secret", d.message.text())
        self.assertFalse(d.ok.isEnabled())
        self.perform.assert_not_called()

    def test_image_and_file_are_also_preview_only(self):
        d = self.dialog
        with patch.object(feed_ui.QApplication, "clipboard"), patch.object(feed_ui, "read_qr_image", return_value=URL):
            d.paste_image()
        self.assertEqual(d.tabs.checkedId(), 1)
        self.assertEqual(d.source, {"url": URL})
        with patch.object(feed_ui.QFileDialog, "getOpenFileName", return_value=("sample.txt", "")), \
                patch.object(feed_ui, "read_text_file", return_value=NODE):
            d.pick(False)
        self.assertEqual(d.tabs.checkedId(), 2)
        self.assertEqual(d.source, {"text": NODE})
        self.assertNotIn("sample-secret", d.result.text())
        self.perform.assert_not_called()

    def test_late_preview_cannot_restore_replaced_or_cancelled_data(self):
        d = self.dialog
        pending = []
        self.host.background = lambda run, finish: pending.append(lambda: finish(run(), None))
        d.preview(URL, automatic=True)
        d.preview(NODE, automatic=True)
        pending.pop()()
        pending.pop()()
        self.assertEqual(d.source, {"text": NODE})
        for invalidate in (lambda: d.url.setText("edited"), lambda: d.tabs.button(1).click(), d.reject):
            d.preview(URL, automatic=True)
            invalidate()
            pending.pop()()
            self.assertFalse(d.ok.isEnabled())
            self.assertIsNone(d.source)
        self.perform.assert_not_called()


if __name__ == "__main__":
    unittest.main()
