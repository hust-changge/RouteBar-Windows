"""Antigravity's exact runtime set, tested without a real installation or WFP."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory(prefix="routebar-ag-test-")
os.environ["ROUTEBAR_HOME"] = HOME.name
os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import codex, codex_signer, exclusive, guard, guard_family
from routebar_win.compat import lanes


class AntigravityGuard(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=HOME.name))).resolve()
        self.main = root / "Antigravity.exe"
        self.bin = root / "resources" / "bin"
        self.bin.mkdir(parents=True)
        self.helpers = [self.bin / name for name in
                        ("agy-desktop-helper.exe", "agy-desktop-rtc.exe", "language_server.exe")]
        self.legacy = [root / "Uninstall Antigravity.exe", root / "resources" / "elevate.exe"]
        self.issuers = {path: "Google LLC" for path in [self.main, *self.helpers]}
        self.enterContext(patch.object(codex_signer, "organization",
                                       side_effect=lambda path: self.issuers.get(Path(path), "")))
        self.main.with_name("chrome_100_percent.pak").touch()
        for path in [self.main, *self.helpers, *self.legacy]:
            # Minimal headers for the same offline subsystem check as production.
            data = bytearray(256)
            data[:2], data[60], data[96:100] = b"MZ", 96, b"PE\0\0"
            data[96 + 24 + 68] = 2 if path == self.main else 3
            path.write_bytes(data)

    def test_review_is_enable_only_and_never_auto_launches(self):
        from routebar_win import guard_ui
        key = "abcd" * 4
        app = dict(id=key, strict=True, running=False, guard=dict(state="off", managed=False))
        window = Mock(data=dict(apps=[app]), busy=False)
        with patch.object(guard_ui, "manage") as open_dialog:
            guard_ui.review_setup(window, key)
            open_dialog.assert_called_once_with(window, app)
            open_dialog.reset_mock()
            guard_ui.review_setup(window, "0" * 16)
            for fields in (dict(running=True), dict(strict=False), dict(guard=dict(state="on", managed=True)),
                           dict(guard=dict(state="issue", managed=True))):
                with patch.dict(app, fields):
                    guard_ui.review_setup(window, key)
            window.data["force"] = dict(locked=True)
            guard_ui.review_setup(window, key)
            open_dialog.assert_not_called()

    def test_dialog_requires_three_programs_and_cancel_never_applies(self):
        from PySide6.QtWidgets import QApplication, QWidget
        from PySide6.QtCore import QTimer
        from routebar_win import guard_ui
        qt = QApplication.instance() or QApplication([])
        parent = QWidget()
        app = dict(path=str(self.main), strict=True)
        available = guard_family.discover(self.main, [])
        dialog = guard_ui.RuleDialog(parent, app, True, available)
        self.assertTrue(dialog.agree.isEnabled())
        self.assertTrue(dialog.exclusive.isChecked())
        self.assertEqual(dialog.selection(), available)
        dialog.clear_selection()
        self.assertFalse(dialog.agree.isEnabled())
        dialog.exclusive.setChecked(False)
        self.assertFalse(dialog.agree.isEnabled())
        dialog.deleteLater()
        QTimer.singleShot(0, lambda: qt.activeModalWidget().reject())
        with patch.object(guard, "change") as write:
            self.assertIsNone(guard_ui._consent(parent, app, True, available))
            write.assert_not_called()
        parent.deleteLater()

    def test_exact_runtime_set_excludes_installers_and_unrelated_files(self):
        unrelated = self.bin / "unrelated.exe"
        unrelated.touch()
        self.issuers[unrelated] = "Google LLC"
        self.assertEqual(codex.kind(self.main), "antigravity")
        paths = guard_family.discover(self.main, [])
        self.assertEqual(set(paths), set(map(str, self.helpers)))
        self.assertEqual(codex.required(self.main, paths), set(paths))
        for other in (unrelated, self.bin / "nested" / "language_server.exe",
                      self.main.parent / "other" / "bin" / "language_server.exe"):
            self.assertFalse(guard_family.in_scope(self.main, str(other)))
        self.assertFalse(guard_family.in_scope(self.main.with_name("other.exe"), str(self.helpers[0])))

    def test_invalid_publisher_cannot_fall_back_to_generic_discovery(self):
        for path in [self.main, *self.helpers]:
            for issuer in ("", "Google LLC Test"):
                with self.subTest(path=path.name, issuer=issuer), patch.dict(self.issuers, {path: issuer}):
                    with self.assertRaises(lanes._Error):
                        guard_family.discover(self.main, [])

    def test_each_missing_helper_is_rejected(self):
        for path in self.helpers:
            with self.subTest(helper=path.name):
                data = path.read_bytes()
                path.unlink()
                try:
                    with self.assertRaises(lanes._Error):
                        guard_family.discover(self.main, [])
                finally:
                    path.write_bytes(data)

    def test_conflicting_binding_and_hardlink_are_rejected(self):
        with self.assertRaises(lanes._Error):
            guard_family.discover(self.main, [{"path": str(self.helpers[0])}])
        self.bin.joinpath("alias.exe").hardlink_to(self.helpers[-1])
        with self.assertRaises(lanes._Error):
            guard_family.discover(self.main, [])

    def record(self, paths):
        row = dict(path=str(self.main), port=17902, strict=True)
        rec = dict(version=3, main=row["path"], host=exclusive.host_path(), port=row["port"],
                   kind="antigravity", helpers=list(map(str, paths)), reviewed=list(map(str, paths)),
                   ingress=19000, pin="a" * 64, nonce="b" * 32)
        return row, rec

    def test_old_and_new_bindings_can_be_validated_for_removal_after_uninstall(self):
        for path in [self.main, *self.helpers, *self.legacy]:
            path.unlink()
        self.issuers.clear()
        for paths, kind in [(self.legacy, ""), (self.helpers, "antigravity")]:
            row, record = self.record(paths)
            record["kind"] = kind
            self.assertIs(exclusive._check_binding(row, record), record)

    def test_exclusive_preflight_rechecks_selection_and_signatures(self):
        row, record = self.record(self.helpers)
        with patch.object(guard, "_path", return_value=self.main), \
                patch.object(exclusive, "lane_id", return_value=record["pin"]):
            available = exclusive._check_paths(row, record, [])
            self.assertEqual(set(available), set(record["helpers"]))
            for path in self.helpers:
                with self.subTest(helper=path.name):
                    remaining = [p for p in record["helpers"] if p != str(path)]
                    with self.assertRaises(lanes._Error):
                        exclusive._check_paths(row, dict(record, helpers=remaining), [])
            self.issuers[self.helpers[0]] = ""
            with self.assertRaises(lanes._Error):
                exclusive._check_paths(row, record, [])


if __name__ == "__main__":
    unittest.main()
