"""Synthetic Antigravity configurations only. No launches or account data."""
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with tempfile.TemporaryDirectory() as sandbox, patch.dict(os.environ, ROUTEBAR_HOME=sandbox):
    from routebar_win import antigravity as ag
    from routebar_win.compat import lanes


class Sidecars(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(Path, "home", return_value=root))
        self.folder = root / ".gemini" / "config"
        self.config = self.folder / "config.json"
        self.spec = self.folder / "sidecars" / "agent-mesh" / "sidecar.json"

    @staticmethod
    def write(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf8")

    def enable(self, name="agent-mesh"):
        self.write(self.config, {"sidecars": {name: {"enabled": True, "projectId": "private-project"}}})

    def rejected(self):
        with self.assertRaises(lanes._Error) as failure:
            ag.require_safe_start()
        message = str(failure.exception)
        for private in ("private", str(self.folder), "config.json", "sidecar.json", "python", "shared-tool"):
            self.assertNotIn(private, message)
        return message

    def test_not_configured_or_missing_definition(self):
        ag.require_safe_start()
        self.assertFalse(self.folder.exists())
        self.write(self.config, {})
        ag.require_safe_start()
        self.enable()
        ag.require_safe_start()
        self.assertFalse(self.spec.exists())

    def test_disabled_and_unspecified_entries_are_not_opened(self):
        self.write(self.spec, {"command": "python"})
        self.write(self.config, {"sidecars": {"agent-mesh": {"enabled": False}, "other": {"projectId": "x"}}})
        with patch.object(ag, "_read", wraps=ag._read) as read:
            ag.require_safe_start()
            read.assert_called_once_with(self.config)

    def test_swarm_board_uses_plugin_toggle_when_sidecar_toggle_is_absent(self):
        spec = self.folder.parent / "antigravity/builtin/plugins/swarm/sidecars/swarm_board/sidecar.json"
        config = {"plugins": {"swarm": {"enabled": True}},
                  "sidecars": {"swarm/swarm_board": {"projectId": "private"}}}
        self.write(self.config, config)
        ag.require_safe_start()  # No local board is installed.
        self.write(spec, {"command": "node", "args": ["main.mjs"]})
        before = self.config.read_bytes()
        self.assertIn("Swarm", self.rejected())
        ag.require_safe_start(supervised=True)
        self.assertEqual(before, self.config.read_bytes())
        config["plugins"]["swarm"]["enabled"] = False
        self.write(self.config, config)
        ag.require_safe_start()

    def test_swarm_board_disabled_or_invalid(self):
        self.write(self.config, {"plugins": {"swarm": {"enabled": True}},
                                 "sidecars": {"swarm/swarm_board": {"enabled": False}}})
        with patch.object(ag, "_read", wraps=ag._read) as read:
            ag.require_safe_start()
            read.assert_called_once_with(self.config)
        for config in ({"plugins": []}, {"plugins": {"swarm": {"enabled": "false"}}},
                       {"sidecars": {"swarm/swarm_board": {"enabled": 1}}}):
            self.write(self.config, config)
            self.rejected()

    def test_builtin_schedule_and_external_command_in_same_config(self):
        self.enable()
        self.write(self.spec, {"builtin": "schedule", "args": ["0 1 * * *", "agentapi", "new-conversation"]})
        ag.require_safe_start()
        self.write(self.config, {"sidecars": {"agent-mesh": {"enabled": True}, "extra": {"enabled": True}}})
        self.write(self.spec.parents[1] / "extra" / "sidecar.json", {"command": "shared-tool"})
        self.assertIn("「extra」", self.rejected())

    def test_external_programs_rejected_without_mutation_or_details(self):
        self.enable()
        for command in ("python", r"C:\private\shared-tool.exe"):
            with self.subTest(command=command):
                self.write(self.spec, {"command": command, "args": ["private-option"], "env": {"KEY": "private"}})
                ag.require_safe_start(supervised=True)
                before = [p.read_bytes() for p in (self.config, self.spec)]
                message = self.rejected()
                self.assertIn("agent-mesh", message)
                self.assertIn("暂停", message)
                self.assertEqual(before, [p.read_bytes() for p in (self.config, self.spec)])

    def test_localized_schedule_names_are_supported_but_not_echoed(self):
        name = "每日计划 001"
        self.enable(name)
        spec = self.spec.parents[1] / name / "sidecar.json"
        self.write(spec, {"builtin": "schedule"})
        ag.require_safe_start()
        self.write(spec, {"command": "shared-tool"})
        self.assertNotIn(name, self.rejected())

    def test_bad_identifiers_never_used_as_paths(self):
        for name in ("../private", r"..\private", r"C:\private", r"\\private\share", "private:ads",
                     ".", "..", "con", "LPT1.txt", "private.", "private\n", "private" * 64):
            with self.subTest(name=name):
                self.enable(name)
                with patch.object(ag, "_read", wraps=ag._read) as read:
                    self.rejected()
                    read.assert_called_once_with(self.config)

    def test_bad_enabled_flag_or_invalid_definition_fails_closed(self):
        for value in (None, 1, "true", {}):
            self.write(self.config, {"sidecars": {"agent-mesh": {"enabled": value}}})
            self.rejected()
        self.enable()
        for definition in ({}, {"command": " "}, {"command": []}, {"builtin": "unknown"},
                           {"builtin": "schedule", "command": "shared-tool"}):
            self.write(self.spec, definition)
            self.rejected()

    def test_size_json_and_encoding_checked_for_both_files(self):
        self.enable()
        self.spec.parent.mkdir(parents=True)
        for path in (self.spec, self.config):
            for raw in (b'{"private":', b'\xff', b'null', b'[]', b'{"value":NaN}',
                        b'{"enabled":true,"enabled":false}', b' ' * ag._LIMIT + b'{}'):
                with self.subTest(name=path.name, size=len(raw)):
                    path.write_bytes(raw)
                    self.rejected()

    def test_junctions_and_nonregular_files_rejected(self):
        self.enable()
        self.write(self.spec, {"builtin": "schedule"})
        original = Path.lstat
        for changed in (self.folder, self.config, self.spec.parent, self.spec):
            def linked(path):
                return Mock(st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT) if path == changed else original(path)
            with patch.object(Path, "lstat", linked):
                self.rejected()
        self.spec.unlink()
        self.spec.mkdir()
        self.rejected()

    def test_denied_access_fails_closed_with_redacted_error(self):
        self.enable()
        with patch.object(Path, "open", side_effect=PermissionError("private details")):
            self.rejected()
