"""No registry, processes, installed applications or saved bindings are inspected."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import mcp_apps


class McpAppsTests(unittest.TestCase):
    def setUp(self):
        self.bound = dict(id="abcdabcdabcdabcd", name="Chrome", path=r"C:\private\chrome.exe",
                          port=17900, forced=True)
        self.new = dict(name="Edge", path=r"C:\private\edge.exe")
        self.store = dict(name="商城应用", aumid="Private_pub!App", folder=r"C:\private\app")
        bindings = [self.bound]
        candidates = [self.new, self.store]

        def describe(target):
            if target == self.store:
                return dict(id="cccdddcccdddcccd", forced=True, aumid=target["aumid"], name=target["name"])
            if target == self.new:
                return dict(id="bbbbeeeebbbbeeee", forced=False, **target)
            if target.get("path") == self.bound["path"]:
                return {k: v for k, v in self.bound.items() if k != "port"}
            raise FileNotFoundError()

        for method, options in (("load", dict(return_value=bindings)),
                                ("candidates", dict(return_value=candidates)),
                                ("describe", dict(side_effect=describe))):
            p = patch.object(mcp_apps.apps, method, **options)
            setattr(self, method, p.start())
            self.addCleanup(p.stop)

    def test_default_uses_saved_bindings_only_and_checks_previous_port(self):
        row, = mcp_apps.list_apps()["apps"]
        self.assertEqual(set(row), {"app_id", "name", "port", "forced"})
        self.assertRegex(row["app_id"], r"^app_[0-9a-f]{16}$")
        self.assertEqual(mcp_apps.resolve(row["app_id"], 17900),
                         dict(id=self.bound["id"], expectedPort=17900))
        with self.assertRaises(ValueError):
            mcp_apps.resolve(row["app_id"], 17902)
        self.candidates.assert_not_called()

    def test_deduplication_pagination_and_redaction(self):
        self.candidates.return_value += [self.new, dict(path=self.bound["path"]), dict(path="gone")]
        first = mcp_apps.list_apps(include_candidates=True, limit=2)
        last = mcp_apps.list_apps(include_candidates=True, offset=first["next_offset"], limit=2)
        self.assertEqual(first["total"], 3)
        self.assertIsNone(last["next_offset"])
        self.assertEqual([a["port"] for a in first["apps"] + last["apps"]], [17900, 0, 0])
        data = json.dumps([first, last]).lower()
        for secret in ("private", "path", "folder", "aumid", self.bound["id"], "bbbbeeeebbbbeeee"):
            self.assertNotIn(secret, data)

    def test_only_safe_labels_are_searchable(self):
        self.bound["name"] = "https://private.invalid/?token=abcd"
        self.assertEqual(mcp_apps.list_apps("private")["total"], 0)
        self.assertNotIn("private", str(mcp_apps.list_apps()))
        self.bound["name"] = "ID " + self.bound["id"]
        self.assertNotIn(self.bound["id"], str(mcp_apps.list_apps()))

    def test_candidates_resolved_locally_without_accepting_paths(self):
        for text, target in [("  eDGe ", self.new), ("商城", self.store)]:
            row, = mcp_apps.list_apps(text, True)["apps"]
            self.assertEqual(row["port"], 0)
            self.assertEqual(mcp_apps.resolve(row["app_id"], 0), dict(target, newOnly=True))
        for value in (self.new["path"], self.bound["id"], self.store["aumid"], self.new):
            with self.assertRaises(ValueError):
                mcp_apps.resolve(value, 0)

    def test_stale_candidate_cannot_replace_a_binding(self):
        row, = mcp_apps.list_apps("Edge", True)["apps"]
        self.candidates.return_value = []
        with self.assertRaises(ValueError):
            mcp_apps.resolve(row["app_id"], 0)
        self.candidates.return_value = [self.new]
        self.load.return_value.append(dict(self.describe(self.new), port=17904))
        with self.assertRaises(ValueError):
            mcp_apps.resolve(row["app_id"], 0)

    def test_ambiguous_ids_fail_closed(self):
        key = mcp_apps.list_apps()["apps"][0]["app_id"]
        self.load.return_value.append(dict(self.bound, port=17902))
        with self.assertRaises(ValueError):
            mcp_apps.resolve(key, 17900)
        self.load.return_value.pop()
        with patch.object(mcp_apps, "opaque", return_value=key), self.assertRaises(ValueError):
            mcp_apps.resolve(key, 0)

    def test_bad_arguments_never_trigger_discovery(self):
        for options in (dict(include_candidates=1), dict(limit=0), dict(offset=-1), dict(query=1)):
            with self.assertRaises(ValueError):
                mcp_apps.list_apps(**options)
        with self.assertRaises(ValueError):
            mcp_apps.resolve("app_0123456789abcdef", False)
        self.candidates.assert_not_called()


if __name__ == "__main__":
    unittest.main()
