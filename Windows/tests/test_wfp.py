"""No real filter writes or elevated operations. Only app-ID resolution uses WFP."""
from contextlib import contextmanager
import ctypes as c
import gc
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import wfp as policy
from routebar_win import wfp_native as native


class MemoryEngine:
    """Keep native structures, not the expected Python specs, across transactions."""
    def __init__(self):
        self.db = {}
        self.fail = None

    @contextmanager
    def open(self, *, write=False):
        saved = dict(self.db)
        try:
            yield self
        except BaseException:
            self.db = saved
            raise

    def has(self, kind, key, expected=None):
        if key not in self.db:
            return False
        if expected:
            expected.confirm(self.db[key])
        return True

    def add(self, record):
        if self.fail == record.kind or record.key in self.db:
            raise policy.WfpError()
        self.db[record.key] = record.native()

    def delete(self, record):
        if self.fail == record.kind:
            raise policy.WfpError()
        del self.db[record.key]


class NativeTransactions(unittest.TestCase):
    def test_native_commit_failure_always_aborts(self):
        names = ("_open", "_close", "_begin", "_commit", "_abort")
        operations = {name: Mock(return_value=0) for name in names}
        operations["_commit"].return_value = 5
        with patch.multiple(native, **operations):
            with self.assertRaises(policy.WfpError), native.engine(write=True):
                pass
        for operation in operations.values():
            operation.assert_called_once()

    def test_read_only_lookup_accepts_only_the_matching_absence_code(self):
        engine = native.Engine(None, None)
        sub = native.Record("SubLayer", policy._NAMESPACE, "example", b"example")
        with patch.dict(native._get, SubLayer=Mock(side_effect=[0x80320007, 0x80320003, 5])):
            self.assertFalse(engine.has(sub.kind, sub.key))
            self.assertRaises(policy.WfpError, engine.has, sub.kind, sub.key)
            self.assertRaises(policy.WfpError, engine.has, sub.kind, sub.key)
        with patch.dict(native._add, SubLayer=Mock()), patch.dict(native._delete, SubLayer=Mock()):
            self.assertRaises(policy.WfpError, engine.add, sub)
            self.assertRaises(policy.WfpError, engine.delete, sub)
            native._add["SubLayer"].assert_not_called()
            native._delete["SubLayer"].assert_not_called()


class Wfp(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.paths = [root / "Editor.exe", root / "Helper.exe"]
        self.core = root / "RouteBar.exe"
        for p in [*self.paths, self.core]:
            p.write_bytes(b"test")
        self.port = 19004
        self.args = self.paths, self.port, self.core
        self.memory = MemoryEngine()
        self.enterContext(patch.object(native, "engine", self.memory.open))

    def test_abi_and_atomic_lifecycle_after_uninstall(self):
        if c.sizeof(c.c_void_p) == 8:
            self.assertEqual([c.sizeof(t) for t in (native._SubLayer, native._Condition, native._Filter)],
                             [72, 40, 200])
        self.assertFalse(policy.present([], self.port))
        self.assertFalse(policy.verify(*self.args))
        policy.install(*self.args)
        self.assertTrue(all(not obj.provider for obj in self.memory.db.values()))
        gc.collect()
        self.assertTrue(policy.verify(*self.args))
        self.assertTrue(policy.present([], self.port))
        self.assertTrue(policy.present(self.paths, self.port + 1))  # overlapping app
        policy.install(list(reversed(self.paths)), self.port, self.core)
        self.assertRaises(policy.WfpError, policy.install, self.paths, self.port + 1, self.core)
        self.assertRaises(policy.WfpError, policy.remove, self.paths[:1], self.port, self.core)
        self.assertTrue(policy.verify(*self.args))
        for path in [*self.paths, self.core]:
            path.unlink()
        self.assertFalse(policy.verify(*self.args))
        policy.remove(*self.args)
        policy.remove(*self.args)
        self.assertFalse(self.memory.db)

    def test_bfe_index_flag_is_benign_but_disabled_is_not(self):
        policy.install(*self.args)
        filters = [obj for obj in self.memory.db.values() if isinstance(obj, native._Filter)]
        for obj in filters:
            obj.flags |= 0x40
        self.assertTrue(policy.verify(*self.args))
        filters[0].flags |= 0x20
        self.assertFalse(policy.verify(*self.args))

    def test_failure_and_repair(self):
        self.memory.fail = "Filter"
        self.assertRaises(policy.WfpError, policy.install, *self.args)
        self.assertFalse(self.memory.db)
        self.memory.fail = None
        policy.install(*self.args)
        self.memory.fail = "SubLayer"
        self.assertRaises(policy.WfpError, policy.remove, *self.args)
        self.assertTrue(policy.verify(*self.args))
        self.memory.fail = None
        self.memory.db.popitem()
        self.assertTrue(policy.present(*self.args[:2]))
        self.assertFalse(policy.verify(*self.args))
        policy.install(*self.args)
        self.assertTrue(policy.verify(*self.args))

    def test_conflicts_refuse_repair_or_delete(self):
        policy.install(*self.args)
        rec = policy._policy(*self.args)[-1]
        for field in ("persistent", "action", "layer", "match", "value", "tag", "count", "weight"):
            with self.subTest(field=field):
                obj = self.memory.db[rec.key] = rec.native()
                if field == "persistent":
                    obj.flags |= 0x20
                elif field == "action":
                    obj.action.type = 0x1002
                elif field == "layer":
                    obj.layer = native._Guid.of(policy._CONNECT4)
                elif field == "match":
                    obj.conditions[0].match = native.NE
                elif field == "value":
                    obj.conditions[0].value.data.u16 += 1
                elif field == "tag":
                    obj.display.description = "different owner"
                elif field == "count":
                    obj.count -= 1
                else:
                    obj.weight.data.u64.contents.value -= 1
                self.assertFalse(policy.verify(*self.args))
                self.assertRaises(policy.WfpError, policy.remove, *self.args)
                self.assertRaises(policy.WfpError, policy.install, *self.args)

    def test_invalid_and_unauthorized(self):
        for paths, port, core in (([], 19000, self.core), (self.paths * 2, self.port, self.core),
                                  (self.paths, 18999, self.core), (self.paths, 20000, self.core),
                                  (self.paths, self.port, self.paths[0]),
                                  ([r"\\example\share\demo.exe"], self.port, self.core),
                                  ([r"C:\Windows\System32\notepad.exe"], self.port, self.core)):
            self.assertRaises(policy.WfpError, policy.install, paths, port, core)
        with patch.object(self.memory, "has", side_effect=PermissionError):
            self.assertFalse(policy.verify(*self.args))
            self.assertRaises(policy.WfpError, policy.present, self.paths, self.port)
        self.assertFalse(self.memory.db)

    def test_only_one_tcp_endpoint_allowed_no_positive_override(self):
        records = policy._policy(*self.args)
        rules = [row for row in records if row.kind == "Filter"]
        self.assertTrue(all(row.native().action.type == 0x1001 for row in rules))
        app, other_app = (native.app_id(str(path)) for path in self.paths)
        agent = native.app_id(str(self.core))
        owner = native.user_match(policy.win32.user_sid())
        other = native.user_match(policy.win32.user_sid(), other=True)
        self.assertNotEqual(owner, other)

        def blocked(layer, values):
            def matches(key, op, _kind, expected):
                return (values[key] == expected) == (op == native.EQ)
            return any(all(matches(*cond) for cond in row.conditions)
                       for row in rules if row.layer == layer)

        for target in [app, other_app]:
            conn = {policy._USER: owner, policy._APP: target, policy._REMOTE: 0x7f000001,
                    policy._REMOTE_PORT: self.port, policy._PROTOCOL: 6}
            self.assertFalse(blocked(policy._CONNECT4, conn))
            self.assertTrue(blocked(policy._CONNECT6, conn))
            for key, value in ((policy._PROTOCOL, 17), (policy._REMOTE, 0x7f000002),
                               (policy._REMOTE, 0x08080808), (policy._REMOTE_PORT, 19005),
                               (policy._USER, other)):
                self.assertTrue(blocked(policy._CONNECT4, {**conn, key: value}))
            self.assertFalse(blocked(policy._CONNECT4, {**conn, policy._APP: agent,
                                                         policy._REMOTE: 0x08080808}))
        for layer, addr in ((policy._BIND4, 0), (policy._BIND4, 0x7f000001),
                            (policy._LISTEN4, 0x7f000001), (policy._BIND6, bytes(16)),
                            (policy._LISTEN6, bytes(16))):
            values = {policy._APP: agent, policy._LOCAL: addr, policy._LOCAL_PORT: self.port,
                      policy._USER: owner, policy._PROTOCOL: 6}
            self.assertFalse(blocked(layer, values))
            self.assertTrue(blocked(layer, {**values, policy._USER: other}))
            values[policy._APP] = app
            self.assertTrue(blocked(layer, values))
            self.assertFalse(blocked(layer, {**values, policy._LOCAL_PORT: self.port + 1}))
            self.assertFalse(blocked(layer, {**values, policy._LOCAL: 0x0a000001}))


if __name__ == "__main__":
    unittest.main()
