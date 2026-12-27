"""Antigravity loopback policy with simulated app IDs, users and WFP transactions."""
from pathlib import Path
import operator
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_wfp import MemoryEngine
from routebar_win import wfp as policy, wfp_native as native


def app_id(path, *, cleanup=False):
    return str(path).lower().encode("utf-16le")


def blocked(records, layer, fields):
    compare = {0: operator.eq, 1: operator.gt, 2: operator.lt, 10: operator.ne}
    return any(row.layer == layer and all(compare[op](fields[key], expected)
                                          for key, op, _, expected in row.conditions)
               for row in records)


class PairedPolicy(unittest.TestCase):
    def setUp(self):
        self.main = Path(r"C:\Fixture\Antigravity.exe")
        self.server = self.main.parent / "resources/bin/language_server.exe"
        self.helper = self.main.parent / "helper.exe"
        self.core = Path(r"C:\RouteBar\routebar.exe")
        self.paths = [self.main, self.server, self.helper]
        self.service = self.main, self.server
        self.port = 19876
        self.args = self.paths, self.port, self.core
        self.memory = MemoryEngine()
        self.enterContext(patch.object(native, "engine", self.memory.open))
        self.enterContext(patch.object(policy, "_file_id", app_id))
        self.enterContext(patch.object(policy.win32, "user_sid", return_value="fixture"))
        self.enterContext(patch.object(native, "user_match",
                                      side_effect=lambda sid, other=False: b"other" if other else b"owner"))

    def test_exactly_two_adjacent_main_ports_other_paths_unchanged(self):
        for port in (19000, self.port, 19999):
            records = policy._policy(self.paths, port, self.core, service=self.service)
            self.assertEqual(len(records), len({row.key for row in records}))
            for row in records:
                if row.kind == "Filter":
                    self.assertEqual(row.native().action.type, 0x1001)
                    row.confirm(row.native())
            for path in self.paths:
                values = {policy._APP: app_id(path), policy._USER: b"owner",
                          policy._PROTOCOL: 6, policy._REMOTE: policy._LOOPBACK}
                for number in (0, 80, 17900, port - 1, port, port + 1, port + 2, 65535):
                    values[policy._REMOTE_PORT] = number
                    allowed = number == port or (number == port + 1 and path == self.main)
                    self.assertEqual(blocked(records, policy._CONNECT4, values), not allowed)
                for number in (port, port + 1):
                    values[policy._REMOTE_PORT] = number
                    self.assertTrue(blocked(records, policy._CONNECT6, values))
                    for field, value in ((policy._USER, b"other"), (policy._PROTOCOL, 17),
                                         (policy._REMOTE, 0x7F000002), (policy._REMOTE, 0x08080808)):
                        self.assertTrue(blocked(records, policy._CONNECT4, {**values, field: value}))

    def test_only_expected_owner_and_program_may_claim_each_listener(self):
        records = policy._policy(*self.args, service=self.service)
        mapped = bytes(10) + b"\xff\xff"
        for number, owner in ((self.port, self.core), (self.port + 1, self.server)):
            for bind, listen, addresses in (
                    (policy._BIND4, policy._LISTEN4, (policy._LOOPBACK, 0)),
                    (policy._BIND6, policy._LISTEN6,
                     (bytes(16), mapped + bytes(4), mapped + policy._LOOPBACK.to_bytes(4, "big")))):
                for addr in addresses:
                    for layer in (bind, listen):
                        values = {policy._USER: b"owner", policy._LOCAL_PORT: number,
                                  policy._LOCAL: addr, policy._APP: app_id(owner)}
                        if layer == bind:
                            values[policy._PROTOCOL] = 6
                        self.assertFalse(blocked(records, layer, values))
                        self.assertTrue(blocked(records, layer, {**values, policy._USER: b"other"}))
                        for path in [self.main, self.core, self.server, self.helper]:
                            if path != owner:
                                self.assertTrue(blocked(records, layer, {**values, policy._APP: app_id(path)}))

    def test_requires_both_exact_reviewed_paths(self):
        wrong = self.main.parent / "bin/language_server.exe"
        for paths, pair in ((self.paths, (self.helper, self.server)),
                            (self.paths + [wrong], (self.main, wrong)),
                            (self.paths[1:], self.service), ([self.main], self.service),
                            (self.paths, (self.main,)), (self.paths, False),
                            (self.paths, (str(self.main), str(self.server).replace("\\bin", "\\..\\bin")))):
            args = (paths, self.port, self.core)
            with self.subTest(service=pair):
                self.assertRaises(policy.WfpError, policy.install, *args, service=pair)
                self.assertFalse(policy.verify(*args, service=pair))
        self.assertFalse(self.memory.db)
        policy.install(*self.args, service=[str(path).upper() for path in self.service])
        self.assertTrue(policy.verify(*self.args, service=self.service))

    def test_upgrade_preserves_every_key_except_port_comparison(self):
        policy.install(*self.args)
        old = dict(self.memory.db)
        self.assertRaises(policy.WfpError, policy.install, *self.args, service=self.service)
        policy.upgrade(*self.args, service=self.service)
        self.assertFalse(policy.verify(*self.args))
        self.assertTrue(policy.verify(*self.args, service=self.service))
        new = dict(self.memory.db)
        changed, = [k for k in old if old[k] is not new[k]]
        self.assertEqual(old[changed].conditions[2].match, native.NE)
        self.assertEqual(new[changed].conditions[2].match, native.LT)
        self.assertEqual(len(new) - len(old), 22)
        policy.upgrade(*self.args, service=self.service)
        self.assertEqual(self.memory.db, new)
        self.assertRaises(policy.WfpError, policy.remove, *self.args)
        self.assertEqual(self.memory.db, new)
        policy.remove(*self.args, service=self.service)
        policy.remove(*self.args, service=self.service)
        self.assertFalse(self.memory.db)

    def test_upgrade_refuses_absent_partial_and_mixed_versions(self):
        self.assertRaises(policy.WfpError, policy.upgrade, *self.args, service=self.service)
        policy.install(*self.args)
        old = dict(self.memory.db)
        policy.upgrade(*self.args, service=self.service)
        new = dict(self.memory.db)
        extra = next(iter(new.keys() - old.keys()))
        for incomplete in (dict(list(old.items())[1:]), dict(list(new.items())[:-1]),
                           {**old, extra: new[extra]}, {**new, **old}):
            self.memory.db = dict(incomplete)
            self.assertRaises(policy.WfpError, policy.upgrade, *self.args, service=self.service)
            self.assertEqual(self.memory.db, incomplete)

    def test_failure_replacing_last_block_rolls_back_all_changes(self):
        policy.install(*self.args)
        old = dict(self.memory.db)
        add = self.memory.add

        def failing_add(row):
            if row.key in old:
                raise PermissionError
            add(row)

        with patch.object(self.memory, "add", side_effect=failing_add):
            self.assertRaises(policy.WfpError, policy.upgrade, *self.args, service=self.service)
        self.assertEqual(self.memory.db, old)
        self.assertTrue(policy.verify(*self.args))

    def test_neighboring_ordinary_ingress_conflicts_in_both_orders(self):
        neighbor = [Path(r"C:\Fixture\Other.exe")], self.port + 1, self.core
        policy.install(*neighbor)
        self.assertRaises(policy.WfpError, policy.install, *self.args, service=self.service)
        policy.install(*self.args)
        self.assertRaises(policy.WfpError, policy.upgrade, *self.args, service=self.service)
        self.assertTrue(policy.verify(*neighbor))
        self.assertTrue(policy.verify(*self.args))
        policy.remove(*neighbor)
        policy.upgrade(*self.args, service=self.service)
        self.assertTrue(policy.present([], self.port + 1))
        self.assertRaises(policy.WfpError, policy.install, *neighbor)
        self.assertTrue(policy.verify(*self.args, service=self.service))


if __name__ == "__main__":
    unittest.main()
