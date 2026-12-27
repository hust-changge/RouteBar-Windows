"""Synthetic TUN snapshots only. No network access, Windows APIs or user data."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win.tun_evidence import RouteMismatch, collect

A = r"C:\Apps (x86)\测试 A\Browser.exe"
B = r"D:\Tools\browser.EXE"
IP = "192.0.2.10"
OTHER = "192.0.2.11"
PATHS = {A.casefold(): 18300, B.casefold(): 18302}


def flow(path=A, lane="Lane18300", **fields):
    meta = dict(processPath=path, type="Tun", network="tcp", destinationPort="443", destinationIP=IP)
    meta.update(fields)
    return {"metadata": meta, "chains": [lane, "Guard" + lane[4:]]}


class TunEvidence(unittest.TestCase):
    def setUp(self):
        self.seen = set()

    def sample(self, *rows):
        collect({"connections": list(rows)}, PATHS, {IP, OTHER}, self.seen)

    def test_distinct_full_paths_and_two_destination_addresses(self):
        a = flow(A.upper())
        b = flow(B.lower(), "Lane18302", destinationIP=OTHER, type="TUN",
                 network="TCP", destinationPort=443)
        self.sample(a, a)
        self.assertEqual(self.seen, {A.casefold()})
        self.sample(b, a)
        self.assertEqual(self.seen, set(PATHS))

    def test_exact_process_path_required(self):
        for path in ("Browser.exe", A + ".bak", A[:-4], r"C:\other\Browser.exe", r"C:\Apps (x86)\helper.exe",
                     None, 1, ["bad"]):
            self.sample(flow(path), flow(path, "DIRECT"))
        self.assertFalse(self.seen)

    def test_only_target_tun_tcp_443_counts_or_reports_conflict(self):
        for changes in (dict(destinationIP="192.0.2.99"), dict(destinationIP=IP + "0"),
                        dict(destinationPort="8443"), dict(destinationPort=443.0),
                        dict(type="HTTP"), dict(type="Mixed"), dict(network="udp"),
                        dict(network="tcp4"), dict(type=None), dict(destinationIP=[IP])):
            self.sample(flow(**changes), flow(A, "DIRECT", **changes))
        for key in ("network", "type", "processPath", "destinationIP", "destinationPort"):
            row = flow()
            del row["metadata"][key]
            self.sample(row)
        self.assertFalse(self.seen)

    def test_ignore_malformed_snapshots_and_rows(self):
        for data in (None, True, [], {}, {"connections": None}, {"connections": flow()},
                     {"connections": "not a list"}):
            collect(data, PATHS, {IP}, self.seen)
        self.sample(None, 1, "bad", [], {}, {"metadata": None}, {"metadata": [1]})
        self.assertFalse(self.seen)
        self.sample({}, flow(), False)
        self.assertEqual(self.seen, {A.casefold()})

    def test_guard_name_or_substring_cannot_prove_route(self):
        for chains in (None, [], "Lane18300", {"Lane18300": 0}, ["Guard18300"], ["Lane18300-extra"],
                       ["REJECT"], ["Lane18300", None], ["Lane18300", "REJECT"], ["Lane18300", ""]):
            self.sample(dict(flow(), chains=chains))
        self.assertFalse(self.seen)

    def test_wrong_lane_or_direct_is_a_sanitized_failure(self):
        for chains in (["DIRECT"], ["direct"], ["Lane18302", "Guard18300"],
                       ["Lane18300", "Lane18302"], ["Lane18300", "DIRECT"]):
            with self.assertRaises(RouteMismatch) as caught:
                self.sample(dict(flow(), chains=chains))
            for private in (A, A.casefold(), IP, "18302", "18300"):
                self.assertNotIn(private, str(caught.exception))
        self.assertFalse(self.seen)

    def test_contradiction_cannot_be_masked_by_prior_success(self):
        with self.assertRaises(RouteMismatch):
            self.sample(flow(), flow(B, "Lane18300"))
        self.assertFalse(self.seen)
        self.sample(flow(), flow(B, "Lane18302"))
        with self.assertRaises(RouteMismatch):
            self.sample(flow(A, "DIRECT"))
        self.assertEqual(self.seen, set(PATHS))

    def test_no_snapshot_or_mapping_mutations(self):
        data = {"connections": [flow(), flow(B, "Lane18302")]}
        args = (data, dict(PATHS), {IP})
        backup = deepcopy(args)
        self.assertIsNone(collect(*args, self.seen))
        self.assertEqual(args, backup)
        self.assertEqual(self.seen, set(PATHS))


if __name__ == "__main__":
    unittest.main()
