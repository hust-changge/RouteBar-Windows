"""Exercise the real Windows lane adapters with a simulated core and no network."""
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import compat, win32

lanes = compat.lanes
PIN, WRONG = "1.1.1.1", "8.8.8.8"
PORT = 18080


class Controller:
    def __init__(self):
        self.selected = {"Gate": "REJECT", "RelayPool": "Relay"}
        self.events = []
        self.bad_readback = None
        self.cleanup_error = False

    def exists(self):
        return True

    def request(self, method, path, body=None):
        if (method, path) == ("DELETE", "/connections"):
            self.events.append("close")
            if self.cleanup_error:
                raise OSError("core unavailable")
            return b""
        name = path.removeprefix("/proxies/")
        if method == "PUT":
            self.selected[name] = body["name"]
            self.events.append("set " + body["name"])
            return b""
        if method != "GET":
            raise AssertionError(method)
        actual = self.selected[name]
        self.events.append("read " + actual)
        if actual == self.bad_readback:
            actual = "other"
        return json.dumps(dict(type="Selector", now=actual)).encode()


class IPLock(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.root / str(PORT)
        self.folder.mkdir()
        self.enterContext(patch.object(lanes, "ROOT", self.root))
        spec = dict(name="Pinned", kind="socks5", host="exit.invalid", port=1234, ip=PIN,
                    relay="node", nodeID="first", backupNodeIDs=["second", "third"])
        with patch.object(compat.subscriptions, "node", side_effect=lambda key:
                          dict(type="anytls", name=key, server=key + ".invalid", port=443, password="fake")):
            self.info, self.cfg = lanes._configuration(spec, PORT)
        self.control = Controller()
        self.child = Mock(pid=71)
        self.child.poll.return_value = None
        listeners = [win32.Tcp(win32.LISTEN, lanes.LOOPBACK, port, "", 0, self.child.pid)
                     for port in (PORT, PORT + 1)]
        self.enterContext(patch.object(win32, "tcp_table", return_value=listeners))
        self.enterContext(patch.object(win32, "Pipe", return_value=self.control))
        self.enterContext(patch.object(compat, "_start", return_value=self.child))
        self.enterContext(patch.object(compat.relay, "start", return_value=self.child))
        lanes._store(self.folder / "config.yaml", self.cfg)
        lanes._store(self.folder / "lane.json", self.info)
        self.now = 100
        clock = Mock()
        clock.time.side_effect = lambda: self.now
        clock.monotonic.side_effect = lambda: self.now
        clock.sleep.side_effect = lambda delay: setattr(self, "now", self.now + delay)
        self.enterContext(patch.object(lanes, "time", clock))

    def test_outage_wrong_ip_all_relays_offline_then_original_exit_recovers(self):
        events = self.control.events
        replies = iter([PIN, WRONG, "not-an-ip", PIN, WRONG, WRONG, WRONG, PIN])
        probes = []

        def fetch(port, url, **kwargs):
            self.assertEqual((port, url), (PORT + 1, lanes.PROBE))
            self.assertTrue(kwargs["credentials"].startswith("check:"))
            answer = next(replies)
            probes.append((self.now, self.control.selected["RelayPool"], answer))
            events.append("probe " + answer)
            return f"ip={answer}\n".encode(), .1

        states = {}

        def stopping():
            if (self.folder / "status").exists():
                row = lanes._read(self.folder / "status")
                if row["checked"]:
                    states[row["checked"]] = (row["online"], row["activeRelay"])
            return self.now >= 136

        with patch.object(compat, "fetch_via", side_effect=fetch):
            compat._worker(PORT, stopping)
        self.assertEqual(probes, [(100, "Relay", PIN), (115, "Relay", WRONG),
                                  (115, "Standby1", "not-an-ip"), (115, "Standby2", PIN),
                                  (130, "Standby2", WRONG), (130, "Relay", WRONG),
                                  (130, "Standby1", WRONG), (135, "Standby1", PIN)])
        self.assertEqual(states, {100: (True, 0), 115: (True, 2), 130: (False, 1), 135: (True, 1)})
        self.assertEqual(lanes._read(self.folder / "lane.json")["ip"], PIN)
        self.assertEqual(events.count("set Exit"), 3)
        for i, event in enumerate(events):
            if event == "set Exit":
                self.assertEqual(events[i - 1], "probe " + PIN)
                self.assertEqual(events[i + 1], "read Exit")
            if event.startswith("set ") and event not in ("set Exit", "set REJECT"):
                self.assertEqual(events[i - 3:i], ["set REJECT", "read REJECT", "close"])
                self.assertEqual(events[i + 1], event.replace("set ", "read "))
            if event.startswith("probe ") and event != "probe " + PIN:
                self.assertEqual(events[i + 1:i + 4], ["set REJECT", "read REJECT", "close"])
        self.child.kill.assert_called_once()

    def test_unconfirmed_gate_or_relay_stops_core_without_publishing_online(self):
        for wrong in ("Exit", "Standby1", "REJECT"):
            with self.subTest(wrong=wrong):
                self.control.bad_readback = wrong
                self.child.reset_mock()
                reply = PIN if wrong == "Exit" else WRONG
                with patch.object(compat, "fetch_via", return_value=(f"ip={reply}".encode(), .1)), \
                        patch.object(lanes, "_status", wraps=lanes._status) as status, \
                        self.assertRaises(ValueError):
                    compat._worker(PORT, lambda: self.now > 110)
                self.child.kill.assert_called_once()
                self.assertFalse(any(call.args[1] for call in status.call_args_list))
                self.assertFalse(lanes._read(self.folder / "status")["online"])

    def test_old_connections_must_close_before_trying_backup(self):
        def fail(*args, **kwargs):
            self.control.cleanup_error = True
            return f"ip={WRONG}".encode(), .1

        with patch.object(compat, "fetch_via", side_effect=fail), self.assertRaises(OSError):
            compat._worker(PORT, lambda: self.now > 110)
        self.assertNotIn("set Standby1", self.control.events)
        self.child.kill.assert_called_once()
        self.assertFalse(lanes._read(self.folder / "status")["online"])

    def test_correct_address_arriving_after_deadline_is_not_accepted(self):
        with patch.object(compat, "time", lanes.time), \
                patch.object(compat, "fetch_via", side_effect=self._late_reply):
            self.assertIsNone(compat._probe_address(self.cfg["listeners"][0]))

    def test_discovery_does_not_pin_a_late_response(self):
        with patch.object(compat, "time", lanes.time), \
                patch.object(compat, "fetch_via", side_effect=self._late_reply), \
                self.assertRaisesRegex(lanes._Error, "未能确认"):
            compat._discover(self.cfg)
        self.child.kill.assert_called_once()

    def _late_reply(self, *args, **kwargs):
        self.now += 6.5
        return f"ip={PIN}".encode(), .1

    def test_stalled_recheck_cannot_keep_gate_open_or_reopen_it_later(self):
        stalled, close, finished = threading.Event(), threading.Event(), threading.Event()
        attempts = []
        send = self.control.request

        def fetch(*args, **kwargs):
            attempts.append(self.control.selected["RelayPool"])
            if len(attempts) == 2:
                stalled.set()
                try:
                    close.wait(3)  # simulate a reader blocked until DELETE /connections
                finally:
                    finished.set()
            return f"ip={PIN}".encode(), .1

        def request(method, path, body=None):
            reply = send(method, path, body)
            if method == "DELETE" and stalled.is_set():
                self.assertEqual(self.control.selected["Gate"], "REJECT")
                self.assertFalse(finished.is_set())
                close.set()
            return reply

        try:
            with patch.object(compat, "_PROBE_SECONDS", .25), \
                    patch.object(compat, "fetch_via", side_effect=fetch), \
                    patch.object(self.control, "request", side_effect=request):
                compat._worker(PORT, lambda: self.now >= 116)
            self.assertTrue(close.is_set() and finished.wait(1))
            self.assertEqual(attempts, ["Relay", "Relay", "Standby1"])
            self.assertEqual(self.control.events.count("set Exit"), 2)
            self.assertEqual(self.control.selected["RelayPool"], "Standby1")
        finally:
            close.set()

    def test_fast_startup_retry_uses_remaining_time_and_original_probe_credentials(self):
        clock = lanes.time
        with patch.object(compat, "time", clock), \
                patch.object(compat, "fetch_via", side_effect=[OSError(), (f"ip={PIN}".encode(), .1)]) as fetch:
            self.assertEqual(compat._probe_address(self.cfg["listeners"][0]), PIN)
        first, second = fetch.call_args_list
        self.assertEqual(first.kwargs["credentials"], second.kwargs["credentials"])
        self.assertAlmostEqual(second.kwargs["total"], first.kwargs["total"] - .4)


if __name__ == "__main__":
    unittest.main()
