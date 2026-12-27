"""Offline fixtures. No real executables, process inspection, network or elevation."""
from contextlib import ExitStack
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tun_clients as probe

DEST = "1.1.1.1"
EXITS = ("8.8.8.8", "8.8.4.4")


def link(pid, host=DEST, port=443):
    return SimpleNamespace(pid=pid, state=5, remote=host, rport=port)


class Clients(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.paths = (self.root / "测试 应用" / "curl.exe", self.root / "Git" / "curl.exe")
        for exe in self.paths:
            exe.parent.mkdir()
            exe.touch()
        self.children = []
        for index, address in enumerate(EXITS, 1):
            child = Mock(pid=index, returncode=0)
            child.poll.side_effect = [None, 0, 0]
            child.communicate.return_value = (address.encode(), None)
            self.children.append(child)
        self.start = stack.enter_context(patch.object(probe.subprocess, "Popen", side_effect=self.children))
        self.table = Mock(return_value=[link(1), link(2), link(99, "127.0.0.1")])
        self.admin = Mock(return_value=False)
        self.compat = SimpleNamespace(lanes=SimpleNamespace(PROBE="test-probe"), trace_address=bytes.decode)
        module = SimpleNamespace(compat=self.compat, win32=SimpleNamespace(tcp_table=self.table, ESTABLISHED=5),
                                 force=SimpleNamespace(elevated=self.admin))
        stack.enter_context(patch.dict(sys.modules, {"routebar_win": module}))
        stack.enter_context(patch.object(probe.time, "sleep"))

    def run_pair(self):
        probe.probe_pair(self.paths, EXITS, DEST, self.root)

    def test_no_proxy_setup_and_overlapping_sockets(self):
        with patch.dict(os.environ, {"HTTPS_PROXY": "secret", "http_proxy": "secret", "ALL_PROXY": "secret",
                                     "NO_PROXY": "secret", "CURL_HOME": "secret", "SSLKEYLOGFILE": "secret"}):
            self.run_pair()
        self.assertEqual(self.start.call_count, 2)
        for call, exe in zip(self.start.call_args_list, self.paths):
            args = call.args[0]
            self.assertEqual(args[:7], [exe.resolve(), "-q", "--noproxy", "*", "--ipv4", "--resolve",
                                        f"www.cloudflare.com:443:{DEST}"])
            self.assertNotIn("--proxy", args)
            self.assertEqual(args[-1], "test-probe")
            self.assertNotIn("secret", call.kwargs["env"].values())
            self.assertEqual(call.kwargs["stderr"], probe.subprocess.DEVNULL)
        for child in self.children:
            child.kill.assert_not_called()
            child.stdout.close.assert_called_once()

    def test_sockets_in_different_samples_never_count_as_concurrent(self):
        self.table.side_effect = [[link(1)], [link(2)]]
        for child in self.children:
            child.poll.side_effect = [None, None, 0, 0]
        with self.assertRaisesRegex(probe.Failure, "simultaneously"):
            self.run_pair()

    def test_unexpected_peer_rejected_even_when_both_destinations_seen(self):
        self.table.return_value.append(link(2, "127.0.0.1", 18080))
        with self.assertRaisesRegex(probe.Failure, "unexpected curl TCP destination"):
            self.run_pair()

    def test_wrong_public_exit(self):
        self.children[1].communicate.return_value = (EXITS[0].encode(), None)
        with self.assertRaisesRegex(probe.Failure, "exit mismatch"):
            self.run_pair()

    def test_parse_error_redacted(self):
        self.compat.trace_address = Mock(side_effect=ValueError("credential " + EXITS[0]))
        with self.assertRaises(probe.Failure) as caught:
            self.run_pair()
        self.assertEqual(str(caught.exception), "invalid TUN probe response")

    def test_spawn_failure_reaps_first_and_does_not_print_command(self):
        self.start.side_effect = [self.children[0], OSError("credential " + DEST)]
        with self.assertRaises(probe.Failure) as caught:
            self.run_pair()
        self.assertEqual(str(caught.exception), "TUN client setup or execution failed")
        self.children[0].kill.assert_called_once()
        self.children[0].wait.assert_called_once_with(timeout=2)

    def test_timeout_reaps_both(self):
        for child in self.children:
            child.poll.side_effect = None
            child.poll.return_value = None
        with patch.object(probe.time, "monotonic", side_effect=[0, 23]), \
                self.assertRaisesRegex(probe.Failure, "timeout"):
            self.run_pair()
        for child in self.children:
            child.kill.assert_called_once()
            child.wait.assert_called_once_with(timeout=2)

    def test_bad_inputs_or_elevated_host_do_not_spawn(self):
        for clients, exits, ip in [(self.paths, EXITS, "127.0.0.1"), (self.paths, EXITS, "::1"),
                                   (self.paths, EXITS, DEST + ",extra"),
                                   (self.paths, EXITS[:1] * 2, DEST), (self.paths[:1] * 2, EXITS, DEST)]:
            with self.assertRaises(probe.Failure):
                probe.probe_pair(clients, exits, ip, self.root)
        self.admin.return_value = True
        with self.assertRaisesRegex(probe.Failure, "without elevation"):
            self.run_pair()
        self.start.assert_not_called()


if __name__ == "__main__":
    unittest.main()
