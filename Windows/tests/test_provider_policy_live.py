"""Offline fixtures for concurrent per-path provider probes. No real processes."""
from contextlib import nullcontext, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import provider_policy_live as policy


class TestProviderPolicyLive(unittest.TestCase):
    def test_initial_and_swapped_with_a_temporary_curl(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, SystemRoot=temp):
            root = Path(temp)
            api = SimpleNamespace(home=root, cli=root / "RouteBarCLI.exe", curl=root / "git/curl.exe")
            core = root / "engine/mihomo.exe"
            for path in (core, root / "System32/curl.exe", api.curl):
                path.parent.mkdir()
                path.touch()
            expected = {18300: "192.0.2.1", 18302: "192.0.2.2"}
            with patch.object(policy, "probe") as probe, redirect_stdout(StringIO()) as output:
                policy.on_pair(api, expected)
            self.assertEqual([c.args[3] for c in probe.call_args_list], [(18300, 18302), (18302, 18300)])
            for call in probe.call_args_list:
                self.assertEqual(call.args[0], core)
                copy, git = call.args[2]
                self.assertEqual(copy.name, git.name)
                self.assertNotEqual(copy, git)
                self.assertFalse(copy.exists())
                self.assertEqual(call.args[4], expected)
            self.assertNotIn("192.0.2", output.getvalue())
            self.assertNotIn(str(root), output.getvalue())
            with self.assertRaises(policy.Failure):
                policy.on_pair(api, {18300: "A", 18302: "A"})

    def test_tcp_overlap_and_no_bypass(self):
        def connection(pid, port):
            return SimpleNamespace(state=5, remote=policy.LOOP, pid=pid, rport=port, lport=54000)

        rows = [connection(1, 53000), connection(2, 53000), connection(3, 18300), connection(3, 18302)]
        for table, error in ((rows, None), (rows[1:], "overlapping"), (rows[:-1], "upstream"),
                             (rows + [connection(2, 19010)], "bypassed"),
                             (rows + [connection(3, 19010)], "destination")):
            with self.subTest(error=error), patch.object(policy.time, "sleep"):
                win32 = SimpleNamespace(ESTABLISHED=5, tcp_table=lambda: table)
                core = Mock(pid=3, poll=Mock(return_value=None))
                clients = [Mock(pid=p, poll=Mock(side_effect=[None, 0, 0])) for p in (1, 2)]
                with (self.assertRaisesRegex(policy.Failure, error) if error else nullcontext()):
                    policy.observe(core, clients, 53000, (18300, 18302), win32)

    def test_same_listener_and_mismatched_exit(self):
        core = Mock(pid=3, poll=Mock(return_value=None))
        clients = (Path("one/curl.exe"), Path("two/curl.exe"))
        children = [Mock(pid=i, returncode=0, communicate=Mock(return_value=(b"same",))) for i in (1, 2)]
        force = SimpleNamespace(launch=Mock(return_value=(core, 53000)),
                                process=Mock(side_effect=[nullcontext(p) for p in children]))
        fake = SimpleNamespace(compat=SimpleNamespace(lanes=SimpleNamespace(PROBE="https://example.invalid"),
                                                      trace_address=lambda _: "A"), win32=Mock())
        with (patch.dict(sys.modules, {"force_live": force, "routebar_win": fake}),
              patch.object(policy, "observe") as observe, self.assertRaisesRegex(policy.Failure, "mismatch")):
            policy.probe(Path("mihomo.exe"), Path("."), clients, (18300, 18302), {18300: "A", 18302: "B"})
        observe.assert_called_once_with(core, children, 53000, (18300, 18302), fake.win32)
        for call in force.process.call_args_list:
            self.assertEqual(call.args[0][1], "-q")
            self.assertIn("http://127.0.0.1:53000", call.args[0])


if __name__ == "__main__":
    unittest.main()
