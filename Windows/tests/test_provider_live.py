"""Synthetic, offline coverage of the opt-in provider acceptance script."""
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import provider_live as live


def node(name, index=0, **extra):
    return {"name": name, "id": f"secret-id-{index}", "kind": "trojan", "insecure": False, **extra}


class SyntheticApp:
    ports = (18300, 18302)

    def __init__(self, outcomes):
        self.outcomes = iter(outcomes)
        self.nodes = [node(f"secret-name-{i}", i) for i in range(len(outcomes))]
        self.apps, self.routes, self.checks = [], [], []

    def command(self, action, *args, data=b""):
        if action == "subscribe":
            assert args == ("QA",) and data == b"secret"
        elif action == "unassign":
            self.apps.clear()
        elif action == "remove":
            self.routes.remove({"port": args[0]})
        else:
            raise AssertionError("unexpected CLI action")

    def create(self, candidate, port):
        self.routes.append({"port": port})
        result = next(self.outcomes)
        if not result:
            raise live.Failure("portable verify failed")
        return result

    def check_app(self, port, expected):
        self.apps = [{"id": "secret-id", "port": port}]
        self.checks.append((port, expected))

    def status(self):
        return {"feeds": [{"refreshable": False, "nodes": self.nodes}],
                "apps": self.apps, "routes": self.routes}


class TestProviderLive(unittest.TestCase):
    def test_local_yaml_only(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, ROUTEBAR_HOME=temp):
            path = Path(temp) / "synthetic.yaml"
            for content in [b"HTTPS://secret.invalid/auth", b"http://secret.invalid", b"proxies: []",
                            b"proxies: &p []\ncopy: *p", b"x" * (4 * 1024 * 1024 + 1), b"\xff"]:
                path.write_bytes(content)
                with self.assertRaises(live.Failure) as result:
                    live.profile_bytes(path)
                self.assertNotIn("secret", str(result.exception))
            raw = b"proxies:\n  - {name: Demo, type: socks5, server: example.invalid, port: 1080}\n"
            path.write_bytes(raw)
            self.assertEqual(live.profile_bytes(path), raw)
            with self.assertRaises(live.Failure):
                live.local_file(Path(r"\\example.invalid\share\profile.yaml"))

    def test_select_distinct_regions_and_skip_insecure(self):
        nodes = [node("套餐剩余流量"), node("香港 01"), node("HK02"), node("日本"),
                 node("🇩🇪", insecure=True), node("US01", kind="secret"), node("New York 🇺🇸")]
        self.assertEqual(live.select(nodes, 3), [nodes[1], nodes[3], nodes[6]])
        self.assertEqual(live.select(nodes, 4)[-1], nodes[2])

    def test_failed_and_same_exits_retried_with_no_secret_output(self):
        app = SyntheticApp([None, "192.0.2.1", "192.0.2.1", "192.0.2.2"])
        with redirect_stdout(StringIO()) as log:
            self.assertEqual(live.exercise(app, b"secret", 4), 0)
        self.assertEqual(app.checks, [(18300, "192.0.2.1"), (18302, "192.0.2.2")])
        self.assertFalse(app.apps or app.routes)
        self.assertIn("distinct_public_exits=True", log.getvalue())
        self.assertNotIn("secret", log.getvalue())
        self.assertNotIn("192.0.2", log.getvalue())

    def test_attempt_cap_and_partial_success(self):
        app = SyntheticApp(["192.0.2.1", "192.0.2.1", "192.0.2.2"])
        with redirect_stdout(StringIO()) as log:
            self.assertEqual(live.exercise(app, b"secret", 2), 2)
            self.assertEqual(live.exercise(SyntheticApp([None]), b"secret", 1), 1)
        self.assertFalse(app.apps or app.routes)
        self.assertNotIn("distinct_public_exits=True", log.getvalue())

    def test_callback_only_for_live_pair(self):
        def check_pair(api, expected):
            self.assertEqual(expected, {18300: "192.0.2.1", 18302: "192.0.2.2"})
            self.assertEqual(api.apps[0]["port"], 18302)
            self.assertEqual(len(api.routes), 2)

        callback = Mock(side_effect=check_pair)
        app = SyntheticApp(["192.0.2.1", "192.0.2.2"])
        with redirect_stdout(StringIO()):
            self.assertEqual(live.exercise(app, b"secret", 2, callback), 0)
            self.assertEqual(live.exercise(SyntheticApp(["192.0.2.1"]), b"secret", 1, callback), 2)
        callback.assert_called_once()
        self.assertFalse(app.apps or app.routes)

    def test_cli_stdin_and_redaction(self):
        api = object.__new__(live.Portable)
        api.cli, api.home = Path("fake.exe"), Path(".")
        with patch.object(subprocess, "run", return_value=Mock(returncode=1, stderr=b"secret")) as run:
            with self.assertRaises(live.Failure) as result:
                api.command("subscribe", "QA", data=b"secret")
        self.assertNotIn("secret", str(result.exception))
        self.assertNotIn("secret", repr(run.call_args.args))
        self.assertEqual(run.call_args.kwargs["input"], b"secret")

    def test_shutdown_on_application_failure(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, ROUTEBAR_HOME=temp):
            from routebar_win import agent
            api = Mock(ports=())
            with (patch.object(live, "Portable", return_value=api),
                  patch.object(live, "settings", return_value=()),
                  patch.object(live, "profile_bytes", return_value=b"secret"),
                  patch.object(live, "exercise", side_effect=live.Failure("curl public exit mismatch")),
                  patch.object(agent, "running", side_effect=[True, False]),
                  patch.object(agent, "stop") as stop, redirect_stdout(StringIO())):
                with self.assertRaises(live.Failure):
                    live.run(Path(temp), None, None, 2)
            api.command.assert_called_once_with("stop")
            stop.assert_called_once()


if __name__ == "__main__":
    unittest.main()
