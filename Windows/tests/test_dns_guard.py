"""Offline checks for explicit-proxy launches and real Windows argv parsing."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import apps, dns_guard, guard


class DnsGuard(unittest.TestCase):
    def setUp(self):
        path = Path(HOME.name) / "测试 browser.exe"
        path.touch()
        self.row = dict(id="1234567890abcdef", path=str(path), forced=True, port=18080)
        self.args = dns_guard.flags(18080)
        self.resolver, = [s for s in self.args if s.startswith("--host-resolver-rules=")]
        self.enterContext(patch.object(apps, "load", return_value=[self.row]))
        self.processes = self.enterContext(patch.object(apps.win32, "processes", return_value=[]))
        self.enterContext(patch.object(apps.win32, "tcp_table", return_value=[]))

    def process(self, pid, parent=0):
        return SimpleNamespace(pid=pid, parent=parent, path=self.row["path"])

    def command(self, *args):
        return subprocess.list2cmdline([self.row["path"], *args])

    def status(self, *lines, tun=False):
        self.processes.return_value = [self.process(i + 1) for i in range(len(lines))]
        with patch.object(apps.win32, "command_line", side_effect=lines):
            row, = apps.status(tun=tun)
        return row

    def test_default_for_explicit_proxy_only(self):
        self.assertEqual(self.args, [
            "--proxy-server=http://127.0.0.1:18080",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-quic",
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost, EXCLUDE [::1]"])
        with patch.object(guard, "require_ready", return_value=None), \
                patch.object(apps.subprocess, "Popen") as start, patch.object(apps.threading, "Thread"), \
                patch.object(apps, "_activate") as activate:
            apps.launch(self.row["id"])
            self.assertEqual(start.call_args.args[0], [self.row["path"], *self.args])
            self.row["forced"] = False
            apps.launch(self.row["id"])
            self.assertEqual(start.call_args.args[0], [self.row["path"]])
            self.row.update(forced=True, aumid="demo!app", package="demo", publisher="pub")
            apps.launch(self.row["id"])
            activate.assert_called_once_with("demo!app", subprocess.list2cmdline(self.args))

    def test_local_proxy_flag_is_only_accepted_for_the_verified_antigravity_mode(self):
        args = dns_guard.flags(18080, proxy_local=True)
        self.assertEqual(args[-1], "--proxy-bypass-list=<-loopback>")
        self.assertEqual(dns_guard.check_args(args, 18080, proxy_local=True), (True, True))
        self.assertEqual(dns_guard.check_args(args, 18080), (False, False))
        for bad in (self.args, [*args, args[-1]], [*args, "--no-proxy-server"]):
            self.assertEqual(dns_guard.check_args(bad, 18080, proxy_local=True), (False, False))

    def test_windows_command_line_from_real_process(self):
        # A local process holds the Windows command line open. No browser
        # profile, elevated privileges or network access are needed.
        with subprocess.Popen([sys.executable, "-IB", "-c", "import sys; sys.stdin.read()", *self.args],
                              stdin=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW) as child:
            try:
                self.assertEqual(apps._launch_evidence(self.row, {child.pid: self.process(child.pid)}),
                                 ("matched", "applied"))
            finally:
                child.communicate(timeout=10)

    def test_conflicting_or_missing_resolver_rules(self):
        proxy = apps.flag(18080)
        for args in ([proxy], [proxy, "--", self.resolver], [proxy, "--text=" + self.resolver],
                     [proxy, *self.resolver.split()], [*self.args, self.resolver],
                     [*self.args, "--HOST-RESOLVER-RULES="], [*self.args, "/host-rules=MAP * localhost"],
                     [*self.args, "-host-resolver-rules=EXCLUDE *"]):
            with self.subTest(args=args):
                row = self.status(self.command(*args))
                self.assertEqual((row["launchState"], row["dnsState"]), ("matched", "missing"))
                self.assertIn("DNS", row["warning"])

    def test_conflicting_proxy_or_original_icon(self):
        for args in ([], [self.resolver], [*self.args, "--proxy-bypass-list=*"],
                     ["--single-argument", *self.args], [*self.args, " --no-proxy-server "],
                     [*self.args, "/NO-PROXY-SERVER"], [*self.args, "-proxy-auto-detect"],
                     [*self.args, "--proxy-pac-url=http://localhost"], dns_guard.flags(18082)):
            with self.subTest(args=args):
                row = self.status(self.command(*args))
                self.assertEqual((row["launchState"], row["dnsState"]), ("mismatch", "missing"))

    def test_other_protections_are_required_once_each(self):
        self.assertEqual(self.status(self.command(*reversed(self.args)))["dnsState"], "applied")
        for arg in self.args[1:]:
            with self.subTest(arg=arg):
                partial = [s for s in self.args if s != arg]
                self.assertEqual(self.status(self.command(*partial))["dnsState"], "missing")
                self.assertEqual(self.status(self.command(*self.args, arg))["dnsState"], "missing")
        for arg in ("--enable-quic", " --host-resolver-rules=", "--force-webrtc-ip-handling-policy=default"):
            self.assertEqual(self.status(self.command(*self.args, arg))["dnsState"], "missing")

    def test_every_root_must_match(self):
        ok = self.command(*self.args)
        old = self.command(apps.flag(18080))
        self.assertEqual(self.status(ok, ok)["dnsState"], "applied")
        self.assertEqual(self.status(ok, None)["dnsState"], "unknown")
        self.assertEqual(self.status(old, ok)["dnsState"], "missing")
        self.assertEqual(self.status(None, old)["dnsState"], "missing")
        self.assertEqual(self.status(ok, self.command())["dnsState"], "missing")
        self.processes.return_value = [self.process(1), self.process(2, parent=1)]
        with patch.object(apps.win32, "command_line", return_value=ok) as command:
            row, = apps.status()
            command.assert_called_once_with(1)
            self.assertEqual(row["dnsState"], "applied")

    def test_no_dns_claim_for_other_modes(self):
        self.assertEqual(self.status()["dnsState"], "idle")
        self.assertEqual(self.status(tun=True)["dnsState"], "idle")
        self.assertEqual(self.status(self.command(*self.args), tun=True)["dnsState"], "tun")
        self.row["forced"] = False
        self.assertEqual(self.status(self.command(*self.args))["dnsState"], "unsupported")


if __name__ == "__main__":
    unittest.main()
