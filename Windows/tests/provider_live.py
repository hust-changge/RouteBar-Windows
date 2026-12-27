"""Opt-in live Windows test for an authorized, already downloaded Clash profile.

Use python -IB Windows/tests/provider_live.py --profile PATH --package dist/RouteBar
Only contact the chosen proxies and the normal HTTPS exit probe. The profile is
sent on stdin, never fetched by URL or logged. Exit 0 requires two distinct exits,
2 means only one exit was confirmed, and 1 means no success or a test error.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "Windows"))
REGIONS = (
    r"香港|Hong\s*Kong|🇭🇰|\bHK", r"日本|东京|東京|Japan|Tokyo|🇯🇵|\bJP",
    r"新加坡|狮城|Singapore|🇸🇬|\bSG", r"美国|美國|United States|🇺🇸|\bUS",
    r"台湾|台灣|臺灣|Taiwan|🇹🇼|\bTW", r"韩国|韓國|Korea|🇰🇷|\bKR",
    r"英国|英國|London|🇬🇧|\b(?:GB|UK)", r"德国|德國|Germany|🇩🇪|\bDE",
)
KINDS = frozenset(("ss", "vmess", "vless", "trojan", "anytls", "hysteria2", "http", "socks5"))


class Failure(Exception):
    """Only pass fixed diagnostic labels here. Never pass CLI output or exceptions."""


def require(ok, message):
    if not ok:
        raise Failure(message)


def local_file(path):
    """Reject network shares, devices, mapped drives and URL-like input."""
    require("://" not in str(path) and str(path).lower().endswith((".yaml", ".yml")),
            "profile must be a local .yaml or .yml file")
    def check(candidate):
        require(re.fullmatch(r"[a-zA-Z]:", candidate.drive)
                and ctypes.windll.kernel32.GetDriveTypeW(candidate.anchor) in (2, 3, 6),
                "profile must be on a local drive")
    path = Path(os.path.abspath(path))
    check(path)
    path = path.resolve()
    check(path)
    require(path.is_file(), "profile file unavailable")
    return path


def profile_bytes(path):
    from routebar_win import compat
    maximum = compat.subscriptions.MAX_BYTES
    with local_file(path).open("rb") as source:
        raw = source.read(maximum + 1)
    require(0 < len(raw) <= maximum, "invalid profile size")
    try:
        text = raw.decode("utf-8-sig").strip()
        # The CLI accepts URLs too. Reject them *before* passing anything to it.
        if text.lower().startswith(("https:", "http:")) or not compat._yaml_nodes(text):
            raise ValueError
    except Exception:
        raise Failure("expected local UTF-8 Clash YAML with top-level proxies") from None
    return raw


def select(nodes, limit):
    """Try one node from each region first. Never select certificate bypasses."""
    first, later, seen = [], [], set()
    for node in nodes:
        label = node["name"]
        if node["insecure"] or node["kind"] not in KINDS or re.search(
                r"剩余|剩餘|流量|过期|到期|官网|套餐|重置|公告|expire|traffic", label, re.I):
            continue
        region = next((idx for idx, pattern in enumerate(REGIONS)
                       if re.search(pattern, label, re.I)), None)
        (first if region not in seen else later).append(node)
        seen.add(region)
    return (first + later)[:limit]


class Portable:
    def __init__(self, home, package):
        from routebar_win import compat, win32
        self.home = home
        self.cli = package / "RouteBarCLI.exe"
        require(self.cli.is_file(), "portable CLI missing")
        require(compat.DATA == home and not any(home.iterdir()), "isolated home required")
        git = shutil.which("git")
        require(git, "Git for Windows missing")
        root = Path(git).resolve().parents[1]
        self.curl = next((root / d / "bin/curl.exe" for d in ("ucrt64", "mingw64")
                          if (root / d / "bin/curl.exe").is_file()), None)
        require(self.curl, "Git curl missing")
        require(not self.curl_pids(win32), "Git curl already in use")
        ports = [p for p in range(18300, 18320, 2) if compat._free(p) and compat._free(p + 1)]
        require(len(ports) >= 2, "two free port pairs required")
        self.ports = ports[:2]

    def command(self, action, *args, data=b""):
        try:
            result = subprocess.run([str(self.cli), action, *map(str, args)], cwd=self.home, input=data,
                                    capture_output=True, timeout=80, creationflags=subprocess.CREATE_NO_WINDOW)
        except subprocess.TimeoutExpired:
            raise Failure(f"timeout at {action}") from None
        require(result.returncode == 0, f"portable {action} failed")
        return result.stdout

    def status(self):
        result = json.loads(self.command("status"))
        require(not result["issue"] and result["engine"], "invalid portable state or missing engine")
        return result

    def create(self, node, port):
        from routebar_win import compat
        spec = dict(name=f"Provider {port}", listenPort=port, exitNodeID=node["id"])
        self.command("create", data=json.dumps(spec).encode())
        self.command("verify", port)
        try:
            body, _ = compat.fetch_via(port, compat.lanes.PROBE)
            return compat.trace_address(body)
        except Exception:
            raise Failure("HTTPS probe failed") from None

    def curl_pids(self, win32):
        return {p.pid for p in win32.processes() if p.path and Path(p.path) == self.curl}

    def check_app(self, port, expected):
        from routebar_win import compat, win32
        rows = self.status()["apps"]
        if rows:
            self.command("switch", rows[0]["id"], port)
        else:
            self.command("assign", self.curl, port, "--standard")
        app, = self.status()["apps"]
        require(app["port"] == port, "binding not retained")
        require(not self.curl_pids(win32), "Git curl already in use")
        output = self.home / f"trace-{port}"
        (self.home / ".curlrc").write_text(
            f'url = "{compat.lanes.PROBE}"\noutput = "{output.as_posix()}"\n'
            'silent\nlimit-rate = "80"\nmax-time = "18"\nconnect-timeout = "8"\n',
            encoding="utf-8")
        self.command("launch", app["id"])
        observed = set()
        end = time.monotonic() + 22
        while time.monotonic() < end:
            pids = self.curl_pids(win32)
            if not pids and output.exists():
                break
            for entry in win32.tcp_table():
                if entry.pid in pids and entry.state == win32.ESTABLISHED:
                    observed.add((entry.remote, entry.rport))
            time.sleep(.08)
        require(not self.curl_pids(win32), "curl did not exit")
        require(observed == {("127.0.0.1", port)}, "unexpected or unobserved curl TCP route")
        try:
            actual = compat.trace_address(output.read_bytes())
        except Exception:
            raise Failure("curl probe response missing or invalid") from None
        require(actual == expected, "curl public exit mismatch")


def exercise(api, raw, limit, on_pair=None):
    """Call on_pair(api, {port: public_ip}) while curl is bound to the second exit."""
    api.command("subscribe", "QA", data=raw)
    feed, = api.status()["feeds"]
    require(not feed["refreshable"], "non-static subscription")
    candidates = select(feed["nodes"], limit)
    print(f"Imported={len(feed['nodes'])} candidates={len(candidates)}", flush=True)
    require(candidates, "no supported candidates with certificate checking")
    confirmed = {}
    for number, node in enumerate(candidates, 1):
        port = api.ports[len(confirmed)]
        label = f"candidate={number} protocol={node['kind']}"
        try:
            address = api.create(node, port)
        except Failure as exc:
            print("SKIP", label, exc, flush=True)
            if any(r["port"] == port for r in api.status()["routes"]):
                api.command("remove", port)
            continue
        if address in confirmed.values():
            print("SKIP", label, "same public exit", flush=True)
            api.command("remove", port)
            continue
        api.check_app(port, address)
        confirmed[port] = address
        print("PASS", label, "curl TCP route and exit", flush=True)
        if len(confirmed) == 2:
            if on_pair is not None:
                on_pair(api, confirmed.copy())
            break
    print(f"Confirmed={len(confirmed)} distinct_public_exits={len(confirmed) == 2}", flush=True)
    if confirmed:
        app, = api.status()["apps"]
        api.command("unassign", app["id"])
        for port in api.ports[:len(confirmed)]:
            api.command("remove", port)
    return {2: 0, 1: 2, 0: 1}[len(confirmed)]


def settings():
    from routebar_win import globalgate, service, sysproxy
    return sysproxy.read(), sysproxy.startup(globalgate.RECOVER), sysproxy.startup(service.STARTUP)


def run(home, profile, package, limit, on_pair=None):
    os.environ.update(ROUTEBAR_HOME=str(home), CURL_HOME=str(home))
    from routebar_win import agent, compat
    raw = profile_bytes(profile)
    api = Portable(home, package)
    before = settings()
    try:
        return exercise(api, raw, limit, on_pair)
    finally:
        try:
            api.command("stop")
        finally:
            # Fallback after a packaged CLI failure. agent.stop uses this test's home only.
            if agent.running():
                agent.stop()
            require(not agent.running(), "test agent still active")
            require(all(compat._free(p) for port in api.ports for p in (port, port + 1)),
                    "test ports still occupied")
            require(settings() == before, "system proxy or startup entries changed")
            print("PASS clean shutdown and unchanged settings", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--package", type=Path, default=ROOT / "dist/RouteBar")
    parser.add_argument("--limit", type=int, choices=range(1, 13), default=6)
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="routebar-provider-") as folder:
            return run(Path(folder).absolute(), args.profile, args.package.absolute(), args.limit)
    except Failure as exc:
        print("FAIL", exc)
    except (Exception, KeyboardInterrupt) as exc:
        print("FAIL", type(exc).__name__)  # Sensitive data may be embedded in exception text.
    return 1


if __name__ == "__main__":
    sys.exit(main())
