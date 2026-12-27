"""Opt-in Windows acceptance test. Uses Git's curl and the Cloudflare trace endpoint.

Uses two disposable loopback SOCKS servers, the packaged CLI and its agent.
No real subscriptions or system proxy changes are required.
"""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "Windows"), str(Path(__file__).resolve().parent)]
from package_check import render, require


def wait(condition, seconds=12):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(.10)
    return False


def run(home, package):
    os.environ["ROUTEBAR_HOME"] = str(home)
    os.environ["CURL_HOME"] = str(home)
    from routebar_win import compat, win32, sysproxy, service, globalgate
    cli = package / "RouteBarCLI.exe"
    compat.CORE = package / "engine" / "mihomo.exe"
    git = Path(shutil.which("git") or "git").resolve().parents[1]
    curl = next((git / d / "bin" / "curl.exe" for d in ("ucrt64", "mingw64")
                 if (git / d / "bin" / "curl.exe").is_file()), None)
    require(curl is not None, "Requires Git for Windows with curl")
    require(not any(Path(p.path) == curl for p in win32.processes() if p.path), "Git curl already running")

    def command(*args, spec=None, fail=False):
        result = subprocess.run([str(cli), *map(str, args)], input=json.dumps(spec).encode() if spec else b"",
                                capture_output=True, cwd=home, timeout=80, creationflags=compat.NO_WINDOW)
        require(result.returncode == int(fail), f"Unexpected result for {args[0]} ({result.returncode})")
        return result.stdout.decode("utf-8").strip()

    def status():
        return json.loads(command("status"))

    def settings():
        return sysproxy.read(), sysproxy.startup(globalgate.RECOVER), sysproxy.startup(service.STARTUP)

    def curl_test(key, port, expected):
        output = home / f"result-{port}"
        (home / ".curlrc").write_text(
            f'url = "{compat.lanes.PROBE}"\noutput = "{output.as_posix()}"\n'
            'silent\nlimit-rate = "80"\nmax-time = "18"\nconnect-timeout = "8"\n', encoding="utf-8")
        command("launch", key)
        observed = set()
        end = time.monotonic() + 22
        while time.monotonic() < end:
            pids = {p.pid for p in win32.processes() if p.path and Path(p.path) == curl}
            if not pids and output.exists():
                break
            for entry in win32.tcp_table():
                if entry.pid in pids and entry.state == win32.ESTABLISHED:
                    observed.add((entry.remote, entry.rport))
            time.sleep(.08)
        require(observed == {("127.0.0.1", port)}, "Unexpected curl TCP route")
        require(output.is_file() and compat.trace_address(output.read_bytes()) == expected, "Exit mismatch")
        print("PASS curl connection and public exit", port, flush=True)

    before = settings()
    ports = [p for p in (18080, 18082, 18180, 18182, 18280, 18282)
             if compat._free(p) and compat._free(p + 1)]
    require(len(ports) >= 2 and not status()["routes"], "Test ports or data folder unavailable")
    a, b = ports[:2]
    with ExitStack() as stack:
        upstreams = []
        for name in ("First", "Last"):
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            folder = home / name
            folder.mkdir()
            upstream = compat.relay.start(compat.CORE, folder, {
                "mode": "direct", "log-level": "silent", "socks-port": port,
                "bind-address": "127.0.0.1", "allow-lan": False, "dns": {"enable": False}})
            stack.callback(compat.stop_core, upstream)
            require(wait(lambda: any(r.pid == upstream.pid and r.lport == port and r.state == win32.LISTEN
                                     for r in win32.tcp_table())), "Test upstream failed")
            upstreams.append(dict(name=name, type="socks5", server="127.0.0.1", port=port))
        image = home / "subscription.png"
        render(json.dumps({"proxies": upstreams}), image)
        command("subscribe-qr", "QA", image)
        feed, = status()["feeds"]
        nodes = {n["name"]: n["id"] for n in feed["nodes"]}
        print("PASS offline QR with two subscription nodes", flush=True)
        stack.callback(command, "stop")
        spec = dict(name="Chain", listenPort=a, relay="node", nodeID=nodes["First"], exitNodeID=nodes["Last"])
        command("create", spec=spec)
        command("verify", a)
        expected = compat.trace_address(compat.fetch_via(a, compat.lanes.PROBE)[0])
        command("create", spec=dict(spec, name="Conflicting"), fail=True)
        require(len(status()["routes"]) == 1, "Explicit port conflict silently reassigned")
        print("PASS subscription relay to subscription exit and port conflict", a, flush=True)
        command("create", spec=dict(name="Manual", listenPort=b, kind="socks5", host="127.0.0.1",
                                    port=upstreams[1]["port"], ip=expected))
        command("verify", b)
        command("assign", curl, a, "--standard")
        app, = status()["apps"]
        key = app["id"]
        command("remove", a, fail=True)
        curl_test(key, a, expected)
        command("switch", key, b)
        command("stop")
        require(not status()["agent"], "Agent failed to stop")
        command("start")
        require(wait(lambda: sum(r["online"] for r in compat.lanes.list_lanes()) == 2, 45), "Restart failed")
        snapshot = status()
        require(snapshot["apps"][0]["port"] == b, "Binding not retained")
        require({x["port"] for x in snapshot["routes"]} == {a,b}, "Listener ports changed")
        curl_test(key, b, expected)
        command("unassign", key)
        command("remove", a)
        command("remove", b)
        require(not status()["apps"] and not status()["routes"], "Removal incomplete")
    require(settings() == before and not status()["agent"], "System settings changed or agent left running")
    require(all(compat._free(p) for p in (a,a+1,b,b+1)), "Listener cleanup incomplete")
    print("PASS restart, reassignment, removal, unchanged settings and clean shutdown")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="routebar-portable-live-") as folder:
        run(Path(folder), ROOT / "dist" / "RouteBar")
