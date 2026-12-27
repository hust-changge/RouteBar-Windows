"""Manual end-to-end check with the real core. Uses an isolated data folder.

Starts a local SOCKS5 server that exits through this machine's own connection,
then drives the full lane lifecycle. Never touches the system proxy.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

home = tempfile.mkdtemp(prefix="routebar-live-")
os.environ["ROUTEBAR_HOME"] = home
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import agent, apps, compat, globalgate, service, win32  # noqa: E402
lanes = compat.lanes

SOCKS = 28111


def upstream():
    cfg = {"allow-lan": False, "bind-address": "127.0.0.1", "mode": "direct", "log-level": "silent",
           "socks-port": SOCKS, "dns": {"enable": False}, "tun": {"enable": False}}
    child = compat.relay.start(compat.CORE, home, cfg)
    until = time.time() + 8
    while compat._free(SOCKS) and time.time() < until:
        time.sleep(.1)
    return child


def step(name, ok):
    print(("PASS " if ok else "FAIL ") + name, flush=True)
    if not ok:
        raise SystemExit(1)


def state(port):
    return next(r for r in lanes.list_lanes() if r["port"] == port)["online"]


def wait(fn, seconds):
    until = time.time() + seconds
    while time.time() < until:
        if fn():
            return True
        time.sleep(.2)
    return False


up = upstream()
try:
    # Learn this machine's address through the same upstream.
    cfg = {"mode": "global", "log-level": "silent", "bind-address": "127.0.0.1", "port": SOCKS + 1,
           "dns": {"enable": False}}
    probe = compat.relay.start(compat.CORE, home, dict(cfg, mode="direct"))
    time.sleep(2)
    ip = compat.trace_address(compat.fetch_via(SOCKS + 1, lanes.PROBE)[0])
    compat.stop_core(probe)
    step("public address found", bool(ip))

    spec = dict(name="测试线路", kind="socks5", host="127.0.0.1", port=SOCKS, ip="1.1.1.1", user="", password="")
    try:
        service.perform("create", spec=spec)
        step("wrong address rejected", False)
    except service.ERRORS as exc:
        step("wrong address rejected: " + str(exc), not lanes.list_lanes())

    began = time.time()
    print(service.perform("create", spec=dict(spec, ip=ip)))
    port = lanes.list_lanes()[0]["port"]
    step(f"lane created in {time.time() - began:.1f}s on {port}", state(port))
    folder = lanes._folder(port)
    raw = (folder / "config.yaml").read_text() + (folder / "lane.json").read_text()
    step("saved files are sealed", ip not in raw and "socks5" not in raw)
    step("latency " + service.perform("latency", port=port), True)
    print(service.perform("verify", port=port))

    core = next(r.pid for r in win32.tcp_table() if r.lport == port and r.state == win32.LISTEN)
    pipes = [p for p in os.listdir(r"\\.\pipe") if p.startswith("routebar-")]
    foreign = win32.Pipe(pipes[0]); foreign.pid = os.getpid()
    try:
        foreign.request("GET", "/proxies"); step("foreign pipe owner refused", False)
    except PermissionError:
        step("foreign pipe owner refused", True)

    compat.stop_core(up)
    began = time.time()
    step("upstream loss detected", wait(lambda: not state(port), 45))
    print(f"     after {time.time() - began:.1f}s")
    up = upstream()
    step("lane recovers by itself", wait(lambda: state(port), 30))

    os.system(f"taskkill /F /PID {core} >nul 2>&1")
    step("killed core is replaced and verified", wait(
        lambda: state(port) and any(r.lport == port and r.pid != core and r.state == win32.LISTEN
                                    for r in win32.tcp_table()), 40))

    globalgate._load(port, list(globalgate.LAN), [])
    step("gateway verified on 17895", globalgate._bound())
    globalgate.PROFILE.unlink()
    step("gateway stops", wait(lambda: not globalgate._bound(), 8))

    pid = compat._read(agent.INFO)["pid"]
    os.system(f"taskkill /F /PID {pid} >nul 2>&1")
    step("agent crash closes the entrance", wait(lambda: not any(
        r.lport == port and r.state == win32.LISTEN for r in win32.tcp_table()), 5))
    step("status is offline without agent", not state(port))
    print(service.perform("verify", port=port))
    step("lane restored after agent restart", state(port))
    print(service.perform("remove", port=port))
    step("lane removed", not lanes.list_lanes() and not folder.exists())
finally:
    compat.stop_core(up)
    agent.stop()
    step("agent stopped", not agent.running())
