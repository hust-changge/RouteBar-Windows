"""Explicit Windows TUN sessions. Never elevate the GUI, agent or selected applications.

A standard user requests a session for a frozen set of verified bindings. A
separate administrator process reconstructs the policy, owns one core and
exits on stop or agent loss. The ticket is never replayed at login. If the
helper crashes, the remaining ticket blocks accidental unprotected launches.
"""
import contextlib
import ctypes
from ctypes import wintypes as w
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

from . import VERSION, agent, apps, compat, globalgate, route_guard, win32
from .compat import DATA, lanes
from .force_policy import DEVICE, build_policy
from .tun_evidence import collect

REQUEST = DATA / "force.json"
HOST = DATA / "force.lock"
READY = DATA / "force.ready"
STOP = DATA / "force.stop"
PROOF = DATA / "force.proof"
_ERROR = lanes._Error
# SHA-256 of the unpacked v1.19.35 Windows x64 core from fetch_engine.py.
ENGINE_SHA256 = "c9fd94ddd922bbf0151d046f3b3db4f4be02da9f8bfc32cf288acde0cd507f27"


def _need(condition, message):
    if not condition:
        raise _ERROR(message)


def elevated():
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def _held(path):
    try:
        with path.open("rb") as stream:
            win32.flock(stream, win32.LOCK_SH | win32.LOCK_NB)
    except FileNotFoundError:
        return False
    except BlockingIOError:
        return True
    return False


def _interface():
    luid, index = ctypes.c_ulonglong(), w.DWORD()
    ip = win32.iphlp
    if ip.ConvertInterfaceAliasToLuid(ctypes.c_wchar_p(DEVICE), ctypes.byref(luid)):
        return None
    if ip.ConvertInterfaceLuidToIndex(ctypes.byref(luid), ctypes.byref(index)):
        return None
    return index.value


def _outbound(ip):
    addr = int.from_bytes(ipaddress.IPv4Address(ip).packed, "little")
    best = w.DWORD()
    if win32.iphlp.GetBestInterface(w.DWORD(addr), ctypes.byref(best)):
        return None
    return best.value


def _routed(probe=None):
    # Query the route table, without sending a packet. Check both IPv4 halves.
    idx = _interface()
    if not idx:
        return False
    if probe and _outbound(probe) != idx:
        return False
    for network in ipaddress.IPv4Network("0.0.0.0/0").subnets():
        # A representative unicast address in each /1, away from the
        # loopback, private and multicast blocks. No DNS or network I/O.
        sample = network[network.num_addresses // 4 + 1]
        target = _outbound(sample)
        if not target or (target == idx) != (not probe):
            return False
    return True


def probe_targets():
    """Only public IPv4 records of the product's existing HTTPS exit check."""
    results = socket.getaddrinfo("www.cloudflare.com", 443, socket.AF_INET, socket.SOCK_STREAM)
    answers = {ipaddress.IPv4Address(item[4][0]) for item in results}
    return [str(ip) for ip in sorted(answers) if ip.is_global and not ip.is_multicast and not ip.is_reserved]


def _scope_probe(config, destination):
    _need(destination in probe_targets(), "测试地址已变化，未启动 TUN。")
    # Preserve the pre-existing upstream for any unmatched flow to this IP.
    # A VPN can own both /1 routes even though the physical NIC owns /0.
    config["interface-name"] = route_guard.alias(_outbound(destination))
    # Empty v6 route lists can implicitly install ::/0 on dual-stack Windows.
    config["ipv6"] = False
    config["tun"].update({"inet6-address": [], "auto-detect-interface": False,
                          "route-address": [destination + "/32"]})


def _evidence(controller, paths, destination, seen):
    """Keep only matches, never log the connection list, IPs or process names."""
    data = json.loads(controller.request("GET", "/connections", timeout=2))
    collect(data, paths, {destination}, seen)


def _system_clear():
    state = globalgate.status()
    return not (state["owned"] or state["note"])


def _bindings():
    rows = apps.load()
    _need(not any(row.get("strict", False) is not False for row in rows), "强制分流与严格保护不兼容，请先检查应用的保护模式。")
    try:
        # Reject UNC paths, device paths and unsupported records before any file access.
        build_policy(rows)
        result = []
        for row in rows:
            latest = apps._latest(row["path"])
            _need(latest.is_file() and latest.resolve() == latest, "绑定程序已移动或路径无效，请重新添加。")
            _need(not latest.is_relative_to(Path(os.environ["SYSTEMROOT"])), "不能接管系统程序。")
            result.append(dict(path=str(latest), port=row["port"]))
        return result, build_policy(result)
    except ValueError as exc:
        raise _ERROR(str(exc)) from None


def _digest(bindings):
    return hashlib.sha256(json.dumps(bindings, sort_keys=True).encode()).hexdigest()


def _missing(ports, pid):
    processes = {p.pid for p in win32.processes() if p.parent == pid and p.path and Path(p.path) == compat.CORE}
    table = {(t.lport, t.pid) for t in win32.tcp_table()
             if t.state == win32.LISTEN and t.local == lanes.LOOPBACK and t.pid in processes}
    return {p for p in ports if not any((p, owner) in table and (p + 1, owner) in table for owner in processes)}


def _guard(controller, ports, pid, blocked):
    missing = _missing(ports, pid)
    for port in sorted(missing - blocked):
        compat._choose(controller, f"Guard{port}", "REJECT")
    for port in sorted(blocked - missing):
        compat._choose(controller, f"Guard{port}", f"Lane{port}")
    return missing


def _check_full_network():
    conflict = route_guard.reason()
    _need(not conflict, conflict)


def _preflight():
    from . import guard
    guard.require_clear()
    rows, config = _bindings()
    _need(compat.CORE.is_file(), "请使用带有完整内核的 RouteBar 程序目录。")
    with compat.CORE.open("rb") as stream:
        _need(hashlib.file_digest(stream, "sha256").hexdigest() == ENGINE_SHA256,
              "内核版本或文件校验不匹配。请从完整便携包重新解压。")
    _need(_system_clear(), "请先关闭系统代理或 PAC，并确认未使用其他 VPN 或 TUN。")
    _need(not _interface(), "RouteBarTun 网卡已存在。请先检查其他会话。")
    _need(not any(row["running"] for row in apps.status()), "请先退出所有已绑定应用及后台进程。")
    _need(agent.running(), "请先启动 RouteBar 后台线路。")
    info = compat._read(agent.INFO)
    _need(info.get("version") == VERSION, "后台版本已变化，请重新启动线路。")
    ports = {row["port"] for row in rows}
    routes = lanes.list_lanes()
    _need(not any(r.get("physicalExit") and r["port"] in ports for r in routes),
          "物理网卡出口与全网 TUN 不兼容。请先调整应用线路。")
    online = {r["port"] for r in routes if r["online"]}
    _need(ports <= online and not _missing(ports, info["pid"]), "绑定线路尚未就绪，请重新核验出口。")
    return rows, config, info["pid"]


def status():
    try:
        if not REQUEST.exists() and not _held(HOST):
            return dict(state="off", enabled=False, locked=False, count=0)
        if _held(READY) and _held(HOST) and not STOP.exists() and _system_clear():
            ticket = compat._read(REQUEST)
            bindings, _ = _bindings()
            if (_routed(ticket.get("probe")) and ticket["digest"] == _digest(bindings) and agent.running()
                    and compat._read(agent.INFO)["pid"] == ticket["agent"]):
                missing = _missing({r["port"] for r in bindings}, ticket["agent"])
                return dict(state="degraded" if missing else "active", enabled=True, probeOnly=bool(ticket.get("probe")),
                            unavailable=sorted(missing), locked=True, count=len(bindings))
    except (OSError, ValueError, KeyError, TypeError, _ERROR):
        pass
    return dict(state="pending", enabled=False, locked=True, count=0)


def check():
    _check_full_network()
    rows, config, _ = _preflight()
    with tempfile.TemporaryDirectory(prefix="routebar.check.") as tmp:
        try:
            result = subprocess.run([compat.CORE, "-t", "-d", tmp, "-f", "-"], cwd=tmp,
                                    input=json.dumps(config, ensure_ascii=False).encode(), timeout=10,
                                    env=compat._environment(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    creationflags=compat.NO_WINDOW)
        except subprocess.TimeoutExpired:
            raise _ERROR("内核配置检查超时，未启用强制分流。") from None
        _need(result.returncode == 0, "当前内核不支持这组强制分流规则。")
    return f"已检查 {len(rows)} 个程序的路径、入口及内核配置。未启用 TUN。"


def _prepare(probe=None):
    _need(not status()["locked"], "强制分流会话尚未结束，请先关闭。")
    if not probe:
        _check_full_network()
    rows, _, pid = _preflight()
    for path in (HOST, READY):
        path.touch()
    if probe:
        PROOF.touch()
    STOP.unlink(missing_ok=True)
    token = secrets.token_hex(16)
    compat._write(REQUEST, dict(token=token, digest=_digest(rows), agent=pid, probe=probe,
                                originalInterface=_outbound(probe) if probe else None))
    return token


def _matching(token):
    if STOP.exists():
        return False
    try:
        return compat._read(REQUEST)["token"] == token
    except (OSError, ValueError, KeyError, TypeError):
        return False


def _drain(controller, child):
    if child.poll() is None:
        # Ask mihomo to remove its own routes before closing the job.
        with contextlib.suppress(Exception):
            controller.request("PATCH", "/configs", {"tun": {"enable": False}}, timeout=3)
            until = time.monotonic() + 2
            while _interface() and time.monotonic() < until:
                time.sleep(.1)
    compat.stop_core(child)


def _wait_for_controller(controller, child, token, deadline):
    # Windows can publish the adapter and route before the pipe/API reflects
    # the new config. Require both, allowing for the driver's first startup.
    while _matching(token) and child.poll() is None and time.monotonic() < deadline:
        try:
            tun = json.loads(controller.request("GET", "/configs", timeout=2)).get("tun", {})
            if tun.get("enable") and tun.get("device") == DEVICE:
                return
        except PermissionError:
            raise _ERROR("内核控制器身份或访问权限不匹配。") from None
        except (OSError, ValueError):
            pass
        time.sleep(.15)
    raise _ERROR("内核控制器未能确认 TUN 网卡。")


def _serve(config, token, agent_pid, seconds, probe=None, paths=None):
    controller = win32.Pipe("routebar-tun-" + secrets.token_hex(16))
    seen = set()
    with tempfile.TemporaryDirectory(prefix="routebar.tun.", ignore_cleanup_errors=True) as tmp:
        child = compat._start(compat.CORE, tmp, config, controller, admin_pipe=True)
        try:
            deadline = time.monotonic() + 17
            while not _routed(probe):
                if probe and child.poll() is not None:
                    return 30
                if probe and time.monotonic() >= deadline:
                    return 31 if not _interface() else 32
                _need(child.poll() is None and time.monotonic() < deadline and _matching(token),
                      "TUN 网卡或系统路由没有就绪，已取消本次启动。")
                time.sleep(.15)
            _need(_matching(token) and child.poll() is None, "启动已取消。")
            # Confirm our own process actually owns the active controller.
            _wait_for_controller(controller, child, token, deadline)
            ports = {item["port"] for item in config["proxies"]}
            blocked = _guard(controller, ports, agent_pid, set())
            _need(not blocked, "入口已改变，启动已取消。")
            with READY.open("rb") as ready, contextlib.ExitStack() as locks:
                win32.flock(ready, win32.LOCK_EX | win32.LOCK_NB)
                end = time.monotonic() + seconds if seconds else None
                if seconds and not probe:
                    print("TUN 已开启。倒计时结束后将自动停止。", flush=True)
                captured = False
                next_guard = 0
                while _matching(token):
                    if end is not None and time.monotonic() >= end:
                        break
                    _need(child.poll() is None and _routed(probe), "强制分流已中断，请检查内核及系统路由。")
                    _need(agent.running() and compat._read(agent.INFO)["pid"] == agent_pid,
                          "后台线路已停止，请重新开启强制分流。")
                    if time.monotonic() >= next_guard:
                        blocked = _guard(controller, ports, agent_pid, blocked)
                        next_guard = time.monotonic() + .3
                    if probe:
                        # Diagnostic polling must not end an otherwise healthy
                        # session. Missing positive evidence still fails the test.
                        with contextlib.suppress(OSError, ValueError, TypeError, KeyError):
                            _evidence(controller, paths, probe, seen)
                        if not captured and len(seen) == len(paths):
                            marker = locks.enter_context(PROOF.open("rb"))
                            win32.flock(marker, win32.LOCK_EX | win32.LOCK_NB)
                            captured = True
                    time.sleep(.075 if probe else .35)
        finally:
            _drain(controller, child)
    if probe:
        return 0 if len(seen) == len(paths) else 20 + len(seen)


def host(token, seconds=0, *, probe_only=False):
    """Privileged entry point. Never launch a user program or accept a configuration path."""
    _need(elevated(), "TUN 需要管理员权限。普通权限可使用 force check。")
    _need(_matching(token), "强制分流请求已失效。")
    if not probe_only:
        _check_full_network()
    with HOST.open("rb") as stream:
        win32.flock(stream, win32.LOCK_EX | win32.LOCK_NB)
        rows, config, pid = _preflight()
        ticket = compat._read(REQUEST)
        _need(ticket["digest"] == _digest(rows) and ticket["agent"] == pid and _matching(token),
              "分流配置或后台进程已改变，请重新开启。")
        if probe_only:
            destination = ticket.get("probe")
            clients = [Path(row["path"]) for row in rows]
            names = sorted(path.name.lower() for path in clients)
            _need(seconds == 60 and len(rows) == 2 and len({r["port"] for r in rows}) == 2
                  and names in (["curl.exe", "curl.exe"], ["chrome.exe", "msedge.exe"])
                  and all(path.is_relative_to(DATA) for path in clients),
                  "限时实测需要隔离目录内的两份 curl 或 Chrome 和 Edge。")
            _need(destination and ticket.get("originalInterface") == _outbound(destination),
                  "检测目标上游已变更，未启用 TUN。")
            _scope_probe(config, destination)
            return _serve(config, token, pid, seconds, destination,
                          {row["path"].casefold(): row["port"] for row in rows})
        _need(not ticket.get("probe"), "限时实测不能以全局 TUN 模式启动。")
        _serve(config, token, pid, seconds)


def stop():
    if status()["locked"]:
        STOP.touch()
        end = time.monotonic() + 10
        while (_held(HOST) or _interface()) and time.monotonic() < end:
            time.sleep(.1)
        _need(not _held(HOST) and not _interface(), "强制分流进程或网卡仍存在，请检查后重试关闭。")
        REQUEST.unlink(missing_ok=True)
        STOP.unlink(missing_ok=True)
    return "强制分流已关闭。已绑定应用仍可使用原有的启动方式。"


def _prompt(token):
    launch = win32._api(ctypes.WinDLL("shell32", use_last_error=True), "ShellExecuteW",
                        ctypes.c_void_p, w.HWND, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, ctypes.c_int)
    exe = Path(sys.executable).with_name("RouteBar.exe")
    _need((launch(None, "runas", str(exe), "--force-session " + token, str(exe.parent), 0) or 0) > 32,
          "未获得授权，未启用强制分流。")


def start():
    """Packaged UI only. The caller holds the normal configuration lock."""
    _need(compat.FROZEN and not os.environ.get("ROUTEBAR_HOME"),
          "自定义数据目录或源码运行时，请使用限时命令行验收。")
    token = _prepare()
    try:
        _prompt(token)
        deadline = time.monotonic() + 22
        while time.monotonic() < deadline:
            if status()["state"] == "active":
                return "强制分流已开启。仅接管可识别的指定程序路径。"
            time.sleep(.2)
        raise _ERROR("未能确认 TUN 路由。请检查权限、虚拟网卡和其他代理工具。")
    except BaseException:
        stop()
        raise


def timed(seconds):
    _need(type(seconds) is int and 10 <= seconds <= 300, "验收时长须在 10 至 300 秒之间。")
    _need(elevated(), "限时验收需要管理员终端。普通权限可使用 force check。")
    with compat.operation():
        token = _prepare()
    try:
        host(token, seconds)
    finally:
        if _matching(token):
            with compat.operation(timeout=12):
                if _matching(token):
                    stop()
    return "限时验收结束，TUN 已关闭。"
