"""The optional global switch: one loopback gateway plus the Windows proxy setting."""
import json
import subprocess
import time

from . import agent, compat, office_names, sysproxy, win32
from .compat import DATA, lanes
import gateway  # shared bypass parsing

PORT = 17895
FOLDER = DATA / "Global"
PROFILE = FOLDER / "profile.json"
STATE = DATA / "system-proxy.json"
CHOICE = DATA / "global-choice.json"
RECOVER = "RouteBarRecover"
SERVER = f"127.0.0.1:{PORT}"
LAN = ("localhost", "127.*", "10.*", *(f"172.{n}.*" for n in range(16, 32)), "192.168.*", "169.254.*", "<local>")
OFFICE = [f"PROCESS-NAME,{n},DIRECT" for n in office_names.EXECUTABLES]


def profile():
    try:
        return compat._retry(PROFILE.read_bytes)
    except FileNotFoundError:
        return None


def owned():
    return STATE.exists()


def record():
    return compat._read(STATE) if STATE.exists() else None


def choice():
    try:
        return compat._read(CHOICE)["port"]
    except (OSError, ValueError, KeyError, TypeError):
        return 0


def _bypass(previous):
    items = [s.strip() for s in previous["bypass"].split(";") if s.strip()]
    return list(dict.fromkeys([*LAN, *items]))


def _escape(path):
    # A literal comma separates mihomo fields. Escape everything but plain characters.
    return "".join(c if not c.isascii() or c.isalnum() or c in "-_" else f"\\x{ord(c):02x}" for c in path)


def build(port, bypass, apps=()):
    direct = {rule for item in (*gateway.LAN, *bypass) if (rule := gateway._exception(item))}
    routes = [f"PROCESS-PATH-REGEX,(?i)^{_escape(prefix)}{'' if exact else '.*'}$,Lane{dest}"
              for prefix, exact, dest in sorted(apps)]
    ports = sorted({port, *(dest for _, _, dest in apps)})
    return {
        "allow-lan": False, "bind-address": lanes.LOOPBACK, "mode": "rule", "ipv6": True,
        "find-process-mode": "always", "log-level": "silent", "external-controller": "",
        "dns": {"enable": False}, "tun": {"enable": False},
        "listeners": [dict(name="RouteBar", type="mixed", listen=lanes.LOOPBACK, port=PORT, udp=False)],
        "proxies": [dict(name=f"Lane{p}", type="http", server=lanes.LOOPBACK, port=p, udp=False) for p in ports],
        "rules": ["NETWORK,udp,REJECT", *OFFICE, *sorted(direct), *routes, f"MATCH,Lane{port}"],
    }


def _bound():
    return any(r.state == win32.LISTEN and (r.local, r.lport) == (lanes.LOOPBACK, PORT)
               for r in win32.tcp_table())


def _load(port, bypass, apps):
    agent.ensure()
    FOLDER.mkdir(exist_ok=True)
    raw = json.dumps(build(port, bypass, apps), sort_keys=True).encode()
    changed = profile() != raw
    if changed:
        if profile() is None and not compat._free(PORT):
            raise lanes._Error("全局入口端口 17895 已被其他程序占用。")
        compat._write(PROFILE, raw)
        time.sleep(1.2)  # the agent replaces the previous core first
    expected = lanes._read(lanes._folder(port) / "lane.json")["ip"]
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if _bound():
            try:
                body, _ = compat.fetch_via(PORT, lanes.PROBE)
                if compat.trace_address(body) == expected:
                    return
            except (OSError, ValueError):
                pass
        time.sleep(0.4)
    raise lanes._Error("全局入口未通过固定 IP 核验，未修改系统代理。")


def _ours(rec):
    now = sysproxy.read()
    return bool(now["flags"] & sysproxy.PROXY) and now["server"] == SERVER


def status():
    try:
        rec, now = record(), sysproxy.read()
        if rec:
            good = _ours(rec) and profile() is not None and _bound()
            return dict(enabled=good, owned=True, port=rec["port"],
                        note="" if good else "系统代理或全局入口已被改动，请先恢复。")
        busy = now["flags"] & (sysproxy.PROXY | sysproxy.PAC)
        return dict(enabled=False, owned=False, port=choice(),
                    note="检测到其他程序设置的系统代理，请先将其关闭。" if busy else "")
    except (OSError, ValueError, KeyError):
        return dict(enabled=False, owned=owned(), port=choice(), note="无法读取系统代理状态。")


def enable(port, apps):
    requested = {port, *(entry[2] for entry in apps)}
    if any(r.get("physicalExit") and r["port"] in requested for r in lanes.list_lanes()):
        raise lanes._Error("物理网卡线路仅用于应用分流，不能用于全局代理。请先关闭全局代理再绑定。")
    rec = record()
    if rec:
        if not _ours(rec):
            raise lanes._Error("系统代理已被其他程序更改，请先恢复再开启。")
        old = profile()
        try:
            _load(port, rec["bypass"], apps)
            if port != rec["port"]:
                compat._write(STATE, dict(rec, port=port))
        except BaseException:
            if old is None:
                PROFILE.unlink(missing_ok=True)
            else:
                compat._write(PROFILE, old)
            raise
        if port == rec["port"]:
            return  # App-only refresh leaves gateway selection unchanged.
    else:
        before = sysproxy.read()
        if before["flags"] & (sysproxy.PROXY | sysproxy.PAC):
            raise lanes._Error("检测到其他程序设置的系统代理，请先将其关闭。")
        bypass = _bypass(before)
        try:
            _load(port, bypass, apps)
        except BaseException:
            PROFILE.unlink(missing_ok=True)
            raise
        compat._write(STATE, dict(before=before, bypass=bypass, port=port))
        try:
            # After a crash or reboot the next sign-in must not be left offline.
            sysproxy.set_startup(RECOVER, subprocess.list2cmdline(agent.command("--recover")))
            sysproxy.write(dict(flags=sysproxy.DIRECT | sysproxy.PROXY, server=SERVER,
                                bypass=";".join(bypass), pac=before["pac"]))
            if not _ours(record()):
                raise lanes._Error("Windows 未接受系统代理设置，可能受组织策略管理。")
        except BaseException:
            disable()
            raise
    compat._write(CHOICE, dict(port=port))


def disable():
    """Restores only our own setting. Needs no lane, core or network."""
    rec = record()
    conflict = False
    if rec:
        if _ours(rec):
            sysproxy.write(rec["before"])
        else:
            conflict = bool(sysproxy.read()["flags"] & (sysproxy.PROXY | sysproxy.PAC))
    STATE.unlink(missing_ok=True)
    PROFILE.unlink(missing_ok=True)
    if rec:
        sysproxy.set_startup(RECOVER, None)
    return conflict
