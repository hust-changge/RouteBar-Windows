"""Opt-in Windows single-address TUN acceptance with standard-user curl processes.

The controller never runs elevated. Only the packaged, time-limited session host
needs user consent. The local profile is consumed by provider_live and is never
passed to the privileged process. All settings comparisons remain in memory.
"""
import argparse
import ctypes
from ctypes import wintypes as w
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from provider_live import Failure, ROOT, require, run
from tun_clients import probe_pair
from tun_recovery import compare, snapshot


class _Execute(ctypes.Structure):
    _fields_ = [
        ("cbSize", w.DWORD), ("fMask", w.ULONG), ("hwnd", w.HWND), ("lpVerb", w.LPCWSTR),
        ("lpFile", w.LPCWSTR), ("lpParameters", w.LPCWSTR), ("lpDirectory", w.LPCWSTR),
        ("nShow", ctypes.c_int), ("hInstApp", w.HINSTANCE), ("lpIDList", ctypes.c_void_p),
        ("lpClass", w.LPCWSTR), ("hkeyClass", w.HKEY), ("dwHotKey", w.DWORD),
        ("hIcon", w.HANDLE), ("hProcess", w.HANDLE),
    ]


def _request(exe, folder_id, token):
    from routebar_win import win32
    # Retain the process handle for exit checking. Do not use a command shell.
    execute = win32._api(ctypes.WinDLL("shell32", use_last_error=True), "ShellExecuteExW",
                         w.BOOL, ctypes.POINTER(_Execute))
    args = _Execute(cbSize=ctypes.sizeof(_Execute), fMask=0x40 | 0x100 | 0x400,
                    lpVerb="runas", lpFile=str(exe), lpDirectory=str(exe.parent), nShow=0,
                    lpParameters=f"--probe-session {folder_id} {token}")
    if not execute(ctypes.byref(args)):
        code = ctypes.get_last_error()
        raise Failure("Windows UAC cancelled" if code == 1223 else f"UAC launch failed, Windows code {code}")
    require(bool(args.hProcess), "no handle to elevated host")
    return args.hProcess


def _exit(handle, milliseconds=0):
    from routebar_win import win32
    wait = win32._api(win32.k32, "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
    get = win32._api(win32.k32, "GetExitCodeProcess", w.BOOL, w.HANDLE, ctypes.POINTER(w.DWORD))
    result = wait(handle, milliseconds)
    if result == 258:
        return None
    code = w.DWORD()
    require(result == 0 and get(handle, ctypes.byref(code)), "cannot query TUN host")
    return code.value


def _target(force, win32):
    occupied = {c.remote for c in win32.tcp_table() if c.state == win32.ESTABLISHED}
    for address in force.probe_targets():
        if address not in occupied and force._outbound(address):
            return address
    raise Failure("no unoccupied public probe target")


def _control(destination, folder):
    """Check an unassigned program on the same target without logging its address."""
    from routebar_win import compat
    exe = Path(os.environ["SystemRoot"]) / "System32/curl.exe"
    args = [exe, "-q", "--noproxy", "*", "--ipv4", "--resolve", f"www.cloudflare.com:443:{destination}",
            "--silent", "--fail", "--connect-timeout", "5", "--max-time", "9",
            "--max-filesize", "1024", compat.lanes.PROBE]
    env = {key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "TEMP", "TMP")
           if key in os.environ}
    for attempt in range(2):
        try:
            result = subprocess.run(args, cwd=folder, env=env, timeout=11, check=True,
                                    creationflags=compat.NO_WINDOW, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            return compat.trace_address(result.stdout)
        except (OSError, subprocess.SubprocessError, ValueError):
            if not attempt:
                time.sleep(.2)
    raise Failure("unassigned control HTTPS probe failed")


def _guarded_probe(api, folder_id, clients, expected, destination, desktop=False, control=None):
    from routebar_win import compat, force, win32
    with compat.operation():
        token = force._prepare(probe=destination)
    handle = None
    milestones = set()
    try:
        print("REQUEST Windows UAC for RouteBarCLI.exe, probe-only, at most 60 seconds", flush=True)
        handle = _request(api.cli, folder_id, token)
        until = time.monotonic() + 24
        while True:
            code = _exit(handle)
            require(code is None, f"TUN host startup exited with code {code}")
            if force._held(force.HOST):
                milestones.add("host")
            if force._interface():
                milestones.add("adapter")
                if force._routed(destination):
                    milestones.add("scoped_route")
            if force._held(force.READY):
                milestones.add("ready")
            state = force.status()
            if state["state"] == "active" and state.get("probeOnly"):
                break
            require(time.monotonic() < until, "TUN readiness timeout")
            time.sleep(.15)
        print("PASS TUN adapter and single-address route ready, split routes outside TUN", flush=True)
        if desktop:
            from desktop_clients import gui_pair
            started = time.monotonic()
            try:
                gui_pair(clients, destination, api.home, expected)
            except Failure as exc:
                # Only retry an early startup failure. A wrong or missing
                # exit after loading the page must never be retried away.
                if (not str(exc).endswith("exited before a GUI result")
                        or time.monotonic() - started > 8 or not force.status()["enabled"]):
                    raise
                print("RETRY early GUI startup failure with clean profiles", flush=True)
                gui_pair(clients, destination, api.home, expected)
            require(force._held(force.PROOF), "incomplete GUI-specific path and lane evidence")
            print("PASS both GUI process paths and public exits matched without headless probes", flush=True)
            require(_control(destination, api.home) == control, "unassigned control public exit changed")
            print("PASS unassigned control stayed on the original public exit", flush=True)
        else:
            probe_pair(clients, expected, destination, api.home)
            print("PASS simultaneous standard-user direct sockets and distinct assigned public exits", flush=True)
        require(force.status()["state"] == "active", "TUN session ended during probes")
    finally:
        try:
            with compat.operation(timeout=5):
                force.stop()
        finally:
            if handle:
                try:
                    code = _exit(handle, 12000)
                    print("TUN helper exit", code, "observed", sorted(milestones), flush=True)
                    require(code is not None, "TUN helper did not finish in time")
                finally:
                    win32.CloseHandle(handle)
    require(code == 0, "incomplete TUN controller path and chain evidence")
    print("PASS TUN controller matched both executable paths to their assigned lanes", flush=True)


def _confirm_recovery(before, destination):
    differences = []
    for _ in range(3):
        after = snapshot(destination)
        differences = compare(before, after)
        if not differences and not after["tun_present"]:
            print("PASS adapter removed, previous routes, DNS, interfaces and proxy restored", flush=True)
            return
        time.sleep(1)
    raise Failure("network recovery incomplete: " + ", ".join(differences))


def _pair(api, expected, folder_id, allow_tun, desktop=False):
    from routebar_win import compat, force, win32
    require(not force.elevated(), "ordinary user controller required")
    require(len(expected) == len(set(expected.values())) == 2, "distinct verified exits required")
    require(force.DATA == api.home, "invalid isolated data directory")
    compat.CORE = api.cli.parent / "engine/mihomo.exe"
    if desktop:
        from desktop_clients import stage
        with stage(api.home) as clients:
            return _test(api, expected, folder_id, allow_tun, clients, True)
    source = Path(os.environ["SystemRoot"]) / "System32/curl.exe"
    clients = []
    # Use isolated copies so the session can never match an existing Git or system curl.
    for name in ("First", "Second"):
        folder = api.home / name
        folder.mkdir()
        clients.append(Path(shutil.copy2(source, folder)))
    return _test(api, expected, folder_id, allow_tun, clients, False)


def _test(api, expected, folder_id, allow_tun, clients, desktop):
    from routebar_win import compat, force, win32
    app, = api.status()["apps"]
    api.command("unassign", app["id"])
    for path, port in zip(clients, expected):
        api.command("assign", path, port, "--standard")
    destination = _target(force, win32)
    before = snapshot(destination)
    require(not before["tun_present"], "existing RouteBarTun adapter, refusing to start")
    bindings, policy, _ = force._preflight()
    require(len(bindings) == 2, "invalid number of bindings")
    force._scope_probe(policy, destination)
    import json
    checked = subprocess.run([compat.CORE, "-t", "-d", api.home, "-f", "-"], cwd=api.home,
                             input=json.dumps(policy).encode(), stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, env=compat._environment(), timeout=10,
                             creationflags=compat.NO_WINDOW)
    require(checked.returncode == 0, "address-scoped policy rejected by core")
    print("PASS two isolated clients, verified listeners, scoped config and recovery baseline", flush=True)
    if allow_tun:
        control = _control(destination, api.home) if desktop else None
        if desktop:
            require(control not in expected.values(), "control exit not distinct from tested lanes")
            print("PASS original control exit distinct from both assigned lanes", flush=True)
        try:
            _guarded_probe(api, folder_id, tuple(clients), tuple(expected.values()), destination, desktop, control)
        finally:
            _confirm_recovery(before, destination)
    else:
        print("SKIP no --allow-tun, no elevation or virtual adapter", flush=True)
    # The shared provider harness expects one remaining assignment for its cleanup.
    api.command("unassign", api.status()["apps"][0]["id"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--package", type=Path, default=ROOT / "dist/RouteBar")
    parser.add_argument("--limit", type=int, choices=range(2, 13), default=5)
    parser.add_argument("--allow-tun", action="store_true", help="Ask Windows to run the isolated 60s TUN helper")
    parser.add_argument("--desktop", action="store_true", help="Use temporary Chrome and Edge copies instead of curl")
    args = parser.parse_args()
    folder_id = secrets.token_hex(16)
    home = Path(os.environ["LOCALAPPDATA"]) / ("RouteBar-QA-" + folder_id)
    try:
        require(not ctypes.windll.shell32.IsUserAnAdmin(), "start the test controller as a standard user")
        home.mkdir(mode=0o700)
        try:
            return run(home, args.profile, args.package.resolve(), args.limit,
                       lambda api, expected: _pair(api, expected, folder_id, args.allow_tun, args.desktop))
        finally:
            require(home.resolve() == home and not home.is_symlink(), "isolated home changed")
            shutil.rmtree(home)
    except Failure as exc:
        print("FAIL", exc, flush=True)
    except (Exception, KeyboardInterrupt) as exc:
        print("FAIL", type(exc).__name__, flush=True)
    return 1


if __name__ == "__main__":
    sys.exit(main())
