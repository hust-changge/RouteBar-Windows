"""Opt-in Windows WFP acceptance. Run from the repository root with isolated Python.

Administrator terminal: python -IB Windows/tests/exclusive_wfp_live.py --run
To also test read access, start --verify-standard in a non-elevated terminal
first, then add --wait-standard to --run under the SAME Windows account.
Never self-elevates. Only on-demand writes are made for disposable applications.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time

BUILD = Path.cwd() / "build"
SUMMARY = BUILD / "wfp-live-summary.json"
REQUEST = BUILD / "wfp-live-request.json"
CLIENTS = ("LiveProbe.exe", "HelperProbe.exe")
CORE, OTHER = "RouteBar.exe", "OtherProbe.exe"
LOOP = "127.0.0.1"

# Executed by native CPython copies, never the original executable. No user
# scripts, shell, DNS names or configuration files. All endpoints are loopback.
_WORKER = r"""
import socket, sys
role, ip, port, token = sys.argv[1:]
if ip not in ('127.0.0.1', '127.0.0.2', '::1'):
    sys.exit(2)
addr = (ip, int(port))
with socket.socket(socket.AF_INET6 if ip == '::1' else socket.AF_INET,
                   socket.SOCK_DGRAM if role == 'udp' else socket.SOCK_STREAM) as s:
    s.settimeout(2)
    try:
        if role in ('bind', 'serve'):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            s.bind(addr)
            s.listen(4)
            if role == 'serve':
                print('ready', flush=True)
                s.settimeout(8)
                for _ in range(2):
                    conn, _ = s.accept()
                    with conn, conn.makefile('rb') as stream:
                        conn.settimeout(2)
                        if stream.read(64) != token.encode():
                            sys.exit(3)
        elif role == 'udp':
            s.sendto(token.encode(), addr)
        elif role == 'tcp':
            s.connect(addr)
            s.sendall(token.encode())
        else:
            sys.exit(2)
        print('ok')
    except PermissionError as exc:
        print('blocked' if exc.winerror == 10013 else 'error')
    except TimeoutError:
        print('timeout')
"""


def _plain(path):
    if path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("reparse")
    return path


def _workspace():
    if (Path(__file__).absolute().parents[2] != BUILD.parent or
            ctypes.windll.kernel32.GetDriveTypeW(BUILD.anchor) != 3):
        raise ValueError("workspace")
    for parent in reversed(BUILD.parents):
        _plain(parent)
    BUILD.mkdir(exist_ok=True)
    _plain(BUILD)


def _publish(path, data):
    # Never open an existing destination for writing (including a hardlink).
    _plain(BUILD)
    tmp = BUILD / ("wfp-live-" + secrets.token_hex(16) + ".tmp")
    with tmp.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False)
    try:
        if os.path.lexists(path):
            _plain(path)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _read(path):
    with _plain(path).open(encoding="utf-8") as stream:
        return json.loads(stream.read(512))


def _names(nonce):
    if not re.fullmatch("[0-9a-f]{24}", nonce):
        raise ValueError("nonce")
    folder = BUILD / f"wfp-test-{nonce}"
    return folder, tuple(folder / name for name in CLIENTS), folder / CORE


def _standard(wfp):
    print("等待同一账户的管理员验收进程，最多 120 秒。", flush=True)
    until = time.monotonic() + 120
    while time.monotonic() < until:
        if os.path.lexists(REQUEST) and abs(time.time() - _plain(REQUEST).stat().st_mtime) < 20:
            nonce, port = _read(REQUEST)
            folder, paths, core = _names(nonce)
            if type(port) is not int or not 19000 <= port <= 19999:
                return 1
            _plain(folder)
            for exe in (*paths, core):
                _plain(exe)
            verified = bool(wfp.verify(paths, port, core))
            if not verified:
                try:
                    records = wfp._policy(paths, port, core)
                    with wfp.native.engine() as engine:
                        print("objects", len(wfp._existing(engine, records)), flush=True)
                except wfp.WfpError as exc:
                    print(str(exc), flush=True)
            _publish(BUILD / f"wfp-response-{nonce}.json", verified)
            print("标准权限核验通过。" if verified else "标准权限无法核验规则。")
            return 0 if verified else 1
        time.sleep(.2)
    print("标准权限核验等待超时。")
    return 1


def _await_standard(nonce, port):
    reply = BUILD / f"wfp-response-{nonce}.json"
    _publish(REQUEST, [nonce, port])
    try:
        until = time.monotonic() + 20
        while time.monotonic() < until:
            if os.path.lexists(reply):
                return _read(reply) is True
            time.sleep(.2)
        return False
    finally:
        for item in (REQUEST, reply):
            if os.path.lexists(item):
                _plain(item).unlink()


def _copies(folder, created):
    base = Path(sys.base_prefix)
    source = Path(sys._base_executable)
    if source.name.lower() != "python.exe" or source.parent != base:
        raise ValueError("native python required")
    files = {exe: source for exe in (*CLIENTS, CORE, OTHER)}
    files.update({dll.name: dll for dll in [*base.glob("python3*.dll"), *base.glob("vcruntime*.dll")]})
    for name, src in files.items():
        with src.open("rb") as origin, (_plain(folder) / name).open("xb") as target:
            created.append(Path(target.name))
            shutil.copyfileobj(origin, target)
    # Override path initialization for each copy, including the venv launcher case.
    for exe in (*CLIENTS, CORE, OTHER):
        with (_plain(folder) / exe).with_suffix("._pth").open("x", encoding="utf-8") as stream:
            created.append(Path(stream.name))
            stream.write(f"{base / 'Lib'}\n{base / 'DLLs'}\n")


def _start(exe, role, ip, port, token):
    _plain(exe.parent)
    _plain(exe)
    return subprocess.Popen([str(exe), "-ISB", "-c", _WORKER, role, ip, str(port), token],
                            cwd=exe.parent, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)


def _probe(exe, role, ip, port, token):
    with _start(exe, role, ip, port, token) as proc:
        try:
            output = proc.communicate(timeout=6)[0]
        finally:
            if proc.poll() is None:
                proc.kill()
        if proc.returncode:
            raise RuntimeError("worker")
        return output.strip()


def _entry(core, paths, port, token):
    # Test the positive exception on a live listener with the actual core path.
    with _start(core, "serve", LOOP, port, token) as server:
        try:
            ready = queue.Queue()
            def read():
                ready.put(server.stdout.readline().strip())

            threading.Thread(target=read, daemon=True).start()
            if ready.get(timeout=6) != b"ready":
                return False
            if any(_probe(p, "tcp", LOOP, port, token) != b"ok" for p in paths):
                return False
            return server.wait(timeout=6) == 0 and server.stdout.read().strip() == b"ok"
        finally:
            if server.poll() is None:
                server.kill()


def _delivery(exe, ip, port, udp, blocked, token):
    with socket.socket(socket.AF_INET6 if ip == "::1" else socket.AF_INET,
                       socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as sink:
        sink.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sink.bind((ip, port))
        if not udp:
            sink.listen(2)
        result = _probe(exe, "udp" if udp else "tcp", ip, sink.getsockname()[1], token)
        sink.settimeout(.45)
        try:
            if udp:
                data = sink.recv(64)
            else:
                peer, _ = sink.accept()
                with peer:
                    peer.settimeout(1)
                    data = peer.recv(64)
        except TimeoutError:
            # Windows can report UDP success while silently dropping the datagram.
            return blocked and (result == b"blocked" or (udp and result == b"ok"))
        return not blocked and result == b"ok" and data == token.encode()


def _unused_port(wfp, paths):
    for _ in range(40):
        port = 19000 + secrets.randbelow(1000)
        if wfp.present(paths, port):
            continue
        try:
            for ip in (LOOP, "127.0.0.2", "::1"):
                for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                    with socket.socket(socket.AF_INET6 if ip == "::1" else socket.AF_INET, kind) as s:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                        s.bind((ip, port))
        except OSError:
            continue
        return port
    raise RuntimeError("no free loopback port")


def _run(wfp, wait, report):
    nonce = secrets.token_hex(12)
    folder, paths, core = _names(nonce)
    other = folder / OTHER
    checks = report["checks"]
    port = None

    def check(name, condition):
        checks[name] = bool(condition)
        if not condition:
            raise RuntimeError(name)

    def exercise(stage, locked):
        report["phase"] = stage
        # No core listener exists at this point. A failed claim cannot be
        # explained away by another connection already occupying the port.
        check(stage + "_claim", _probe(other, "bind", LOOP, port, nonce) == (b"blocked" if locked else b"ok"))
        check(stage + "_entry", _entry(core, paths, port, nonce))
        for name, ip, target, udp in (("other_port", LOOP, 0, False), ("other_address", "127.0.0.2", port, False),
                                      ("udp", LOOP, port, True), ("ipv6", "::1", port, False)):
            if locked:
                check("control_" + name, _delivery(other, ip, target, udp, False, nonce))
            for index, path in enumerate(paths):
                check(f"{stage}_{name}_{index}", _delivery(path, ip, target, udp, locked, nonce))

    report["phase"] = "isolate"
    created = []
    folder.mkdir()
    try:
        _copies(folder, created)
        report["phase"] = "preflight"
        port = _unused_port(wfp, paths)
        report["port"] = port
        exercise("before", False)
        check("free", not wfp.present(paths, port))
        report["phase"] = "install"
        report["clean"] = False
        try:
            with socket.socket() as reservation:
                reservation.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                reservation.bind((LOOP, port))
                wfp.install(paths, port, core)
                check("present", wfp.present(paths, port))
                check("verified", wfp.verify(paths, port, core))
            if wait:
                report["phase"] = "read_standard"
                # Complete the network checks even if read access was unavailable.
                checks["standard_verify"] = _await_standard(nonce, port)
            exercise("locked", True)
        finally:
            phase, report["phase"] = report["phase"], "cleanup"
            for attempt in range(2):
                try:
                    wfp.remove(paths, port, core)
                    report["clean"] = not wfp.present(paths, port)
                    if report["clean"]:
                        break
                except (OSError, ValueError):
                    if attempt:
                        raise
            check("absent", report["clean"])
            report["phase"] = phase
        exercise("restored", False)
        report["phase"] = "complete"
    finally:
        if report["clean"]:
            # Only files created for this run are eligible for deletion.
            _plain(folder)
            for item in created:
                if os.path.lexists(item):
                    _plain(item).unlink()
            folder.rmdir()
        else:
            # Keep exact IDs and binaries available for administrator recovery.
            report["recovery_id"] = nonce


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run", action="store_true", help="管理员执行隔离测试，结束后移除专用规则")
    mode.add_argument("--verify-standard", action="store_true", help="普通权限只读核验")
    parser.add_argument("--wait-standard", action="store_true", help="与 --run 配合，等待普通权限核验")
    args = parser.parse_args()
    if args.wait_standard and not args.run:
        parser.error("--wait-standard 必须与 --run 同时使用。")
    if os.name != "nt" or not sys.flags.isolated:
        parser.error("请在 Windows 仓库根目录使用 python -IB 启动。")
    if bool(ctypes.windll.shell32.IsUserAnAdmin()) != args.run:
        parser.error("--run 需要管理员终端，--verify-standard 需要同一账户的普通终端。")
    report = {"phase": "workspace", "checks": {}, "clean": True}
    try:
        _workspace()
        os.environ["ROUTEBAR_HOME"] = str(BUILD / "wfp-live-isolated")
        sys.path.insert(0, str(BUILD.parent / "Windows"))
        from routebar_win import wfp
        if args.verify_standard:
            return _standard(wfp)
        _run(wfp, args.wait_standard, report)
    except (Exception, KeyboardInterrupt) as exc:
        import traceback
        report["error"] = type(exc).__name__
        report["trace"] = [f"{Path(frame.filename).name}.{frame.name}:{frame.lineno}"
                           for frame in traceback.extract_tb(exc.__traceback__)]
        if type(exc).__name__ == "WfpError":
            report["detail"] = str(exc)[:180]
        cause = exc.__cause__ or exc
        if cause is not exc:
            report["cause_trace"] = [f"{Path(frame.filename).name}.{frame.name}:{frame.lineno}"
                                     for frame in traceback.extract_tb(cause.__traceback__)]
        for frame, _ in traceback.walk_tb(cause.__traceback__):
            if frame.f_code.co_name == "confirm":
                obj, expected = frame.f_locals["obj"], frame.f_locals["self"]
                report["flags"] = int(obj.flags)
                if expected.kind == "Filter":
                    report["types"] = [obj.weight.type, obj.effective.type, obj.count]
                    report["conditions"] = [
                        [c.value.type, c.read() in expected.conditions] for c in obj.conditions[:obj.count]
                    ]
        if getattr(cause, "winerror", None):
            report["windows_error"] = cause.winerror
        elif code := re.search("0x[0-9a-fA-F]{8}", str(cause)):
            report["windows_error"] = code.group()
    report["passed"] = (report["phase"] == "complete" and "error" not in report
                        and report["clean"] and all(report["checks"].values()))
    if args.run and report["phase"] != "workspace":
        try:
            _publish(SUMMARY, report)
        except (OSError, ValueError):
            report.update(passed=False, summary_error=True)
    print(json.dumps(report, ensure_ascii=False))
    if not report["clean"]:
        return 3
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
