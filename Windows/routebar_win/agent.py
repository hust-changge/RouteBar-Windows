"""One windowless background process per user. It owns every Mihomo core.

Cores live in a kill-on-close job: if the agent dies, all entrances close and
bound applications lose their connection instead of falling back to direct.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import VERSION, compat, win32
from .compat import DATA, lanes, relay

LOCK = DATA / "agent.lock"
INFO = DATA / "agent.json"
STOP = DATA / "agent.stop"


def command(*args):
    if compat.FROZEN:
        return [str(Path(sys.executable).with_name("RouteBar.exe")), *args]
    python = Path(sys.executable)
    windowless = python.with_name("pythonw.exe")
    return [str(windowless if windowless.exists() else python),
            str(Path(__file__).resolve().parents[1] / "run.py"), *args]


def running():
    try:
        with LOCK.open("rb") as stream:
            win32.flock(stream, win32.LOCK_SH | win32.LOCK_NB)
        return False
    except BlockingIOError:
        return True
    except FileNotFoundError:
        return False


def _current():
    try:
        return running() and compat._read(INFO).get("version") == VERSION
    except (OSError, ValueError):
        return False


def stop(timeout=15):
    if not running():
        return
    STOP.touch()
    deadline = time.monotonic() + timeout
    while running():
        if time.monotonic() > deadline:
            raise lanes._Error("后台服务未能及时退出，请稍后重试。")
        time.sleep(0.1)
    STOP.unlink(missing_ok=True)


def ensure():
    compat.prepare()
    if _current():
        return
    if not compat.CORE.is_file():
        raise lanes._Error("未找到 Mihomo 内核，请使用完整的 RouteBar 程序目录。")
    if running():
        time.sleep(0.5)  # it may just be starting
        if _current():
            return
        stop()
    STOP.unlink(missing_ok=True)
    flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    options = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   cwd=str(DATA), close_fds=True, env=clean_environment())
    try:
        subprocess.Popen(command("--agent"), creationflags=flags | subprocess.CREATE_BREAKAWAY_FROM_JOB, **options)
    except PermissionError:
        subprocess.Popen(command("--agent"), creationflags=flags, **options)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if _current():
            return
        time.sleep(0.1)
    raise lanes._Error("后台服务未能启动，请检查安全软件是否拦截了 RouteBar。")


def clean_environment():
    """PyInstaller state must not leak into any process we start."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("_PYI", "_MEI", "QT_", "QML"))}
    if compat.FROZEN:
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    return env


class _Task(threading.Thread):
    def __init__(self, fn, *args):
        super().__init__(daemon=True)
        self.done, self.fn, self.args = threading.Event(), fn, args

    def run(self):
        while not self.done.is_set():
            try:
                self.fn(*self.args, self.done.is_set)
            except Exception:
                pass  # Never log private configuration. Status already says offline.
            self.done.wait(5)


def _gateway(raw, stopping):
    """The loopback entrance used by the Windows system proxy."""
    cfg = json.loads(raw)
    with tempfile.TemporaryDirectory(prefix="routebar.", ignore_cleanup_errors=True) as tmp:
        child = relay.start(compat.CORE, tmp, cfg)
        try:
            while not stopping() and child.poll() is None:
                time.sleep(0.2)
        finally:
            compat.stop_core(child)


def main():
    compat.prepare()
    from . import globalgate
    with LOCK.open("a") as lock:
        try:
            win32.flock(lock, win32.LOCK_EX | win32.LOCK_NB)
        except BlockingIOError:
            return 0
        compat._write(INFO, {"pid": os.getpid(), "version": VERSION})
        from . import exclusive_proxy
        monitor = _Task(exclusive_proxy.Manager().serve)
        monitor.start()
        tasks, gate, gate_raw = {}, None, None
        while not STOP.exists():
            try:
                wanted = {int(p.parent.name) for p in lanes.ROOT.glob("*/enabled")
                          if p.parent.name.isdecimal() and int(p.parent.name) in lanes.PORTS}
                for port in list(tasks):
                    if port not in wanted:
                        tasks[port].done.set()
                    # Also covers a port removed and created again between two rounds.
                    if not tasks[port].is_alive():
                        del tasks[port]
                for port in wanted - tasks.keys():
                    tasks[port] = _Task(lanes._worker, port)
                    tasks[port].start()
                raw = globalgate.profile()
                if raw != gate_raw or (gate and not gate.is_alive()):
                    if gate:
                        gate.done.set()
                        gate.join(8)
                    gate, gate_raw = None, raw
                    if raw:
                        gate = _Task(_gateway, raw)
                        gate.start()
            except OSError:
                pass
            time.sleep(0.25)
        for task in [monitor, *tasks.values(), *([gate] if gate else [])]:
            task.done.set()
        deadline = time.monotonic() + 10
        for task in [monitor, *tasks.values(), *([gate] if gate else [])]:
            task.join(max(0, deadline - time.monotonic()))
    return 0
