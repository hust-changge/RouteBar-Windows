"""A per-launch process independent of the tray, CLI and network worker."""
import _winapi
import ctypes as c
from ctypes import wintypes as w
import re
import secrets
import subprocess
import threading
import time

from . import agent, compat, creation_events, instance_guard, launch_policy, win32
from .compat import lanes

_create = win32._api(win32.k32, "CreateEventW", w.HANDLE, w.LPVOID, w.BOOL, w.BOOL, w.LPCWSTR)
_open = win32._api(win32.k32, "OpenEventW", w.HANDLE, w.DWORD, w.BOOL, w.LPCWSTR)
_signal = win32._api(win32.k32, "SetEvent", w.BOOL, w.HANDLE)
_PREFIX = "Local\\RouteBar.Start."
_FAILED = "无法确认应用的启动保护。请检查线路状态后重试。"


class Watcher:
    policy = None

    def prepare(self, record):
        self.policy = launch_policy.Policy(record)

    def close(self):
        if self.policy is not None:
            self.policy.close()


def _service_ready(binding, record):
    """Check the actual listening helper, without sending or reading any credentials."""
    from . import antigravity_ipc, exclusive
    if not binding:
        return True
    try:
        antigravity_ipc.listener(binding, exclusive.service_port(binding), dict(record["members"]))
        return True
    except OSError:
        return False


def start(key, *, binding=None, restore_session=False):
    """The client holds the operation lock until the new tree is admitted."""
    token = secrets.token_hex(24)
    event = win32._check(_create(None, True, False, _PREFIX + token))
    try:
        if c.get_last_error() == 183:
            raise lanes._Error(_FAILED)
        command = agent.command("--supervise", key, token)
        if restore_session:
            command.append("restore-chrome")
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, cwd=str(compat.DATA), close_fds=True,
                                 creationflags=subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS,
                                 env=agent.clean_environment())
        threading.Thread(target=child.wait, daemon=True).start()
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline and child.poll() is None:
            if _winapi.WaitForSingleObject(event, 80) == 0:
                earliest = time.monotonic() + 1.2
                while child.poll() is None and time.monotonic() < deadline:
                    time.sleep(.12)
                    try:
                        record = instance_guard._load(instance_guard._record(key))
                    except FileNotFoundError:
                        break
                    if not (record.get("mode") == "supervised" and record["state"] == "watching"
                            and instance_guard.created(record["pid"]) == record["created"]
                            and record["launcher"] == child.pid
                            and record["launcherCreated"] == instance_guard.created(child.pid)):
                        raise lanes._Error(_FAILED)
                    if time.monotonic() >= earliest and _service_ready(binding, record):
                        return
                if binding:
                    raise lanes._Error("应用启动未完成，未能核实本机语言服务。请完全退出 Antigravity 后重试。")
                raise lanes._Error(_FAILED)
        raise lanes._Error(_FAILED)
    finally:
        win32.CloseHandle(event)


def host(args):
    # Fixed application ID only. Never accept arbitrary commands, paths or
    # environment overrides from the client.
    if (len(args) not in (2, 3) or (len(args) == 3 and args[2] != "restore-chrome")
            or not re.fullmatch("[0-9a-f]{16}", args[0])
            or not re.fullmatch("[0-9a-f]{48}", args[1])):
        return 2
    from . import apps, force
    event = _open(2, False, _PREFIX + args[1])
    if not event:
        return 2
    watcher = Watcher()
    try:
        if not agent._current() or force.status()["locked"]:
            return 1
        child = apps.launch(args[0], supervisor=watcher, restore_session=len(args) == 3)
        child.close()
        creation_events.watch(watcher.policy, lambda: _signal(event))
        return 0
    except Exception:
        return 1
    finally:
        watcher.close()
        win32.CloseHandle(event)
