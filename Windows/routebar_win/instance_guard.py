"""A per-launch Windows job for the exclusive local proxy.

Only matching live (PID, creation time) pairs may use the private listener.
A job tracks descendants, it is not a packet filter. In particular, discovering
an uncovered child cannot prevent that child's first direct network packet.
Out-of-job activation (e.g. a broker) is not assumed to be covered.
"""
import _winapi
from contextlib import ExitStack
import ctypes
from ctypes import wintypes as w
import json
import msvcrt
import os
from pathlib import Path
import re
import secrets
import subprocess
import threading
import time

from . import agent, compat, win32
from .compat import lanes


_Query = win32._api(win32.k32, "QueryInformationJobObject", w.BOOL, w.HANDLE, ctypes.c_int,
                    ctypes.c_void_p, w.DWORD, ctypes.c_void_p)
_InJob = win32._api(win32.k32, "IsProcessInJob", w.BOOL, w.HANDLE, w.HANDLE, ctypes.POINTER(w.BOOL))
_OpenJob = win32._api(win32.k32, "OpenJobObjectW", w.HANDLE, w.DWORD, w.BOOL, w.LPCWSTR)
_Times = win32._api(win32.k32, "GetProcessTimes", w.BOOL, w.HANDLE, *([ctypes.c_void_p] * 4))
_Resume = win32._api(win32.k32, "ResumeThread", w.DWORD, w.HANDLE)
_CreatePort = win32._api(win32.k32, "CreateIoCompletionPort", w.HANDLE, w.HANDLE, w.HANDLE,
                         ctypes.c_size_t, w.DWORD)
_GetEvent = win32._api(win32.k32, "GetQueuedCompletionStatus", w.BOOL, w.HANDLE,
                       ctypes.POINTER(w.DWORD), ctypes.POINTER(ctypes.c_size_t),
                       ctypes.POINTER(ctypes.c_void_p), w.DWORD)
_Wake = win32._api(win32.k32, "PostQueuedCompletionStatus", w.BOOL, w.HANDLE, w.DWORD,
                   ctypes.c_size_t, ctypes.c_void_p)
_NEW_PROCESS = 6
_ASSOCIATE_PORT = 7
_KILL_ON_CLOSE = 0x2000
_WAIT = 15
_PENDING = "正在核对进程与独占入口。"
_FAILED = "无法核对受控进程，已暂停代理。"
_LOST = "进程监控已中断，已暂停代理。请完全退出应用后重新启动。"
_UNKNOWN = "检测到未能核对的短时子进程，已暂停代理。"
_UNCOVERED = "检测到未受保护的子进程，已暂停代理。"
_REFUSED = "无法启用独占入口，未启动应用。"
_ERROR = (OSError, ValueError, TypeError, KeyError, OverflowError)
_sessions = {}  # Owned exclusively by the agent's single polling loop.


class _ProcessList(ctypes.Structure):
    _fields_ = [("assigned", w.DWORD), ("used", w.DWORD), ("pids", ctypes.c_size_t * 4096)]


class _Accounting(ctypes.Structure):
    _fields_ = [("times", ctypes.c_int64 * 4), ("faults", w.DWORD), ("total", w.DWORD),
                ("active", w.DWORD), ("terminated", w.DWORD)]


def _query(job, kind, data):
    win32._check(_Query(job, kind, ctypes.byref(data), ctypes.sizeof(data), None))
    return data


def _birth(handle):
    times = [ctypes.c_uint64() for _ in range(4)]
    win32._check(_Times(handle, *(ctypes.byref(stamp) for stamp in times)))
    return times[0].value


def _created(handle):
    if _winapi.WaitForSingleObject(handle, 0) != _winapi.WAIT_TIMEOUT:
        return 0
    return _birth(handle)


def _open(pid):
    # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
    return win32.OpenProcess(0x101000, False, pid)


def created(pid):
    """Return native FILETIME ticks for a live process, or zero if unverified."""
    if type(pid) is not int or not 0 < pid <= 0xffffffff:
        return 0
    handle = _open(pid)
    if not handle:
        return 0
    try:
        return _created(handle)
    except OSError:
        return 0
    finally:
        win32.CloseHandle(handle)


def _image(handle, *, native=False):
    data, length = ctypes.create_unicode_buffer(32768), w.DWORD(32768)
    win32._check(win32.ImageName(handle, int(native), data, ctypes.byref(length)))
    return os.path.normcase(data.value)


def safe_name(image):
    # The reason is persisted and shown in the UI. Never expose directories or
    # use the display name for admission; the job compares full native paths.
    name = os.path.basename(image)
    if (len(name) > 64 or not image.isprintable() or
            not re.fullmatch(r"[\w .\-\u3400-\u4dbf\u4e00-\u9fff]+\.exe", name, re.ASCII | re.IGNORECASE)):
        return ""
    stem = name[:-4]
    if stem.strip(" .") != stem or ".." in stem or ".exe" in stem.lower():
        return ""
    return name


def _uncovered_reason(image):
    name = safe_name(image)
    if not name:
        return _UNCOVERED
    return f"检测到未受保护的子进程「{name}」，已暂停代理。"


def _record(key):
    if not re.fullmatch("[0-9a-f]{16}", key):
        raise ValueError("Invalid application identity")
    return compat.DATA / f"instance-{key}.bin"


def _save(record):
    path = _record(record["id"])
    raw = json.dumps(record, ensure_ascii=False).encode()
    compat._write(path, win32.protect(raw, path.name.encode()))


def _load(path):
    raw = win32.unprotect(compat._retry(path.read_bytes), path.name.encode())
    record = json.loads(raw)
    if path != _record(record["id"]):
        raise ValueError("Invalid launch record")
    return record


def _public(record):
    result = {key: record[key] for key in ("id", "port", "exclusivePort", "pid", "created", "state", "reason")}
    result["count"] = len(record["members"])
    result["pids"] = dict(record["members"]) if result["state"] == "watching" else {}
    if record.get("mode") == "supervised":
        result.update(mode="supervised", blocked=record.get("blocked", 0),
                      lastBlocked=record.get("lastBlocked", ""),
                      blockedSource=record.get("blockedSource", ""))
    return result


def status(row):
    """Read the agent snapshot without reopening an old job or granting access."""
    try:
        record = _load(_record(row["id"]))
        if (record["agentCreated"] != created(record["agent"]) or
                (record.get("mode") == "supervised" and
                 created(record["launcher"]) != record["launcherCreated"])):
            record.update(state="fault", reason=_LOST)
        return _public(record)
    except FileNotFoundError:
        return None
    except _ERROR:
        return dict(id=row.get("id"), port=row.get("port"), exclusivePort=row.get("exclusivePort"),
                    pid=0, created=0, state="fault", reason=_FAILED, count=0, pids={})


class _Association(ctypes.Structure):
    _fields_ = [("key", ctypes.c_size_t), ("port", w.HANDLE)]


class _History:
    """Capture identities between job snapshots. This never grants socket access."""

    def __init__(self, job, allowed, decisions=None):
        from . import antigravity_console, antigravity_listing
        self.job = job
        self.decisions = decisions
        self.allowed = {win32.native_path(path) for path in allowed}
        self.console = antigravity_console.expected(allowed)
        self.listing = antigravity_listing.expected(allowed[0], self.console) if self.console else None
        self.hosts = set()
        self.seen = set()
        self.fault = None
        self.changed = threading.Condition()
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._observe, name="RouteBar job events", daemon=True)
        self.port = win32._check(_CreatePort(-1, None, 0, 1))
        try:
            # The launcher is still suspended. Windows also reports existing members.
            link = _Association(1, self.port)
            win32._check(win32.SetJob(job, _ASSOCIATE_PORT, ctypes.byref(link), ctypes.sizeof(link)))
            self.thread.start()
        except BaseException:
            win32.CloseHandle(self.port)
            raise

    def identify(self, pid, handle):
        belongs = w.BOOL()
        win32._check(_InJob(handle, self.job, ctypes.byref(belongs)))
        if not belongs.value:
            return 0
        stamp = _birth(handle)
        # PROCESS_NAME_NATIVE works even if the process exits while we hold its handle.
        image = _image(handle, native=True)
        if getattr(self, "decisions", None) is not None and image not in self.allowed:
            # Only the creation supervisor can account for a denied child.
            # System console hosts may also be created directly by Windows.
            if not self.console or image != self.console[0]:
                return 0
        console = self.console
        listing = getattr(self, "listing", None)
        if console and stamp and (image == console[0] or listing and image in (listing.system, listing.relay)):
            from . import antigravity_console
            # The creation notification can precede Windows setting the
            # server's console association. Never admit the host as a client.
            with self.changed:
                if (pid, stamp) in self.hosts:
                    return 0
            for attempt in range(10):
                if ((image == console[0] and antigravity_console.attached(self.job, handle, pid, stamp, console[1]))
                        or (listing and listing.check(self.job, handle, pid, stamp, image))):
                    with self.changed:
                        self.hosts.add((pid, stamp))
                        self.seen.add((pid, stamp))
                        self.changed.notify_all()
                    return 0
                if attempt < 9:
                    time.sleep(.02)
        with self.changed:
            if image not in self.allowed:
                if getattr(self, "decisions", None) is not None:
                    return 0
                self.fault = self.fault or _uncovered_reason(image)
                self.changed.notify_all()
                return 0
            elif stamp:
                self.seen.add((pid, stamp))
            self.changed.notify_all()
        return stamp

    def _capture(self, pid):
        # Open immediately, before a helper can exit and its PID can be reused.
        handle = win32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return
        try:
            self.identify(pid, handle)
        except OSError:
            pass  # the cumulative count still requires proof from a snapshot
        finally:
            win32.CloseHandle(handle)

    def _observe(self):
        msg, key, pid = w.DWORD(), ctypes.c_size_t(), ctypes.c_void_p()
        try:
            while not self.stopping.is_set():
                if not _GetEvent(self.port, ctypes.byref(msg), ctypes.byref(key), ctypes.byref(pid), 500):
                    if ctypes.get_last_error() == _winapi.WAIT_TIMEOUT:
                        continue
                    break
                if key.value == 1 and msg.value == _NEW_PROCESS and pid.value:
                    self._capture(pid.value)
        finally:
            if not self.stopping.is_set():
                with self.changed:
                    self.fault = self.fault or _FAILED
                    self.changed.notify_all()

    def check(self, total):
        if getattr(self, "decisions", None) is not None:
            self.decisions.reconcile(self, total)
        with self.changed:
            # Notifications can be delayed or lost. Give an in-flight lookup a
            # bounded chance to finish, never infer trust from a PID or an exit.
            if not self.changed.wait_for(lambda: self.fault or len(self.seen) >= total, timeout=.05):
                return _UNKNOWN
            return self.fault

    def close(self):
        self.stopping.set()
        _Wake(self.port, 0, 0, None)
        self.thread.join()
        win32.CloseHandle(self.port)


class _Session:
    def __init__(self, record):
        self.record = record
        # JOB_OBJECT_QUERY | JOB_OBJECT_SET_ATTRIBUTES for the private completion port.
        self.job = win32._check(_OpenJob(6, False, record["job"]))
        try:
            decisions = None
            if record.get("mode") == "supervised":
                from .launch_policy import Decisions
                decisions = Decisions(record)
            self.history = _History(self.job, record["allowed"], decisions)
        except BaseException:
            win32.CloseHandle(self.job)
            raise
        self.starting = True

    def close(self):
        self.history.close()
        if self.history.decisions:
            self.history.decisions.close()
        win32.CloseHandle(self.job)

    def scan(self):
        record = self.record
        total = _query(self.job, 1, _Accounting()).total  # include short-lived descendants
        active = _query(self.job, 3, _ProcessList())
        if active.used != active.assigned:
            raise OSError("Incomplete process list")
        if not active.used:
            return False
        if self.starting:
            self.starting = bool(_query(self.job, 9, win32._Limits()).flags & _KILL_ON_CLOSE)
            if self.starting and created(record["launcher"]) != record["launcherCreated"]:
                return False  # launcher died while the target was still suspended
        members = []
        for pid in active.pids[:active.used]:
            handle = _open(pid)
            if not handle:
                if ctypes.get_last_error() != 87:  # invalid PID means it may have just exited
                    raise ctypes.WinError(ctypes.get_last_error())
                continue
            try:
                stamp = self.history.identify(pid, handle)
                if stamp and _winapi.WaitForSingleObject(handle, 0) == _winapi.WAIT_TIMEOUT:
                    members.append([pid, stamp])
            finally:
                win32.CloseHandle(handle)
        record["members"] = members
        if record["state"] != "fault":
            if reason := self.history.check(total):
                record.update(state="fault", reason=reason)
        return True


def _admit(record, ready):
    # A pending request is one-shot, bound to this exact agent and launcher.
    session = _Session(record)
    try:
        if (session.scan() and session.starting and record["state"] == "pending"
                and record["members"] == [[record["pid"], record["created"]]]):
            record.update(state="watching", reason="")
            if ready(dict(_public(record), allowed=tuple(record["allowed"]))) is True:
                _save(record)
                _sessions[record["id"]] = session
                return
        record.update(state="fault", reason=_REFUSED)
        _save(record)
    finally:
        if record["id"] not in _sessions:
            session.close()


def clear_stopped(key):
    """Only on explicit rule release, after both executable and job checks."""
    marker = _record(key)
    try:
        record = _load(marker)
        if any(created(pid) == stamp for pid, stamp in record["members"]):
            raise lanes._Error("请先完全退出应用和辅助程序，再解除独占保护。")
    except FileNotFoundError:
        return
    except (KeyError, TypeError, OSError):
        # A damaged snapshot grants no access. Process paths are checked by the caller.
        pass
    except ValueError as exc:
        if isinstance(exc, lanes._Error):
            raise
    marker.unlink(missing_ok=True)


def revoke(key):
    """Fail one live job closed without affecting unrelated applications."""
    if session := _sessions.get(key):
        session.record.update(state="fault", reason=_LOST)
        try:
            _save(session.record)
        except _ERROR:
            pass  # the ingress still closes immediately


def poll(ready=None):
    """Agent-only poll. Absence from the watching set always means deny.

    ready(snapshot) must synchronously prepare the exclusive listener before
    startup is acknowledged. An interrupted launch is never replayed.
    """
    result = []
    for key, session in list(_sessions.items()):
        record = session.record
        try:
            if not session.scan():
                session.close()
                del _sessions[key]
                _record(key).unlink(missing_ok=True)
                continue
            old = _load(_record(key))
            if old["job"] != record["job"]:
                raise ValueError("Mismatched job")
            if old != record:
                _save(record)
        except _ERROR:
            record.update(state="fault", reason=_FAILED)
            try:
                _save(record)
            except _ERROR:
                pass  # the listener must still receive the deny decision
        result.append(_public(record))
    for path in compat.DATA.glob("instance-*.bin"):
        if path.stem.removeprefix("instance-") in _sessions:
            continue
        try:
            record = _load(path)
            if (record["state"] == "pending" and record["agent"] == os.getpid()
                    and created(os.getpid()) == record["agentCreated"] and ready is not None):
                try:
                    _admit(record, ready)
                except Exception:
                    # A rejected/failed listener must never resume a suspended target.
                    record.update(state="fault", reason=_REFUSED)
                    _save(record)
            elif not any(created(pid) == stamp for pid, stamp in record["members"]):
                path.unlink(missing_ok=True)
                continue
            elif record["state"] != "fault":
                record.update(state="fault", reason=_LOST)
                _save(record)
            result.append(_public(record))
        except _ERROR:
            # No valid launch state means no admission, even after a restart.
            continue
    return result


class _Child:
    def __init__(self, handle, pid, stamp):
        self.handle, self.pid, self.created = handle, pid, stamp
        self.returncode = None

    def wait(self, timeout=None):
        if self.returncode is None:
            ms = _winapi.INFINITE if timeout is None else max(0, round(timeout * 1000))
            if _winapi.WaitForSingleObject(self.handle, ms) == _winapi.WAIT_TIMEOUT:
                raise subprocess.TimeoutExpired("application", timeout)
            self.returncode = _winapi.GetExitCodeProcess(self.handle)
            self.close()
        return self.returncode

    def close(self):
        if self.handle:
            win32.CloseHandle(self.handle)
            self.handle = None

    __del__ = close


def _suspended(path, args, env, interactive, *, supervised=False):
    flags = 0x00000004  # CREATE_SUSPENDED
    if supervised:
        flags |= 0x00000001  # DEBUG_PROCESS, this new tree only
    cwd = None
    info = subprocess.STARTUPINFO()
    with ExitStack() as stack:
        null = stack.enter_context(open(os.devnull, "r+b"))
        devnull = msvcrt.get_osfhandle(null.fileno())
        if interactive:
            handles = [_winapi.GetStdHandle(index) or devnull for index in
                       (_winapi.STD_INPUT_HANDLE, _winapi.STD_OUTPUT_HANDLE, _winapi.STD_ERROR_HANDLE)]
        else:
            flags |= subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
            cwd = str(Path(path).parent)
            handles = [devnull] * 3
        # Never inherit job, agent, or unrelated GUI handles.
        inherited = []
        current = _winapi.GetCurrentProcess()
        for handle in handles:
            duplicate = _winapi.DuplicateHandle(current, handle, current, 0, True, _winapi.DUPLICATE_SAME_ACCESS)
            stack.callback(win32.CloseHandle, duplicate)
            inherited.append(duplicate)
        info.dwFlags |= _winapi.STARTF_USESTDHANDLES
        info.hStdInput, info.hStdOutput, info.hStdError = inherited
        # As in subprocess, old console pseudo-handles cannot go in the attribute list.
        permitted = [h for h in inherited if h & 3 != 3 or _winapi.GetFileType(h) != _winapi.FILE_TYPE_CHAR]
        if permitted:
            info.lpAttributeList = {"handle_list": permitted}
        return _winapi.CreateProcess(path, subprocess.list2cmdline([path, *args]), None, None, bool(permitted),
                                     flags, env, cwd, info)


def _wait_for_agent(record):
    deadline = time.monotonic() + _WAIT
    while time.monotonic() < deadline:
        if created(record["agent"]) != record["agentCreated"]:
            break
        value = _load(_record(record["id"]))
        if value["job"] != record["job"]:
            break
        if value["state"] == "watching":
            return
        if value["state"] != "pending":
            break
        time.sleep(.05)
    raise lanes._Error(_REFUSED)


def launch(row, path, args, env, helpers, *, interactive=False, supervisor=None):
    """Caller holds the application operation lock and has verified firewall paths."""
    marker = _record(row["id"])
    if marker.exists():
        raise lanes._Error("上次受控启动尚未结束，请完全退出该应用后重试。")
    try:
        agent_pid = compat._read(agent.INFO)["pid"]
    except _ERROR:
        raise lanes._Error(_REFUSED) from None
    agent_stamp = created(agent_pid)
    if not agent_stamp:
        raise lanes._Error(_REFUSED)
    name = "Local\\RouteBar.Instance." + secrets.token_hex(24)
    job = win32._check(win32.CreateJob(None, name))
    try:
        if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
            raise lanes._Error(_REFUSED)
        # Only the not-yet-started process may be discarded if setup fails.
        limits = win32._Limits(flags=_KILL_ON_CLOSE)
        win32._check(win32.SetJob(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)))
        process, thread, pid, _ = _suspended(str(path), args, env, interactive,
                                             supervised=supervisor is not None)
        suspended = True
        try:
            win32._check(win32.AssignJob(job, process))
            stamp = _created(process)
            if not stamp or _image(process) != os.path.normcase(path):
                raise lanes._Error(_REFUSED)
            record = dict(id=row["id"], port=row["port"], exclusivePort=row["exclusivePort"],
                          pid=pid, created=stamp, job=name, members=[[pid, stamp]],
                          allowed=[os.path.normcase(p) for p in (path, *helpers)],
                          agent=agent_pid, agentCreated=agent_stamp, launcher=os.getpid(),
                          launcherCreated=created(os.getpid()), state="pending", reason=_PENDING)
            if supervisor is not None:
                record.update(mode="supervised", blocked=0, lastBlocked="")
                supervisor.prepare(record)
            _save(record)
            _wait_for_agent(record)
            # Agent shutdown closes the listener, never a user's running work.
            limits.flags = 0
            win32._check(win32.SetJob(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)))
            suspended = False  # do not terminate a running target on asynchronous interruption
            previous = _Resume(thread)
            if previous != 1:
                suspended = previous != 0
                raise lanes._Error(_REFUSED)
        except BaseException:
            try:
                if suspended:
                    _winapi.TerminateProcess(process, 1)
            finally:
                win32.CloseHandle(process)
                marker.unlink(missing_ok=True)
            raise
        finally:
            win32.CloseHandle(thread)
        return _Child(process, pid, stamp)
    finally:
        win32.CloseHandle(job)
