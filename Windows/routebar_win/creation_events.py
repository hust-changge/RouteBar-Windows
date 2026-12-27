"""Creation-time gate for a process tree launched by this thread.

Only Windows lifecycle events are used. There is no attach operation, memory
inspection, signal injection or modification of the supervised application's code.
"""
import ctypes as c
from ctypes import wintypes as w
import time

from . import win32


class _Exception(c.Structure):
    _fields_ = [("code", w.DWORD), ("flags", w.DWORD), ("record", w.LPVOID),
                ("address", w.LPVOID), ("count", w.DWORD), ("params", c.c_size_t * 15),
                ("first", w.DWORD)]


class _Creation(c.Structure):
    _fields_ = [("file", w.HANDLE), ("process", w.HANDLE), ("thread", w.HANDLE)]


class _Payload(c.Union):
    _fields_ = [("exception", _Exception), ("creation", _Creation), ("file", w.HANDLE)]


class _Event(c.Structure):
    _fields_ = [("event", w.DWORD), ("pid", w.DWORD), ("tid", w.DWORD), ("info", _Payload)]


_wait = win32._api(win32.k32, "WaitForDebugEventEx", w.BOOL, c.POINTER(_Event), w.DWORD)
_continue = win32._api(win32.k32, "ContinueDebugEvent", w.BOOL, w.DWORD, w.DWORD, w.DWORD)
_preserve = win32._api(win32.k32, "DebugSetProcessKillOnExit", w.BOOL, w.BOOL)
_CONTINUE = 0x00010002
_PASS = 0x80010001


def watch(policy, ready):
    """Run in the creating thread until the final supervised process exits."""
    active, starting = set(), set()
    root = policy.record["pid"]
    deadline = time.monotonic() + 10
    event = _Event()
    while True:
        if not _wait(c.byref(event), 500):
            if c.get_last_error() == 121 and (active or time.monotonic() < deadline):
                continue
            raise c.WinError(c.get_last_error())
        pid, kind = event.pid, event.event
        status = _CONTINUE
        first = False
        if kind == 3:  # CREATE_PROCESS_DEBUG_EVENT
            try:
                if not active:
                    if pid != root:
                        raise OSError("Unexpected root")
                    # A separate watcher survives the UI and proxy agent. A
                    # watcher failure revokes ingress without closing documents.
                    win32._check(_preserve(False))
                    first = True
                policy.admit(pid, event.info.creation.process)
                active.add(pid)
                starting.add(pid)
            finally:
                if event.info.creation.file:
                    win32.CloseHandle(event.info.creation.file)
        elif kind == 5:  # EXIT_PROCESS_DEBUG_EVENT
            active.discard(pid)
            starting.discard(pid)
            if pid == root:
                policy.close_bridges()
        elif kind == 6 and event.info.file:  # LOAD_DLL_DEBUG_EVENT
            win32.CloseHandle(event.info.file)
        elif kind == 1:
            exc = event.info.exception
            if pid in starting and exc.first and exc.code == 0x80000003:
                starting.remove(pid)  # Windows' one initial breakpoint
            else:
                status = _PASS
        win32._check(_continue(pid, event.tid, status))
        if first:
            ready()
        if kind == 5 and not active:
            return
