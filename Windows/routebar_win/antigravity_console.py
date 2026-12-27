"""Account for the Windows console host of Antigravity's language server.

The OS starts this helper for a console application. It never receives a
proxy grant and is never added to the app's persistent filtering rules.
"""
import ctypes
from ctypes import wintypes as w
from pathlib import Path

from . import instance_guard, win32


def _system_file(name):
    folder = ctypes.create_unicode_buffer(32768)
    size = win32._api(win32.k32, "GetSystemDirectoryW", w.UINT, w.LPWSTR, w.UINT)(folder, len(folder))
    if not 0 < size < len(folder):
        raise OSError("Cannot identify the system directory")
    path = Path(folder.value) / name
    sfc = ctypes.WinDLL("sfc.dll", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    protected = win32._api(sfc, "SfcIsFileProtected", w.BOOL, w.HANDLE, w.LPCWSTR)
    if path.resolve(strict=True) != path or not protected(None, str(path)):
        raise OSError("Cannot verify the system component")
    return win32.native_path(path)


def _system_host():
    return _system_file("conhost.exe")


def expected(allowed):
    if not allowed or Path(allowed[0]).name.lower() != "antigravity.exe":
        return None
    server = Path(allowed[0]).parent / "resources" / "bin" / "language_server.exe"
    if server not in map(Path, allowed[1:]):
        return None
    try:
        return _system_host(), win32.native_path(server)
    except (OSError, ValueError, AttributeError):
        return None


def _query(handle, kind, result):
    size = ctypes.sizeof(result)
    used = w.ULONG()
    status = win32.QueryProcess(handle, kind, ctypes.byref(result), size, ctypes.byref(used))
    if status < 0 or used.value != size:
        raise OSError("Console identity unavailable")
    return result


def _parent(handle, pid):
    # PROCESS_BASIC_INFORMATION, last two pointer-sized fields.
    info = _query(handle, 0, (ctypes.c_size_t * 6)())
    return info[5] if info[4] == pid else 0


def _host_pid(handle):
    # ProcessConsoleHostProcess. The two low bits are flags, not PID bits.
    value = _query(handle, 49, ctypes.c_size_t()).value
    return value & ~3 if value & 1 else 0


def _in_job(job, handle):
    belongs = w.BOOL()
    win32._check(instance_guard._InJob(handle, job, ctypes.byref(belongs)))
    return bool(belongs.value)


def attached(job, handle, pid, stamp, server):
    """Verify the association in both directions, including job and lifetime."""
    try:
        parent = _parent(handle, pid)
        owner = parent and instance_guard._open(parent)
        if not owner:
            return False
        try:
            return (_in_job(job, owner) and 0 < instance_guard._created(owner) <= stamp
                    and instance_guard._image(owner, native=True) == server
                    and _host_pid(owner) == pid)
        finally:
            win32.CloseHandle(owner)
    except OSError:
        return False
