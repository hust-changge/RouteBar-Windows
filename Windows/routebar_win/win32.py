"""Small ctypes layer: locks, DPAPI, process and TCP tables, jobs, named pipes."""
import ctypes
from ctypes import wintypes as w
import ipaddress
import json
import msvcrt
import socket
import struct
import threading
import time
from typing import NamedTuple

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
crypt = ctypes.WinDLL("crypt32", use_last_error=True)
adv = ctypes.WinDLL("advapi32", use_last_error=True)
iphlp = ctypes.WinDLL("iphlpapi")
ntdll = ctypes.WinDLL("ntdll")


def _api(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.restype, fn.argtypes = result, args
    return fn


def _check(ok):
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    return ok


CloseHandle = _api(k32, "CloseHandle", w.BOOL, w.HANDLE)
LocalFree = _api(k32, "LocalFree", w.HLOCAL, w.HLOCAL)

# --- advisory file locks -------------------------------------------------


class _Overlapped(ctypes.Structure):
    _fields_ = [("Internal", ctypes.c_void_p), ("InternalHigh", ctypes.c_void_p),
                ("Offset", w.DWORD), ("OffsetHigh", w.DWORD), ("hEvent", w.HANDLE)]


LockFileEx = _api(k32, "LockFileEx", w.BOOL, w.HANDLE, w.DWORD, w.DWORD, w.DWORD, w.DWORD,
                  ctypes.POINTER(_Overlapped))
UnlockFileEx = _api(k32, "UnlockFileEx", w.BOOL, w.HANDLE, w.DWORD, w.DWORD, w.DWORD,
                    ctypes.POINTER(_Overlapped))
LOCK_SH, LOCK_EX, LOCK_NB, LOCK_UN = 1, 2, 4, 8


def flock(stream, flags):
    """fcntl.flock semantics. The locked byte lies far past any real content."""
    fd = stream if isinstance(stream, int) else stream.fileno()
    handle = msvcrt.get_osfhandle(fd)
    area = _Overlapped(OffsetHigh=0x40000000)
    if flags & LOCK_UN:
        _check(UnlockFileEx(handle, 0, 1, 0, ctypes.byref(area)))
        return
    mode = (2 if flags & LOCK_EX else 0) | (1 if flags & LOCK_NB else 0)
    if not LockFileEx(handle, mode, 0, 1, 0, ctypes.byref(area)):
        code = ctypes.get_last_error()
        if code in (33, 997):  # ERROR_LOCK_VIOLATION, ERROR_IO_PENDING
            raise BlockingIOError(code, "locked")
        raise ctypes.WinError(code)


# --- DPAPI ---------------------------------------------------------------


class _Blob(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("data", ctypes.c_void_p)]


for _name in ("CryptProtectData", "CryptUnprotectData"):
    _api(crypt, _name, w.BOOL, ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.POINTER(_Blob),
         ctypes.c_void_p, ctypes.c_void_p, w.DWORD, ctypes.POINTER(_Blob))


def _dpapi(fn, data, entropy):
    keep = [ctypes.create_string_buffer(x, len(x) or 1) for x in (data, entropy)]
    source, extra = (_Blob(len(x), ctypes.addressof(b)) for x, b in zip((data, entropy), keep))
    out = _Blob()
    # CRYPTPROTECT_UI_FORBIDDEN. Bound to the current Windows account.
    _check(fn(ctypes.byref(source), None, ctypes.byref(extra), None, None, 1, ctypes.byref(out)))
    try:
        return ctypes.string_at(out.data, out.size)
    finally:
        LocalFree(out.data)


def protect(data, entropy):
    return _dpapi(crypt.CryptProtectData, data, entropy)


def unprotect(data, entropy):
    return _dpapi(crypt.CryptUnprotectData, data, entropy)


# --- TCP table -----------------------------------------------------------


class Tcp(NamedTuple):
    state: int
    local: str
    lport: int
    remote: str
    rport: int
    pid: int


LISTEN, ESTABLISHED = 2, 5
_table = _api(iphlp, "GetExtendedTcpTable", w.DWORD, ctypes.c_void_p, ctypes.POINTER(w.DWORD),
              w.BOOL, w.ULONG, ctypes.c_int, w.ULONG)


def _port(raw):
    return socket.ntohs(raw & 0xFFFF)


def tcp_table():
    rows = []
    for family in (socket.AF_INET, socket.AF_INET6):
        size = w.DWORD(1 << 16)
        for _ in range(8):
            buf = ctypes.create_string_buffer(size.value)
            code = _table(buf, ctypes.byref(size), False, int(family), 5, 0)
            if code == 0:
                break
            if code != 122:  # ERROR_INSUFFICIENT_BUFFER
                raise OSError(code, "GetExtendedTcpTable")
            size.value += 8192
        else:
            raise OSError("GetExtendedTcpTable")
        count, = struct.unpack_from("<I", buf, 0)
        if family == socket.AF_INET:
            for state, la, lp, ra, rp, pid in struct.iter_unpack("<I4sI4sII", buf.raw[4:4 + 24 * count]):
                rows.append(Tcp(state, socket.inet_ntoa(la), _port(lp), socket.inet_ntoa(ra), _port(rp), pid))
        else:
            for la, _, lp, ra, _, rp, state, pid in struct.iter_unpack("<16sII16sIIII", buf.raw[4:4 + 56 * count]):
                rows.append(Tcp(state, str(ipaddress.IPv6Address(la)), _port(lp),
                                str(ipaddress.IPv6Address(ra)), _port(rp), pid))
    return rows


# --- processes -----------------------------------------------------------


class _Entry(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("usage", w.DWORD), ("pid", w.DWORD), ("heap", ctypes.c_void_p),
                ("module", w.DWORD), ("threads", w.DWORD), ("parent", w.DWORD), ("pri", w.LONG),
                ("flags", w.DWORD), ("name", w.WCHAR * 260)]


Snapshot = _api(k32, "CreateToolhelp32Snapshot", w.HANDLE, w.DWORD, w.DWORD)
First = _api(k32, "Process32FirstW", w.BOOL, w.HANDLE, ctypes.POINTER(_Entry))
Next = _api(k32, "Process32NextW", w.BOOL, w.HANDLE, ctypes.POINTER(_Entry))
OpenProcess = _api(k32, "OpenProcess", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
ImageName = _api(k32, "QueryFullProcessImageNameW", w.BOOL, w.HANDLE, w.DWORD, w.LPWSTR,
                 ctypes.POINTER(w.DWORD))
QueryProcess = _api(ntdll, "NtQueryInformationProcess", w.LONG, w.HANDLE, ctypes.c_int,
                    ctypes.c_void_p, w.ULONG, ctypes.POINTER(w.ULONG))


_DosDevice = _api(k32, "QueryDosDeviceW", w.DWORD, w.LPCWSTR, w.LPWSTR, w.DWORD)


def native_path(path):
    """The NT device name for an absolute, local DOS path, even after removal."""
    path = str(path)
    if path[1:3] != ":\\":
        raise ValueError("Expected local drive path")
    device = ctypes.create_unicode_buffer(32768)
    _check(_DosDevice(path[:2], device, len(device)))
    return (device.value + path[2:]).lower()


class Process(NamedTuple):
    pid: int
    parent: int
    name: str
    path: str


def processes():
    snap = Snapshot(2, 0)
    if snap in (None, w.HANDLE(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    result = []
    try:
        entry = _Entry(size=ctypes.sizeof(_Entry))
        more = First(snap, ctypes.byref(entry))
        while more:
            path = ""
            handle = OpenProcess(0x1000, False, entry.pid) if entry.pid else None
            if handle:
                buf, size = ctypes.create_unicode_buffer(32768), w.DWORD(32768)
                if ImageName(handle, 0, buf, ctypes.byref(size)):
                    path = buf.value
                CloseHandle(handle)
            result.append(Process(entry.pid, entry.parent, entry.name, path))
            more = Next(snap, ctypes.byref(entry))
    finally:
        CloseHandle(snap)
    return result


def command_line(pid):
    """Return None if the process ended or cannot be read."""
    handle = OpenProcess(0x1000, False, pid)
    if not handle:
        return None
    try:
        buf, size = ctypes.create_string_buffer(70000), w.ULONG()
        if QueryProcess(handle, 60, buf, len(buf), ctypes.byref(size)) < 0:
            return None
        length = struct.unpack_from("<H", buf, 0)[0]
        start = 2 * ctypes.sizeof(ctypes.c_void_p)  # UNICODE_STRING, then its text
        return buf.raw[start:start + length].decode("utf-16-le", "replace")
    finally:
        CloseHandle(handle)


# --- job object: child cores can never outlive the agent -------------------


class _Limits(ctypes.Structure):
    _fields_ = [("ptime", ctypes.c_int64), ("jtime", ctypes.c_int64), ("flags", w.DWORD),
                ("minws", ctypes.c_size_t), ("maxws", ctypes.c_size_t), ("active", w.DWORD),
                ("affinity", ctypes.c_size_t), ("priority", w.DWORD), ("scheduling", w.DWORD),
                ("io", ctypes.c_uint64 * 6), ("pmem", ctypes.c_size_t), ("jmem", ctypes.c_size_t),
                ("ppeak", ctypes.c_size_t), ("jpeak", ctypes.c_size_t)]


CreateJob = _api(k32, "CreateJobObjectW", w.HANDLE, ctypes.c_void_p, w.LPCWSTR)
SetJob = _api(k32, "SetInformationJobObject", w.BOOL, w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD)
AssignJob = _api(k32, "AssignProcessToJobObject", w.BOOL, w.HANDLE, w.HANDLE)
_job = None
_job_lock = threading.Lock()


def adopt(child):
    global _job
    with _job_lock:
        if _job is None:
            handle = _check(CreateJob(None, None))
            limits = _Limits(flags=0x2000)  # KILL_ON_JOB_CLOSE
            _check(SetJob(handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)))
            _job = handle
    _check(AssignJob(_job, int(child._handle)))


# --- named pipe HTTP -----------------------------------------------------

PipeServer = _api(k32, "GetNamedPipeServerProcessId", w.BOOL, w.HANDLE, ctypes.POINTER(w.ULONG))
WaitPipe = _api(k32, "WaitNamedPipeW", w.BOOL, w.LPCWSTR, w.DWORD)


class Pipe:
    """The private controller of one core. Refuses a pipe owned by any other process."""

    def __init__(self, name):
        self.name, self.pid = r"\\.\pipe" + "\\" + name, None

    def exists(self):
        return bool(WaitPipe(self.name, 1))

    def request(self, method, path, body=None, timeout=3):
        box = {}

        def work():
            try:
                box["value"] = self._exchange(method, path, body)
            except BaseException as exc:
                box["error"] = exc
        # Synchronous pipe I/O has no timeout. On expiry the caller kills the core.
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        thread.join(timeout)
        if thread.is_alive():
            raise TimeoutError("controller")
        if "error" in box:
            raise box["error"]
        return box["value"]

    def _exchange(self, method, path, body):
        data = b"" if body is None else json.dumps(body, ensure_ascii=False).encode()
        for attempt in range(20):
            try:
                stream = open(self.name, "r+b", buffering=0)
                break
            except OSError as exc:
                if getattr(exc, "winerror", None) != 231 and exc.errno != 22 or attempt == 19:
                    raise
                time.sleep(0.05)
        with stream:
            owner = w.ULONG()
            _check(PipeServer(msvcrt.get_osfhandle(stream.fileno()), ctypes.byref(owner)))
            if self.pid is None or owner.value != self.pid:
                raise PermissionError("Unexpected controller")
            # HTTP/1.0 keeps the reply unchunked and closes when complete.
            stream.write((f"{method} {path} HTTP/1.0\r\nHost: localhost\r\n"
                          "Content-Type: application/json\r\n"
                          f"Content-Length: {len(data)}\r\n\r\n").encode() + data)
            out = b""
            while len(out) < 1 << 24:
                try:
                    part = stream.read(65536)
                except OSError:
                    break
                if not part:
                    break
                out += part
        head, sep, payload = out.partition(b"\r\n\r\n")
        status = head.split(b" ", 2)
        if not sep or len(status) < 2 or not status[1].startswith(b"2"):
            raise OSError("controller")
        return payload


def user_sid():
    token = w.HANDLE()
    opener = _api(adv, "OpenProcessToken", w.BOOL, w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE))
    info = _api(adv, "GetTokenInformation", w.BOOL, w.HANDLE, ctypes.c_int, ctypes.c_void_p,
                w.DWORD, ctypes.POINTER(w.DWORD))
    text = _api(adv, "ConvertSidToStringSidW", w.BOOL, ctypes.c_void_p, ctypes.POINTER(w.LPWSTR))
    _check(opener(w.HANDLE(-1), 8, ctypes.byref(token)))
    try:
        buf, size = ctypes.create_string_buffer(512), w.DWORD()
        _check(info(token, 1, buf, len(buf), ctypes.byref(size)))
        sid, = struct.unpack_from("P", buf, 0)
        out = w.LPWSTR()
        _check(text(sid, ctypes.byref(out)))
        try:
            return out.value
        finally:
            LocalFree(ctypes.cast(out, ctypes.c_void_p))
    finally:
        CloseHandle(token)
