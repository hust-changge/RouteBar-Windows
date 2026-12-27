"""Identify Antigravity's local WSL menu enumeration, never a distro launch.

Only the in-box command with exactly --list --verbose and its verified
system helpers count toward job history. None may use the private proxy.
"""
import ctypes
from ctypes import wintypes as w
from pathlib import Path
import re

from . import antigravity_console, codex_signer, instance_guard, win32


def _relay():
    # CSIDL_PROGRAM_FILES from Windows, independent of the child's environment.
    buf = ctypes.create_unicode_buffer(32768)
    get = win32._api(ctypes.WinDLL("shell32.dll", winmode=0x800), "SHGetFolderPathW",
                     w.LONG, w.HWND, ctypes.c_int, w.HANDLE, w.DWORD, w.LPWSTR)
    if get(None, 0x26, None, 0, buf):
        return None
    path = Path(buf.value) / "WSL" / "wsl.exe"
    if (path.is_file() and path.resolve(strict=True) == path
            and codex_signer.organization(path) == "Microsoft Corporation"):
        return win32.native_path(path)
    return None


def expected(main, console):
    if not console:
        return None
    try:
        system = antigravity_console._system_file("wsl.exe")
        return Listing(win32.native_path(main), system, _relay(), console[0])
    except (OSError, ValueError, AttributeError):
        return None


def _command(pid, system):
    command = win32.command_line(pid) or ""
    match = re.fullmatch(r'(?:"([^"]+)"|([^\s"]+)) --list --verbose', command)
    if not match:
        return False
    path = match[1] or match[2]
    return bool(re.fullmatch(r"[A-Za-z]:\\[^\r\n]+", path) and win32.native_path(path) == system)


def _owner(job, handle, pid, stamp):
    parent = antigravity_console._parent(handle, pid)
    owner = parent and instance_guard._open(parent)
    if not owner:
        return None
    try:
        birth = instance_guard._created(owner)
        if 0 < birth <= stamp and antigravity_console._in_job(job, owner):
            return parent, birth, instance_guard._image(owner, native=True)
    finally:
        win32.CloseHandle(owner)
    return None


class Listing:
    def __init__(self, main, system, relay, console):
        self.main, self.system, self.relay, self.console = main, system, relay, console
        self.verified = set()

    def check(self, job, handle, pid, stamp, image):
        if not image or image not in (self.system, self.relay, self.console):
            return False
        try:
            owner = _owner(job, handle, pid, stamp)
            if not owner:
                return False
            if image == self.system:
                if owner[2] != self.main or not _command(pid, self.system):
                    return False
                self.verified.add((pid, stamp, image))
                return True
            if owner not in self.verified:
                return False
            if image == self.console:
                return antigravity_console.attached(job, handle, pid, stamp, self.system)
            return _command(pid, self.system)
        except (OSError, ValueError, UnicodeError):
            return False
