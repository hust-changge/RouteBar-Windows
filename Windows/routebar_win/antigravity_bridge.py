"""Recognize the packaged Antigravity Node trampoline for job accounting only.

No proxy permission is granted to the command processor. This check must
run before the launcher lets it execute. The signed Electron child still
needs its own process identity, job membership and filtering policy.
"""
import ctypes
from ctypes import wintypes as w
import msvcrt
import os
from pathlib import Path
import re
import threading
import winreg

from . import antigravity_console, antigravity_listing, codex, instance_guard, win32


_CREATE = win32._api(ctypes.WinDLL("kernel32", use_last_error=True), "CreateFileW",
                     w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE)
_ERRORS = (OSError, ValueError, TypeError, AttributeError, KeyError, OverflowError, RuntimeError)


def _safe(path):
    # These names are used by cmd.exe. Reject expansion, redirection and
    # ambiguous aliases even if they would be legal in a quoted filename.
    return (re.fullmatch(r"[a-zA-Z]:\\", path.anchor)
            and not re.search(r'[\x00-\x1f"&|<>^%!():*?]', str(path)[2:])
            and all(not part.endswith((" ", ".")) for part in path.parts[1:])
            and win32.k32.GetDriveTypeW(path.anchor) == 3)


def _no_autorun():
    # The fixed vendor command uses /c without /d. Both AutoRun locations
    # must be absent or empty before the process can be accounted for.
    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(root, r"Software\Microsoft\Command Processor", 0,
                                    winreg.KEY_QUERY_VALUE | view) as key:
                    value, kind = winreg.QueryValueEx(key, "AutoRun")
            except FileNotFoundError:
                continue
            if kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) or value != "":
                return False
    return True


def _open_script(path):
    # GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT.
    handle = _CREATE(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle in (None, w.HANDLE(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_BINARY | os.O_RDONLY)
    except BaseException:
        win32.CloseHandle(handle)
        raise
    try:
        return os.fdopen(fd, "rb", buffering=0)
    except BaseException:
        os.close(fd)
        raise


def _matches(command, cmd, wrapper, loader):
    # Only filenames are case-insensitive. No alternate switches, quotes,
    # interpreters, additional arguments or string expansion are accepted.
    exe, _, rest = command.partition(' /c ""')
    script, _, tail = rest.partition('" --import=file:///')
    module, _, end = tail.partition(' main.mjs"')
    return (end == "" and tail.endswith(' main.mjs"') and exe.lower() == str(cmd).lower()
            and script.lower() == str(wrapper).lower() and module.lower() == loader.as_posix().lower())


class Bridge:
    def __init__(self, main):
        self._mutex = threading.Lock()
        self._stream = None
        self._closed = False
        self._system = None
        try:
            main = Path(main)
            if main.name.lower() != "antigravity.exe" or not _safe(main):
                return
            self._main = main
            self._server = win32.native_path(main.parent / "resources/bin/language_server.exe")
            self._wrapper = Path(os.environ["APPDATA"]) / "Antigravity/bin/agy-node.cmd"
            self._loader = Path.home() / ".gemini/antigravity/lib/node_modules/sidecar_sdk/register_loader.js"
            if not _safe(self._wrapper) or not _safe(self._loader) or " " in str(self._loader):
                return
            self._system = antigravity_console._system_file("cmd.exe")
        except _ERRORS:
            pass

    def _locked_wrapper(self):
        path = self._wrapper
        if not codex._plain(path):
            return False
        if self._stream is not None:
            return os.path.samestat(os.fstat(self._stream.fileno()), path.stat())
        stream = _open_script(path)
        try:
            if not codex._plain(path) or not os.path.samestat(os.fstat(stream.fileno()), path.stat()):
                return False
            script = stream.read(32769).decode("utf-8")
            prefix = '@echo off\nset ELECTRON_RUN_AS_NODE=1\n"'
            suffix = '" %*\n'
            if (len(script) > 32768 or not script.startswith(prefix) or not script.endswith(suffix)
                    or script[len(prefix):-len(suffix)].lower() != str(self._main).lower()):
                return False
            self._stream = stream
            return True
        finally:
            if self._stream is None:
                stream.close()

    def accept(self, job, handle, pid, stamp, image):
        """A True result permits accounting only. Never add this PID to ingress."""
        if not self._system or image != self._system or not pid or not stamp:
            return False
        with self._mutex:
            if self._closed:
                return False
            try:
                if (not antigravity_console._in_job(job, handle)
                        or instance_guard._birth(handle) != stamp
                        or instance_guard._image(handle, native=True) != image):
                    return False
                owner = antigravity_listing._owner(job, handle, pid, stamp)
                if not owner or owner[2] != self._server:
                    return False
                cmd = Path(instance_guard._image(handle))
                if (not _safe(cmd) or win32.native_path(cmd) != image
                        or not _matches(win32.command_line(pid) or "", cmd, self._wrapper, self._loader)
                        or not _no_autorun()):
                    return False
                return self._locked_wrapper() and instance_guard.created(pid) == stamp
            except _ERRORS:
                return False

    def close(self):
        with self._mutex:
            self._closed = True
            if self._stream is not None:
                try:
                    self._stream.close()
                finally:
                    self._stream = None
