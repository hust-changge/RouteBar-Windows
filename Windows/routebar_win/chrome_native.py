"""Attribute a denied Chrome native-messaging launch for display only.

The extension origin, command line and registration stay in memory. No
classification is an admission decision or proof of a trusted executable.
"""
import json
from pathlib import Path
import re
import stat
import winreg

from . import antigravity_console, antigravity_listing, instance_guard, win32


_HOST = "com.openai.codexextension"
_KEY = r"Software\Google\Chrome\NativeMessagingHosts" + "\\" + _HOST
_REQUEST = re.compile(
    r'(?P<host>[a-zA-Z]:\\[^":<>|&^!%*?\x00-\x1f]+\.exe)" '
    r'(?P<origin>chrome-extension://[a-p]{32}/) --parent-window=[0-9]{1,20}" '
    r'< \\\\\.\\pipe\\chrome\.nativeMessaging\.in\.(?P<pipe>[a-f0-9]{16}) '
    r'> \\\\\.\\pipe\\chrome\.nativeMessaging\.out\.(?P=pipe)'
)
_ERRORS = (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, RuntimeError, OverflowError)


def _manifest():
    # Chrome consults the 32-bit view before the 64-bit view. An existing
    # registration takes precedence even when it is invalid.
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
            try:
                key = winreg.OpenKey(hive, _KEY, 0, winreg.KEY_QUERY_VALUE | view)
            except FileNotFoundError:
                continue
            with key:
                value, kind = winreg.QueryValueEx(key, None)
            path = Path(value)
            if (kind != winreg.REG_SZ or not re.fullmatch(r"[A-Za-z]:\\", path.anchor)
                    or path.suffix.lower() != ".json" or ".." in path.parts or ":" in value[2:]
                    or win32.k32.GetDriveTypeW(path.anchor) != 3):
                return None
            # Never follow a registry-provided network path or a junction.
            for part in (*reversed(path.parents), path):
                info = part.lstat()
                if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    return None
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 65536:
                return None
            with path.open("rb") as stream:
                raw = stream.read(65537)
            return json.loads(raw) if len(raw) <= 65536 else None
    return None


def _chatgpt(host, origin):
    if host.name.lower() != "codex-chrome-native-host.exe":
        return False
    try:
        data = _manifest()
        return (isinstance(data, dict) and data.get("name") == _HOST and data.get("type") == "stdio"
                and isinstance(data.get("allowed_origins"), list) and origin in data["allowed_origins"]
                and isinstance(data.get("path"), str) and Path(data["path"]) == host)
    except _ERRORS:
        return False


def classify(record, job, handle, pid, stamp, image):
    """Return a fixed UI tag for the stopped child, or an empty string."""
    try:
        main = Path(record["allowed"][0])
        if (main.name.lower() != "chrome.exe" or not image.endswith(r"\cmd.exe")
                or image != antigravity_console._system_file("cmd.exe")
                or not antigravity_console._in_job(job, handle)
                or stamp <= 0 or instance_guard._birth(handle) != stamp
                or instance_guard._image(handle, native=True) != image):
            return ""
        # _owner checks the live parent's job, image, PID and creation time.
        owner = antigravity_listing._owner(job, handle, pid, stamp)
        if owner != (record["pid"], record["created"], win32.native_path(main)):
            return ""
        line = win32.command_line(pid) or ""
        shell, _, request = line.partition(' /d /s /c ""')
        match = _REQUEST.fullmatch(request)
        if (not match or shell.lower() != instance_guard._image(handle)
                or instance_guard.created(pid) != stamp):
            return ""
        host = Path(match["host"])
        if ".." in host.parts:
            return ""
        return "chatgpt" if _chatgpt(host, match["origin"]) else "native"
    except _ERRORS:
        return ""
