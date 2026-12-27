"""Bounded discovery of exact local helper paths. Never follow directory links."""
import os
from pathlib import Path
import re
import stat
import unicodedata

from . import apps, codex
from .compat import lanes

# Nine 260 UTF-16 unit paths including the main program fit in one encoded
# PowerShell command. Do not split an authorization into multiple UAC prompts.
MAX_HELPERS = 8
MAX_CANDIDATES = 128
_CHILD = re.compile(r"(?:app|bin|helpers?|resources|x64|x86|arm64|(?:app-)?\d+(?:\.\d+)+)", re.I)
_RESERVED = re.compile("vpn|clash|proxy|mihomo|wireguard|sing-box|tailscale|v2ray|routebar", re.I)
_SYSTEM = {"rundll32.exe", "regsvr32.exe", "msiexec.exe", "taskhostw.exe", "services.exe",
           "lsass.exe", "winlogon.exe", "conhost.exe", "wscript.exe", "cscript.exe", "mshta.exe"}


def valid(raw):
    """Validate syntax even for removed paths. No resolution during cleanup."""
    if not isinstance(raw, str) or not re.fullmatch(r"[A-Za-z]:\\.+", raw):
        return False
    path = Path(raw)
    return (str(path) == raw and path.suffix.lower() == ".exe" and
            not re.search(r'[:%*?"<>|]', raw[2:]) and
            not any(unicodedata.category(c).startswith("C") for c in raw) and
            len(raw.encode("utf-16le")) <= 520 and
            all(p != ".." and not p.endswith((".", " ")) for p in path.parts))


def in_scope(main, raw):
    if not valid(raw):
        return False
    path = Path(raw)
    return path != main and (path.parent == main.parent or (
        path.parent.parent == main.parent and _CHILD.fullmatch(path.parent.name) is not None)
        or codex.in_scope(main, path))


def _link(info):
    return bool(info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _allowed(path):
    return (path.name.lower() not in apps.BLOCKED | _SYSTEM and not _RESERVED.search(path.stem)
            and not path.is_relative_to(Path(os.environ["SYSTEMROOT"]))
            and not {"windowsapps", "system32", "syswow64"}.intersection(p.lower() for p in path.parts))


def check_main(path):
    # Walk from the drive down so even a junction higher up is rejected before
    # walking into its target. GetDriveTypeW is checked by the caller.
    if _shared(path.parent):
        raise lanes._Error("请将应用放在单独的安装目录后再设置防直连。")
    for folder in reversed(path.parents):
        if _link(folder.lstat()):
            raise lanes._Error("防直连不支持经过链接或目录联接的应用。")
    info = path.lstat()
    if not _allowed(path) or _link(info) or info.st_nlink != 1 or not stat.S_ISREG(info.st_mode):
        raise lanes._Error("防直连仅支持本地独立的应用程序文件。")


def _shared(folder):
    roots = ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData",
             "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PUBLIC", "TEMP", "TMP", "OneDrive")
    return (folder == folder.parent or
            folder.name.lower() in {"users", "desktop", "downloads", "documents", "program files",
                                    "program files (x86)", "programdata", "appdata", "temp"} or
            any(folder == Path(os.environ[k]) for k in roots if os.environ.get(k)))


def discover(main, bindings):
    """Signed product profiles or ordinary siblings and one level of known subfolders."""
    root = main.parent
    bound = {Path(row["path"]) for row in bindings if row.get("path")}
    bound.update(apps._latest(str(path)) for path in tuple(bound))
    try:
        dedicated = codex.discover(main)
    except (OSError, ValueError) as error:
        raise lanes._Error("无法核验应用及其运行组件，请检查安装是否完整、路径和程序签名。") from error
    if dedicated is not None:
        if len(dedicated) > MAX_CANDIDATES or any(
                not in_scope(main, str(p)) or not _allowed(p) for p in dedicated):
            raise lanes._Error("无法明确识别所有辅助程序，请检查应用安装目录。")
        if set(dedicated) & bound:
            raise lanes._Error("应用助手已绑定其他线路，请先解除该绑定。")
        return sorted(map(str, dedicated), key=str.lower)
    found, folders = set(), [root]
    remaining = 4096
    for folder in folders:
        for path in folder.iterdir():
            remaining -= 1
            if remaining < 0 or len(folders) > 32:
                raise lanes._Error("应用目录过大，无法完整核对防直连范围。")
            if folder == root and _CHILD.fullmatch(path.name):
                info = path.lstat()
                if stat.S_ISDIR(info.st_mode) and not _link(info):
                    folders.append(path)
            if path == main or path in bound or not in_scope(main, str(path)) or not _allowed(path):
                continue
            info = path.lstat()
            if _link(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                continue
            if path in found or len(found) >= MAX_CANDIDATES or path.resolve(strict=True) != path:
                raise lanes._Error("无法明确识别所有辅助程序，请检查应用安装目录。")
            found.add(path)
    return sorted(map(str, found), key=str.lower)
