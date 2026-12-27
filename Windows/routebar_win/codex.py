"""Identify signed Windows application components without running them.

The name alone grants no capabilities. Discovery is confined to signed products,
fixed install-relative filenames, and two versioned Orca runtime locations.
The syntax-only scope check must still work after an update removes old files.
"""
import os
from pathlib import Path
import re
import stat

from . import codex_signer, dns_guard

_OPENAI = {"OpenAI OpCo, LLC", "OpenAI, L.L.C."}
_ORCA = {"SignPath Foundation", "Stably AI"}
_ANTIGRAVITY = ("agy-desktop-helper.exe", "agy-desktop-rtc.exe", "language_server.exe")
_CLI = {"codex.exe", "codex-x86_64-pc-windows-msvc.exe", "codex-aarch64-pc-windows-msvc.exe"}
_VERSION = re.compile(r"\d{1,5}(?:\.\d{1,5}){2,3}(?:-[\w.-]{1,32})?", re.ASCII)
_PROFILE = re.compile(r"[0-9a-f]{16}", re.I)
_BUILD = re.compile(r"build-[0-9a-f]{12}", re.I)
_RUNTIME = ("codex.exe", "codex-code-mode-host.exe", "codex-exec-server.exe", "codex-command-runner.exe")
_ORCA_FILES = (
    "resources/bin/orca.exe", "resources/bin/orca-sidecar.exe", "resources/bin/orca-terminal-host.exe",
    "resources/runtime/bun-aot/orca-runtime.exe", "resources/agent-browser-win32-x64.exe",
)
_CORE = {"codex.exe", "orca.exe", "orca-sidecar.exe", "orca-runtime.exe"}


def _local(path):
    from .guard_family import valid
    from .win32 import k32
    return valid(str(path)) and k32.GetDriveTypeW(path.anchor) == 3


def _plain(path, *, folder=False):
    """Check every component before descending, including user-controlled bases."""
    if not path.is_absolute() or ".." in path.parts:
        return False
    for part in (*reversed(path.parents), path):
        try:
            info = part.lstat()
        except FileNotFoundError:
            return False
        if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("助手目录包含链接，无法安全核验。")
        if part != path or folder:
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError("助手安装目录已改变，请重新检查。")
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("助手必须是独立的本机程序文件。")
    return True


def _subsystem(path):
    # Distinguish the native console client from a same-name Chromium GUI.
    with path.open("rb") as stream:
        if stream.read(2) != b"MZ":
            return 0
        stream.seek(60)
        stream.seek(int.from_bytes(stream.read(4), "little"))
        if stream.read(4) != b"PE\0\0":
            return 0
        stream.seek(20 + 68, 1)
        return int.from_bytes(stream.read(2), "little")


def kind(path):
    """Return a product label for a verified local binary, never a store alias."""
    if not path:
        return ""
    path = Path(path)
    name = path.name.lower()
    if name not in _CLI | {"orca.exe", "chatgpt.exe", "antigravity.exe"}:
        return ""
    try:
        if any(p.lower() == "windowsapps" for p in path.parts) or not _local(path) or not _plain(path):
            return ""
        subsystem = _subsystem(path)
        if name in _CLI and subsystem == 3 and codex_signer.organization(path) in _OPENAI:
            return "codex-cli"
        if subsystem != 2 or not _plain(path.parent / "chrome_100_percent.pak"):
            return ""
        if name == "antigravity.exe" and codex_signer.organization(path) == "Google LLC":
            return "antigravity"
        if name == "orca.exe" and _plain(path.parent / "resources/bin/orca.exe"):
            if codex_signer.organization(path) in _ORCA:
                return "orca"
        if name in {"codex.exe", "chatgpt.exe"} and codex_signer.organization(path) in _OPENAI:
            if any(_plain(path.parent / f / "codex.exe") for f in ("resources", "resources/bin")):
                return "codex"
    except (OSError, ValueError):
        pass
    return ""


def cli_argv(path, port, args=()):
    """Use with dns_guard.environment(port), the caller's cwd and terminal.

    No Chromium-only switches, persistent CLI configuration or shell string.
    A native client can ignore environment proxies; the firewall must already
    cover the client in strict mode. Its rules cannot constrain system DNS.
    """
    if kind(path) != "codex-cli":
        raise ValueError("无法验证本机 Codex CLI 程序，请重新选择。")
    dns_guard.environment(port)  # Reject an invalid listener before launch.
    if not isinstance(args, (list, tuple)) or any(not isinstance(a, str) or "\0" in a for a in args):
        raise ValueError("Codex CLI 启动参数无效。")
    return [str(path), *args]


def _external():
    # Only names matching these templates are inspected. No profile files are read.
    if os.environ.get("APPDATA"):
        yield (Path(os.environ["APPDATA"]) / "orca/agent-runtimes/codex", (_VERSION, "bin"), _RUNTIME)
    if os.environ.get("LOCALAPPDATA"):
        yield (Path(os.environ["LOCALAPPDATA"]) / "Orca/daemon-host-profiles",
               (_PROFILE, _VERSION, _BUILD), ("Orca.exe",))


def _matches(value, pattern):
    return value.lower() == pattern if isinstance(pattern, str) else bool(pattern.fullmatch(value))


def _relative(main):
    if main.name.lower() == "antigravity.exe":
        for name in _ANTIGRAVITY:
            yield f"resources/bin/{name}"
        return
    if main.name.lower() == "orca.exe":
        yield from _ORCA_FILES
    if main.name.lower() in {"codex.exe", "chatgpt.exe", "orca.exe"}:
        for folder in ("resources", "resources/bin"):
            for name in _RUNTIME:
                yield f"{folder}/{name}"
    if main.name.lower() in _CLI:
        yield from _RUNTIME[1:]


def in_scope(main, path):
    """Lexical containment for stored helper paths, including removed files."""
    if path.parent.is_relative_to(main.parent) and path in (main.parent / rel for rel in _relative(main)):
        return True
    if main.name.lower() == "orca.exe":
        for root, pattern, names in _external():
            if path.is_relative_to(root):
                pieces = path.relative_to(root).parts
                return (len(pieces) == len(pattern) + 1 and
                        all(_matches(piece, token) for piece, token in zip(pieces, pattern)) and
                        path.name.lower() in {name.lower() for name in names})
    return False


def _installed(*, cli_only=False):
    remaining = 512
    for root, pattern, names in _external():
        if cli_only and "codex.exe" not in names:
            continue
        if not _local(root / "probe.exe") or not _plain(root, folder=True):
            continue
        folders = [root]
        for token in pattern:
            found = []
            for folder in folders:
                children = [folder / token] if isinstance(token, str) else folder.iterdir()
                for child in children:
                    remaining -= 1
                    if remaining < 0:
                        raise ValueError("Orca 运行时目录过大，无法完整核验。")
                    if _matches(child.name, token) and _plain(child, folder=True):
                        found.append(child)
            folders = found
        for folder in folders:
            for name in names:
                if not cli_only or name == "codex.exe":
                    yield folder / name


def cli_candidates():
    """Locate signed clients without executing PATH wrappers or reading configuration."""
    try:
        for path in _installed(cli_only=True):
            if kind(path) == "codex-cli":
                yield path
    except (OSError, ValueError):
        pass  # An inaccessible optional runtime must not hide other installations.
    if os.environ.get("APPDATA"):
        npm = Path(os.environ["APPDATA"]) / "npm/node_modules/@openai/codex"
        for tag, arch in (("x64", "x86_64"), ("arm64", "aarch64")):
            for root in (npm, npm / f"node_modules/@openai/codex-win32-{tag}"):
                path = root / f"vendor/{arch}-pc-windows-msvc/codex/codex.exe"
                if kind(path) == "codex-cli":
                    yield path


def discover(main):
    """Return exact dedicated files or None for an ordinary desktop app."""
    product = kind(main)
    # Falling back to sibling discovery would offer only the installer tools.
    if main.name.lower() == "antigravity.exe" and product != "antigravity":
        raise ValueError("无法核验 Antigravity 主程序。")
    if not product:
        return None
    paths = [main.parent / rel for rel in _relative(main)]
    if product == "orca":
        paths.extend(_installed())
    result = []
    for path in paths:
        if not _plain(path):
            if product == "antigravity":
                raise ValueError("未找到完整的 Antigravity 运行组件。")
            continue
        if not _local(path) or path.resolve(strict=True) != path:
            raise ValueError("应用助手的安装路径无法安全核验。")
        # Orca ships both OpenAI's client and its own signed launchers.
        if product == "antigravity":
            if codex_signer.organization(path) != "Google LLC":
                raise ValueError("Antigravity 组件未通过离线签名核验。")
        elif path.name.lower().startswith("codex"):
            if codex_signer.organization(path) not in _OPENAI:
                raise ValueError("Codex 助手未通过离线签名核验。")
        elif codex_signer.organization(path) not in _ORCA:
            raise ValueError("Orca 助手未通过离线签名核验。")
        result.append(path)
    return result


def required(main, available):
    """Core executables must not be unchecked for strict protection."""
    if main.name.lower() == "antigravity.exe":
        return {str(main.parent / rel) for rel in _relative(main)}
    if not kind(main):
        return set()
    return {str(p) for p in available if Path(p).name.lower() in _CORE}
