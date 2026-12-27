"""Read-only preflight for global command sidecars and the bundled Swarm board.

Keep the Job monitor in place for other plugins, later configuration
changes and all other descendants.
"""
import json
from pathlib import Path
import re

from . import codex, win32
from .compat import lanes

_LIMIT = 1024 * 1024
_SWARM = "Swarm / swarm_board"
_INVALID = "无法安全核验 Antigravity 自动化配置，已取消启动。请检查自动化设置后重试。"


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def _invalid_constant(_):
    raise ValueError


def _read(path):
    # Reuse the local-file check, including all parents, junctions and hard links.
    if not codex._plain(path):
        return None
    with path.open("rb") as stream:
        raw = stream.read(_LIMIT + 1)
    if len(raw) > _LIMIT:
        raise ValueError
    value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique, parse_constant=_invalid_constant)
    if not isinstance(value, dict):
        raise ValueError
    return value


def _external():
    folder = Path.home() / ".gemini" / "config"
    if not re.fullmatch(r"[A-Za-z]:\\", folder.anchor) or win32.k32.GetDriveTypeW(folder.anchor) != 3:
        raise ValueError
    config = _read(folder / "config.json") or {}
    entries = config.get("sidecars", {})
    if not isinstance(entries, dict) or len(entries) > 512:
        raise ValueError
    for name, entry in entries.items():
        if not isinstance(entry, dict) or type(entry.get("enabled", False)) is not bool:
            raise ValueError
        if name == "swarm/swarm_board":
            continue  # Built-in plugin settings are separate from global commands.
        if not entry.get("enabled"):
            continue
        if (not re.fullmatch(r"[\w-][\w .-]{0,127}", name) or name.endswith((".", " "))
                or re.match(r"(?i)(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³]) *(?:\.|$)", name)):
            raise ValueError
        spec = _read(folder / "sidecars" / name / "sidecar.json")
        if spec is None or (spec.get("builtin") == "schedule" and "command" not in spec):
            continue
        if not isinstance(spec.get("command"), str) or not spec["command"].strip():
            raise ValueError
        # Only short, simple identifiers are safe to display in an error.
        return f"「{name}」" if re.fullmatch(r"[A-Za-z0-9_-]{1,48}", name) else "中的外部命令"
    plugins = config.get("plugins", {})
    if not isinstance(plugins, dict):
        raise ValueError
    swarm = plugins.get("swarm", {})
    if not isinstance(swarm, dict) or type(swarm.get("enabled", False)) is not bool:
        raise ValueError
    # The built-in board runs through agy-node.cmd even when the board
    # entry itself has no explicit enabled field.
    if swarm.get("enabled") and entries.get("swarm/swarm_board", {}).get("enabled", True):
        spec = _read(folder.parent / "antigravity/builtin/plugins/swarm/sidecars/swarm_board/sidecar.json")
        if spec is not None:
            if not isinstance(spec.get("command"), str) or not spec["command"].strip():
                raise ValueError
            return _SWARM
    return None


def require_safe_start(*, supervised=False):
    """Reject before launching an interpreter outside the reviewed WFP paths."""
    try:
        label = _external()
    except (OSError, ValueError, RuntimeError):
        raise lanes._Error(_INVALID) from None
    if supervised:
        return  # The creation supervisor decides on the actual child, not its plugin name.
    if label == _SWARM:
        raise lanes._Error("Antigravity 的 Swarm 插件会通过未受保护的程序启动面板。"
                           "请暂停 Swarm 插件，完全退出后再从 RouteBar 启动。")
    if label:
        raise lanes._Error(f"Antigravity 自动化{label}会启动未受保护的程序。"
                           "请在 Antigravity 的「自动化」中暂停该项，完全退出后再从 RouteBar 启动。")
