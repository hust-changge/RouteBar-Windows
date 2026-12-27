"""Register a packaged RouteBar CLI as a local Codex MCP server (Python 3.11+)."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import tomllib


class RegistrationError(Exception):
    """Errors safe to show without printing either configuration or file names."""


def _merge(old, entry):
    try:
        text = old.decode("utf-8")
        config = tomllib.loads(text)
    except ValueError:
        raise RegistrationError("Codex 配置不是有效的 UTF-8 TOML，未修改。") from None
    servers = config.get("mcp_servers", {})
    if not isinstance(servers, dict):
        raise RegistrationError("Codex 的 mcp_servers 格式有冲突，未修改。")
    matches = [k for k in servers if k.casefold() == "routebar"]
    if matches:
        existing = servers.get("routebar")
        if (matches == ["routebar"] and existing == entry
                and all(type(existing[k]) is type(v) for k, v in entry.items())):
            return old
        raise RegistrationError("已有不同的 RouteBar 服务配置，未覆盖。")

    newline = "\r\n" if "\r\n" in text else "\n"
    lines = ["[mcp_servers.routebar]"]
    lines.extend(f"{k} = {json.dumps(v, ensure_ascii=False)}" for k, v in entry.items())
    merged = text + (newline * 2 if text else "") + newline.join(lines) + newline
    config.setdefault("mcp_servers", {})["routebar"] = entry
    try:
        valid = tomllib.loads(merged) == config
    except ValueError:
        valid = False
    if not valid:
        raise RegistrationError("无法在保留原设置的前提下追加服务，未修改。")
    return merged.encode("utf-8")


def _read(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise RegistrationError("Codex 配置不是普通文件，未修改。")
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _save_copy(path, data, suffix):
    fd, name = tempfile.mkstemp(prefix=path.name + ".routebar-", suffix=suffix, dir=path.parent)
    copy = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        return copy
    except BaseException:
        copy.unlink(missing_ok=True)
        raise


def register(exe, control=False):
    if not exe.is_absolute() or exe.name.casefold() != "routebarcli.exe" or not exe.is_file():
        raise RegistrationError("请提供已打包的 RouteBarCLI.exe 的绝对路径。")
    entry = dict(command=str(exe), args=["mcp", "--control"] if control else ["mcp"],
                 startup_timeout_sec=20, tool_timeout_sec=240, enabled=True)
    home = os.environ.get("CODEX_HOME")
    path = (Path(home) if home else Path.home() / ".codex") / "config.toml"
    old = _read(path)
    new = _merge(old or b"", entry)
    if new == old:
        return "RouteBar MCP 配置已一致，未修改。"
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if old is not None:
        _save_copy(path, old, ".bak")
    temp = _save_copy(path, new, ".tmp")
    try:
        if _read(path) != old:
            raise RegistrationError("Codex 配置在写入前已变化，未覆盖。")
        if old is None:
            temp.rename(path)  # On Windows this fails if another process created config.toml.
        else:
            os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)
    return "已注册 RouteBar MCP。" + ("原配置已备份至同目录。" if old is not None else "")


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "用法: connect_codex_windows.py --exe <RouteBarCLI.exe> [--control]\n")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--exe", required=True, type=Path, help="Absolute path to RouteBarCLI.exe")
    parser.add_argument("--control", action="store_true", help="Enable tools with local confirmation")
    args = parser.parse_args(argv)
    try:
        print(register(args.exe, args.control))
    except RegistrationError as exc:
        print(exc, file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError):
        print("无法安全更新 Codex 配置，请检查路径、权限和配置格式。", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
