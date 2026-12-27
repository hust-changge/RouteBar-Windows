"""Opt-in Windows outbound blocks for a bound desktop program, independent of TUN."""
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import threading
import time

from . import apps, compat, exclusive, force, guard_family, guard_firewall as firewall, win32
from .compat import lanes

MAX_HELPERS = guard_family.MAX_HELPERS
_ERROR = lanes._Error
_FAIL = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError)
_UNSUPPORTED = "防直连仅支持本地 Chromium、Electron 桌面程序或经过核验的 Codex CLI。"
_UNVERIFIED = "防直连规则无法确认，已暂停从这里启动。请检查 Windows 防火墙或解除后重新设置。"
_LOCK = threading.Lock()
_cache = None


def _need(condition, message):
    if not condition:
        raise _ERROR(message)


def _marker(row):
    key = row.get("id")
    if isinstance(key, str) and re.fullmatch("[0-9a-f]{16}", key):
        return compat.DATA / f"app-guard-{key}.bin"


def _managed(row):
    marker = _marker(row)
    if marker is None:
        return False
    try:
        marker.stat()
    except FileNotFoundError:
        return False
    except OSError:
        # Do not interpret a sharing violation as an opt-out.
        pass
    return True


def _eligible(row):
    return (not row.get("aumid") and isinstance(row.get("path"), str) and bool(row["path"])
            and (row.get("forced") is True or row.get("codexCLI") is True) and _marker(row) is not None)


def _path(row, *, existing=True):
    raw = row["path"]
    _need(guard_family.valid(raw) and
          hashlib.sha256(raw.lower().encode()).hexdigest()[:16] == row["id"], _UNSUPPORTED)
    path = Path(raw)
    if existing:
        drive_type = win32._api(win32.k32, "GetDriveTypeW", w.UINT, w.LPCWSTR)
        _need(_eligible(row) and drive_type(path.anchor) == 3, _UNSUPPORTED)
        guard_family.check_main(path)
        current = apps.describe({"path": raw})
        _need(current["id"] == row["id"] and _eligible(current) and apps._latest(raw) == path,
              "应用安装路径或版本已变化，请先解除旧规则并重新添加应用。")
    return path


def candidates(app):
    """Exact auxiliary paths the user can opt into, excluding other bindings."""
    try:
        return guard_family.discover(_path(app), apps.load())
    except _ERROR:
        raise
    except _FAIL:
        raise _ERROR("无法核对应用目录，请检查安装路径和访问权限。") from None


def _inventory(fresh=False):
    # One query for all managed programs per refresh period. No subprocess at
    # all for users without opt-in rules. Launches never rely on this cache.
    global _cache
    with _LOCK:
        if fresh or not _cache or time.monotonic() >= _cache[0]:
            try:
                value = firewall.scan()
            except _FAIL:
                value = None
            _cache = (time.monotonic() + 12, value)
        _need(_cache[1] is not None, "无法读取 Windows 防火墙规则，请检查系统服务和权限。")
        return _cache[1]


def _entropy(row):
    return ("RouteBar.AppGuard.v1:" + row["id"]).encode()


def _validate(row, helpers, reviewed, *, limit=MAX_HELPERS):
    main = Path(row["path"])
    _need(isinstance(helpers, (list, tuple)) and isinstance(reviewed, (list, tuple)) and
          len(reviewed) <= guard_family.MAX_CANDIDATES, _UNVERIFIED)
    _need(len(helpers) <= limit, f"单次最多可保护 {limit} 个辅助程序。")
    for paths in (helpers, reviewed):
        _need(all(guard_family.in_scope(main, path) for path in paths) and
              len(set(map(Path, paths))) == len(paths), "辅助程序路径无效或重复。")
    _need(set(helpers) <= set(reviewed), "辅助程序不在已确认的候选范围内。")


def _create_marker(row, helpers, reviewed):
    _validate(row, helpers, reviewed)
    record = dict(version=2, helpers=helpers, reviewed=reviewed,
                  nonces=[secrets.token_hex(16) for _ in range(1 + len(helpers))])
    compat._write(_marker(row), win32.protect(json.dumps(record).encode(), _entropy(row)))


def _read_marker(row):
    raw = win32.unprotect(_marker(row).read_bytes(), _entropy(row))
    if len(raw) == 16:  # v1 was just the main executable's random nonce.
        helpers, reviewed, nonces = [], [], [raw.hex()]
    else:
        record = json.loads(raw)
        _need(isinstance(record, dict) and record.get("version") == 2, _UNVERIFIED)
        helpers, reviewed, nonces = record["helpers"], record["reviewed"], record["nonces"]
        _validate(row, helpers, reviewed)
        _need(isinstance(nonces, list) and len(nonces) == len(helpers) + 1 and
              all(re.fullmatch("[0-9a-f]{32}", n) for n in nonces) and
              len(set(nonces)) == len(nonces), _UNVERIFIED)
    prefix = firewall.prefix() + row["id"] + "."
    return [(prefix + nonce, path) for nonce, path in zip(nonces, [row["path"], *helpers])], reviewed


def _pairs(row):
    return _read_marker(row)[0]


def _key(row):
    return _pairs(row)[0][0]


def recorded_helpers(app):
    """The paths on the removal confirmation must survive deleted executables."""
    try:
        _path(app, existing=False)
        _need(_managed(app), "防直连设置已改变，请刷新。")
        rec = exclusive.read(app)
        return rec["helpers"] if rec else [target for _, target in _pairs(app)[1:]]
    except _FAIL:
        raise _ERROR("无法读取防直连记录，请检查本机账户和应用配置。") from None


def _rules(state, key, path):
    matches = {}
    for rule in state["rows"]:
        if rule["name"] == key:
            _need(rule["own"] is True and rule["store"] not in matches and
                  isinstance(rule["path"], str) and rule["path"].lower() == path.lower(),
                  "规则已被其他程序更改，无法自动操作。请在 Windows 防火墙中检查。")
            matches[rule["store"]] = rule
    return matches


def _check(row, *, fresh=False, details=None):
    rec = exclusive.read(row)
    if rec:
        if details is not None:
            details["exclusive"] = True
        return exclusive.verify(row, rec, details)
    path = _path(row)
    pairs, reviewed = _read_marker(row)
    available = guard_family.discover(path, apps.load())
    state = _inventory(fresh)
    verified = set()
    for key, target in pairs:
        rules = _rules(state, key, target)
        if (state["ready"] and rules.keys() == {"PersistentStore", "ActiveStore"}
                and all(r["full"] is True for r in rules.values())):
            verified.add(target)
    if details is not None:
        details.update(helpers=[p for p in available if p in verified],
                       uncovered=[p for p in available if p not in verified])
    _need(len(verified) == len(pairs), _UNVERIFIED)
    _need(verified <= {str(path), *available},
          "防直连保护的辅助程序已变化，请解除规则后重新选择。")
    _need(set(available) <= set(reviewed),
          "发现未确认的辅助程序，已暂停启动。请解除防直连后重新选择程序。")
    if path.name.lower() == "antigravity.exe":
        _need(set(available) <= verified, "Antigravity 运行组件未全部受保护，请重新设置防直连。")
    return path


def status(app, *, fresh=False):
    """Report only paths for this application, never rule names or nonces."""
    details = dict(helpers=[], uncovered=[])
    if not _managed(app):
        if not _eligible(app):
            return dict(state="unsupported", managed=False, message=_UNSUPPORTED, **details)
        return dict(state="off", managed=False, message="未设置防直连规则。", **details)
    try:
        _check(app, fresh=fresh, details=details)
        if details.get("exclusive"):
            return _exclusive_status(app, details)
    except _ERROR as exc:
        return dict(state="issue", managed=True, message=str(exc), **details)
    except _FAIL:
        return dict(state="issue", managed=True, message=_UNVERIFIED, **details)
    message = "已核对主程序"
    if details["helpers"]:
        message += f"和 {len(details['helpers'])} 个辅助程序"
    message += "的防直连规则。"
    if details["uncovered"]:
        message += f"另有 {len(details['uncovered'])} 个辅助程序未保护。"
    return dict(state="on", managed=True, message=message, **details)


def _exclusive_status(app, details):
    from . import agent, instance_guard
    active = instance_guard.status(app)
    message = f"独占线路 · 已核对 {1 + len(details['helpers'])} 个程序的过滤规则。"
    if details.get("chromePolicy"):
        message += " 已核对当前账户的 Chrome 固定代理策略。"
    if details["uncovered"]:
        message += f"另有 {len(details['uncovered'])} 个辅助程序未保护。"
    if active and active["state"] == "fault":
        return dict(state="issue", managed=True, message=active["reason"], **details)
    if app.get("running"):
        if not active or active["state"] != "watching":
            return dict(state="issue", managed=True, message="未确认受控启动，独占入口未就绪。请完全退出后从这里打开。", **details)
        ingress = exclusive.read(app)["ingress"]
        owners = [t.pid for t in win32.tcp_table() if t.state == win32.LISTEN
                  and t.local == lanes.LOOPBACK and t.lport == ingress]
        if (active["exclusivePort"] != ingress or active["port"] != app["port"]
                or not agent.running() or owners != [compat._read(agent.INFO)["pid"]]):
            return dict(state="issue", managed=True, message="独占入口已关闭。请完全退出应用后重新打开。", **details)
        details["instances"] = active["count"]
        message += f" 正在监控 {active['count']} 个进程。"
        if active.get("mode") == "supervised":
            blocked = active.get("blocked", 0)
            details["blocked"] = blocked if type(blocked) is int and blocked > 0 else 0
            if details["blocked"]:
                name = active.get("lastBlocked")
                recent = ""
                if isinstance(name, str) and name and instance_guard.safe_name(name) == name:
                    details["lastBlocked"] = name
                    recent = f"（最近一次为 {name}）"
                message += f" 已单独阻止 {blocked} 次子进程启动{recent}。"
                if details.get("chromePolicy"):
                    label = {"chatgpt": "ChatGPT 扩展", "native": "浏览器扩展"}.get(active.get("blockedSource"))
                    if label:
                        details["blockedSource"] = active["blockedSource"]
                        message += f" {label}的本机助手被拦截，浏览器仍受保护。"
    return dict(state="on", managed=True, message=message, **details)


def require_ready(row):
    """Return the exact verified executable so launch never follows a newer folder."""
    if _managed(row):
        try:
            return _check(row, fresh=True)
        except _ERROR:
            raise
        except _FAIL:
            raise _ERROR(_UNVERIFIED) from None


def require_unmanaged(row):
    _need(not _managed(row), "请先解除此应用的防直连规则，再解除分流。")


def require_clear():
    _need(not any(compat.DATA.glob("app-guard-*.bin")), "启动强制分流前，请先解除防直连规则。")


def _change(row, enable, helpers, reviewed, bindings):
    global _cache
    marker, path = _marker(row), _path(row, existing=enable)
    _need(_managed(row) != enable, "防直连设置已改变，请刷新。")
    if enable:
        helpers = () if helpers is None else helpers
        reviewed = helpers if reviewed is None else reviewed
        _validate(row, helpers, reviewed)
        _need(set(reviewed) == set(guard_family.discover(path, bindings)),
              "辅助程序列表已改变，请刷新并重新确认。")
        if path.name.lower() == "antigravity.exe":
            _need(set(helpers) == set(reviewed), "请同时保护 Antigravity 的三个运行组件。")
    state = _inventory(fresh=True)
    if enable:
        _need(state["ready"], "防火墙未完整启用或组织策略限制本地规则，无法设置防直连。")
        prefix = firewall.prefix() + row["id"] + "."
        targets = {path, *map(Path, helpers)}
        _need(not any(r["name"].startswith(prefix) or
                      (isinstance(r.get("path"), str) and Path(r["path"]) in targets) for r in state["rows"]),
              "存在旧的防直连规则，请先在 Windows 防火墙中检查。")
        # Persist intent before requesting UAC. A crash, lost response or
        # failed verification must not silently permit an unguarded launch.
        _create_marker(row, helpers, reviewed)
    pairs = pending = _pairs(row)
    if not enable:
        if helpers is not None:
            _need(list(helpers) == [target for _, target in pairs[1:]], "防直连设置已改变，请刷新。")
        pending = []
        for key, target in pairs:
            rules = _rules(state, key, target)
            if rules:
                _need("PersistentStore" in rules, "仅发现活动规则，请在 Windows 防火墙中检查。")
                pending.append((key, target))
        if not pending:
            marker.unlink()
            return "已确认规则不存在，已清除待处理记录。"
    try:
        if len(pending) == 1:
            firewall.edit(*pending[0], enable)
        else:
            firewall.edit_many(pending, enable)
    except firewall.Cancelled:
        if enable:
            marker.unlink()
        raise _ERROR("未授权，本次未更改防火墙。") from None
    finally:
        # Even a failed child can have applied part of the group already.
        with _LOCK:
            _cache = None
    if enable:
        _check(row, fresh=True)
        return f"已核对 {len(pairs)} 个程序的防直连规则。请从 RouteBar 打开应用。"
    state = _inventory(fresh=True)
    _need(not any(_rules(state, key, target) for key, target in pairs), "未确认规则已解除，请稍后再试。")
    marker.unlink()
    return "已解除此应用的防直连规则。"


def change(app, enable, helpers=None, *, reviewed=None, exclusive_mode=False, chrome_consent=False):
    """GUI only. Recheck the exact confirmed binding inside the normal write lock."""
    _require_manager(enable)
    with compat.operation():
        return _change_locked(app, enable, helpers, reviewed=reviewed, exclusive_mode=exclusive_mode,
                              chrome_consent=chrome_consent)


def _require_manager(enable):
    _need(type(enable) is bool and compat.FROZEN and not os.environ.get("ROUTEBAR_HOME")
          and not force.elevated(), "请在正式程序目录下以普通权限运行 RouteBar 后设置防直连。")


def _change_locked(app, enable, helpers=None, *, reviewed=None, exclusive_mode=False, chrome_consent=False):
    """Call only with the operation lock. A release also removes the assignment under this lock."""
    _require_manager(enable)
    _need(not force.status()["locked"], "请先关闭强制分流。")
    bindings = apps.status()
    rows = [r for r in bindings if r["id"] == app["id"]]
    _need(len(rows) == 1 and _marker(rows[0]) and
          rows[0].get("strict", False) is app.get("strict", False) and
          all(rows[0].get(k) == app.get(k) for k in ("path", "port", "aumid", "forced")),
          "应用分配已改变，请刷新。")
    _need(not rows[0]["running"], "请先完全退出应用，包括托盘和后台进程。")
    try:
        row = rows[0]
        _need(type(exclusive_mode) is bool and _managed(row) != enable, "防直连设置已改变，请刷新。")
        if (enable and exclusive_mode) or (not enable and exclusive.read(row)):
            return exclusive.change(row, enable, helpers or [], reviewed or [], bindings,
                                    chrome_consent=chrome_consent)
        _need(not enable or not row.get("codexCLI"), "Codex CLI 需要独占线路保护。")
        return _change(row, enable, helpers, reviewed, bindings)
    except _ERROR:
        raise
    except _FAIL:
        raise _ERROR("无法确认防直连更改，请刷新后检查。异常规则请先解除，再重新设置。") from None
