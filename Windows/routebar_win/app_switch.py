"""User-confirmed changes to an existing binding. No unattended CLI or MCP entry points."""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

from . import apps, compat, exclusive, force, guard, instance_guard, service, win32
from .compat import lanes


_CHANGED = "应用或保护设置已变化，请刷新后重新选择。"
_STOP = "请保存工作并完全退出应用，包括托盘和辅助程序，再重试。"
_FAIL = service.ERRORS + guard._FAIL


@dataclass(frozen=True)
class Review:
    """A confirmation covers exactly the displayed paths, rule type and sealed marker."""
    helpers: tuple = ()
    marker_digest: bytes = b""
    exclusive: bool = False
    chrome: bool = False


def review(app):
    if not guard._managed(app):
        return Review()
    try:
        digest = hashlib.sha256(guard._marker(app).read_bytes()).digest()
        helpers = tuple(guard.recorded_helpers(app))
        record = exclusive.read(app)
        return Review(helpers, digest, bool(record), bool(record and record.get("chromePolicy")))
    except guard._FAIL:
        raise lanes._Error("无法核对原有保护，请先检查防直连。") from None


def _stopped(row, rules):
    apps._check_stopped(row)
    if rules.helpers:
        helpers = set(map(Path, rules.helpers))
        service.need(not any(p.path and Path(p.path) in helpers for p in win32.processes()), _STOP)
    if rules.exclusive:
        instance_guard.clear_stopped(row["id"])


def _current(app, rules):
    service.need(not force.status()["locked"], "请先在「设置 → 高级分流」关闭强制分流。")
    rows = apps.load()
    found = [row for row in rows if row["id"] == app["id"]]
    service.need(len(found) == 1, _CHANGED)
    row = found[0]
    service.need(all(row.get(k) == app.get(k) for k in
                     ("path", "aumid", "forced", "strict", "codexCLI", "port")), _CHANGED)
    service.need(review(row) == rules, _CHANGED)
    _stopped(row, rules)
    return rows, row


def _seal(row, record):
    raw = json.dumps(record, ensure_ascii=False).encode()
    return win32.protect(raw, guard._entropy(row))


def _next_pin(row, port, rules):
    # The same application and WFP rules retain the same ingress and nonce.
    # Only the verified upstream may change. Never loosen or uninstall a filter.
    if not rules.exclusive:
        return None
    guard._require_manager(True)
    record = exclusive.read(row)
    service.need(record is not None, _CHANGED)
    move = dict(port=port, pin=exclusive.lane_id(port))
    marker = guard._marker(row)
    return marker, marker.read_bytes(), _seal(row, dict(record, switching=move)), _seal(row, dict(record, **move))


def preview(route):
    """Bind the choice to the sealed configuration, even if a port/name is reused."""
    port = route.get("port")
    service.need(type(port) is int and port in lanes.PORTS and port not in lanes.RESERVED_PORTS,
                 "请重新选择线路。")
    current = service._route(port)
    reason = "所选线路已变化，请重新选择。"
    service.need(all(current.get(k) == route[k] for k in ("name", "ip", "chain") if k in route), reason)
    folder = lanes._folder(port)
    try:
        cfg = compat._read(folder / "config.yaml", require_sealed=True)
        meta = compat._read(folder / "lane.json", require_sealed=True)
        service.need(cfg["port"] == port and meta["name"] == current["name"], reason)
        token = exclusive.fingerprint(cfg, meta)
    except guard._FAIL:
        raise lanes._Error("无法核对线路配置，请重新选择。") from None
    service.need(route.get("fingerprint", token) == token, reason)
    return dict(current, fingerprint=token)


def change(app, route, rules, *, launch=True):
    """Switch only after verifying the new lane and re-checking that all processes stopped."""
    with compat.operation():
        rows, row = _current(app, rules)
        port = route.get("port")
        service.need(type(port) is int and port in lanes.PORTS and port != row["port"], "请选择另一条线路。")
        chosen = preview(route)
        if row.get("path"):
            apps._check_unique_path(row, apps._latest(row["path"]), rows)
        guard.require_ready(row)
        pins = _next_pin(row, port, rules)
        service._verified(port)
        preview(chosen)
        after, confirmed = _current(app, rules)
        service.need(after == rows and confirmed == row, _CHANGED)
        moved = dict(row, port=port)
        updated = [moved if r == row else r for r in rows]
        if pins:
            marker, previous, staging, committed = pins
            compat._write(marker, staging)
        syncing = starting = False
        try:
            apps.save(updated)
            guard.require_ready(moved)
            syncing = True
            service._sync_global()
            if pins:
                compat._write(marker, committed)
            if row.get("codexCLI"):
                return "已完成换线。请从应用卡片复制启动命令。"
            if row.get("strict") and not rules.marker_digest:
                return "线路已更换，请点击「启用并打开…」完成保护设置。"
            if not launch:
                return "已核验并更换线路。"
            starting = True
            service._change("launch", dict(id=row["id"], expectedPort=port,
                                          strict=row.get("strict", False), verify=True))
        except Exception as failure:
            if starting:
                # The supervisor may already have admitted a process. Never
                # change its pin underneath it if launch acknowledgement was lost.
                try:
                    _stopped(moved, rules)
                except _FAIL:
                    raise lanes._Error("已切换到新线路，但无法确认应用是否已启动。请退出应用并检查保护状态。") from None
            try:
                if pins and starting:
                    compat._write(marker, staging)
                apps.save(rows)
                if pins:
                    compat._write(marker, previous)
                if syncing:
                    service._sync_global()
            except Exception:
                raise lanes._Error("换线失败，未能确认原配置已恢复。请保持应用关闭，刷新后检查线路和保护。") from None
            reason = str(failure) if isinstance(failure, service.ERRORS) else "无法完成换线。"
            raise lanes._Error(reason + " 已恢复原绑定。") from None
        return "已核验新线路并打开应用。"


class CleanupPending(lanes._Error):
    """The reviewed protection is gone. A retry must not remove another rule."""


def release(app, rules, *, keep=True):
    """One consent, one lock. Never remove a lane still used by another app or by the system."""
    with compat.operation():
        rows, row = _current(app, rules)
        if rules.marker_digest:
            # Exercise the same atomic replace before removing persistent rules.
            # Read-only/locked files should fail while the guard still protects the app.
            try:
                apps.save(rows)
                service.need(apps.load() == rows, _CHANGED)
                service.globalgate.record()
            except _FAIL:
                raise lanes._Error("无法更新应用记录，请检查磁盘、网络设置和文件权限。原保护已保留。") from None
            guard._change_locked(row, False, list(rules.helpers))
        try:
            service._change("assign", dict(target=dict(id=row["id"], expectedPort=row["port"]), port=0))
        except Exception:
            if rules.marker_digest:
                raise CleanupPending("已解除系统保护，应用可能直接联网。请保持应用关闭，点击「重试清理分流」。") from None
            raise
        if keep is not False:
            return "已解除应用代理，原线路已保留。"
        try:
            service._change("remove", dict(port=row["port"]))
        except _FAIL:
            return "应用代理已解除。原线路仍在使用或无法安全删除，请在「我的代理」中检查。"
        return "已解除应用代理并移除原线路。"


def reopen(app):
    """A separate explicit click after release. Never relaunch as part of removal."""
    import os
    with compat.operation():
        service.need(not force.status()["locked"] and not guard._managed(app), _CHANGED)
        path = Path(app["path"])
        service.need(not app.get("codexCLI") and path.is_absolute() and apps._latest(path) == path
                     and apps.describe(dict(path=str(path)))["id"] == app["id"], _CHANGED)
        rows = apps.load()
        service.need(not any(r["id"] == app["id"] for r in rows), _CHANGED)
        apps._check_unique_path(app, path, rows)
        apps._check_stopped(app)
        os.startfile(str(path), cwd=str(path.parent))
        return "已通过原程序打开应用。"
