"""Prepare and commit an app-first selection without ever replacing an existing binding."""
from pathlib import Path

from . import apps, compat, force, guard, service
from .compat import lanes, subscriptions


def unique_name(name, records):
    base = name.strip()[:24] or "我的代理"
    used = {item["name"] for item in records}
    candidate = base
    for n in range(2, len(used) + 3):
        if candidate not in used:
            return candidate
        suffix = f" {n}"
        candidate = base[:24 - len(suffix)] + suffix


def _target(target):
    # Do not let a stale candidate carry the id of an existing binding.
    if target.get("aumid"):
        clean = {k: target[k] for k in ("aumid", "folder", "name")}
    else:
        path = Path(target["path"])
        service.need(path.is_absolute() and not path.drive.startswith("\\") and path.suffix.lower() == ".exe",
                     "请选择本机的 .exe 程序。")
        clean = dict(path=str(path))
    return dict(clean, newOnly=True)


def describe(target):
    record = apps.describe(_target(target))
    service.need(not any(x["id"] == record["id"] for x in apps.load()), "应用已添加。请在应用卡片中更改代理。")
    return record


def choices():
    return dict(routes=lanes.list_lanes(), feeds=subscriptions.catalog(), adapters=service.physical.adapters())


def exits(data):
    """Only expose masked, public fields. The same selection must still exist on submit."""
    for route in data["routes"]:
        if route["online"]:
            yield dict(name=route["name"], port=route["port"], ip=route["ip"], chain=route["chain"])
    for feed in data["feeds"]:
        for index, node in enumerate(feed["nodes"], 1):
            if not node["insecure"]:
                yield dict(name=node["name"], node=node["id"], feed=feed["name"], kind=node["kind"],
                           index=index, updated=feed["updated"])


def bind(target, expected, choice, launch, *, strict=True, fingerprint=None):
    """Commit before asking for UAC. A strict launch resumes in the GUI after consent."""
    with compat.operation():
        service.need(not force.status()["locked"], "请先关闭强制分流，再添加应用。")
        target = _target(target)
        current = describe(target)
        service.need(current == expected, "所选应用已发生变化，请重新选择应用。")
        if "path" in current:
            target["path"] = current["path"]  # pin the resolved path through the verification wait
        rule = apps._matcher(current)
        service.need(not any(p.path and rule.match(p.path) for p in apps.win32.processes()),
                     "请先保存工作并完全退出所选应用，包括托盘和后台进程，再重试。")
        data = choices()
        service.need(choice in exits(data), "代理已更改或离线，请重新选择。")
        created = "node" in choice
        if created:
            name = unique_name(choice["name"], data["routes"])
            port = lanes.create(dict(name=name, exitNodeID=choice["node"]))
        else:
            port = choice["port"]
            if fingerprint is not None:
                from . import exclusive
                service.need(exclusive.lane_id(port) == fingerprint, "新线路已被替换，请重新选择。")
        try:
            message = service._change("assign", dict(target=target, port=port, strict=strict))
        except Exception:
            if created:
                try:
                    # Service checks for app or global references before removal.
                    service._change("remove", dict(port=port))
                except Exception:
                    raise lanes._Error("未能完成分配和清理，请检查应用及刚创建的线路。") from None
            raise
        if strict:
            app = dict(current, port=port, strict=True)
            if launch:
                app["guard"] = guard.status(app)
            return "已保存严格保护绑定。请在应用卡片中启用防直连后再打开。", False, app if launch else None
        if not launch:
            return message, False, None
        try:
            return service._change("launch", dict(id=current["id"])), False, None
        except service.ERRORS as exc:
            return f"已保存分配，启动未完成。{exc}", True, None
        except Exception:
            return "已保存分配，无法确认启动结果。请在应用卡片中检查。", True, None
