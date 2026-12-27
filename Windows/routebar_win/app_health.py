"""App-specific, evidence-based status shared by the home view, tray and manual check."""
from dataclasses import dataclass


@dataclass(frozen=True)
class State:
    key: str
    title: str
    detail: str
    alert: bool = False


def dns_detail(app):
    return {
        "applied": "已核对浏览器代理和 DNS 限制参数。无法据此确认系统服务或上游的解析路径。",
        "missing": "缺少完整的 DNS 保护参数。请完全退出后从 RouteBar 打开。",
        "idle": "尚未运行，打开后可检查 DNS 限制参数。",
        "unknown": "无法读取进程参数，未确认 DNS 保护。",
        "tun": "强制分流模式下不按启动参数判断 DNS 保护。",
    }.get(app.get("dnsState"), "此应用无法通过浏览器参数限制 DNS。")


def inspect(app, route, force):
    guard = app.get("guard", {})
    if guard.get("state") == "issue":
        return State("guard", "防直连需要检查", guard["message"], True)
    if app.get("strict") and guard.get("state") != "on":
        note = ("应用正在运行，请完全退出并启用防直连。" if app.get("running") else
                "请先启用防直连。未完成前，RouteBar 会阻止启动。")
        return State("strict", "严格保护待启用", note, True)
    if (force.get("locked") and not force.get("enabled")) or app["port"] in force.get("unavailable", ()):
        return State("force", "强制分流未就绪", "请检查强制分流。正在运行的应用可能自行联网。", True)
    if not route or not route["online"]:
        if guard.get("exclusive"):
            return State("offline", "独占线路已阻断", "等待原线路重新通过出口核验，未切换其他节点。", True)
        note = "尚未通过出口核验，已暂停从此处启动。"
        if app.get("running"):
            note += "请先退出应用，避免它从其他途径联网。"
        return State("offline", "线路不可用" if route else "找不到线路", note, True)
    if not app["running"]:
        return State("idle", "未启动", "打开前会再次核验出口 IP。")
    if not force.get("enabled") and app.get("launchState") == "mismatch":
        return State("mismatch", "启动参数不匹配", "请保存工作并完全退出应用，再从这里或专用快捷方式打开。", True)
    if app.get("outsidePublic"):
        return State("outside", "同目录程序正在联网", "检测到其他程序的公网连接。请检查辅助程序是否需要单独分流。", True)
    if not force.get("enabled") and app.get("direct"):
        return State("direct", "发现线路外连接", "请检查启动方式或防直连设置。当前应用存在连接公网的 TCP 连接。", True)
    if app.get("dnsState") == "missing":
        return State("dns", "DNS 保护参数不完整", dns_detail(app), True)
    if app.get("warning"):
        return State("warning", "需要检查", app["warning"], True)
    if app.get("proxied"):
        if guard.get("exclusive"):
            return State("connected", "独占线路连接中", "已核对专属入口和受保护的程序路径。")
        return State("connected", "检测到代理连接", "当前有连接经过指定入口，不能据此确认所有流量。")
    if force.get("enabled"):
        return State("tun", "强制分流运行中", "仅凭进程连接表无法确认实际出口。")
    if app.get("launchState") == "matched":
        return State("waiting", "已指定代理，等待连接", "请在应用内访问网络后再次检查。")
    return State("unknown", "尚未确认代理连接", "应用可能忽略代理设置。请在应用内访问网络后再次检查。")


def assessments(data):
    routes = {r["port"]: r for r in data["routes"]}
    for app in data["apps"]:
        route = routes.get(app["port"])
        yield app, route, inspect(app, route, data.get("force", {}))


def tray_summary(data):
    rows = list(assessments(data))
    alerts = {a["id"]: (s.key, a["name"], s.title) for a, _, s in rows if s.alert}
    proxy = data["globalProxy"]
    count = sum(s.key == "connected" for _, _, s in rows)
    if alerts:
        return "bad", f"{len(alerts)} 个应用需要检查", alerts
    if data["issue"] or (proxy["owned"] and not proxy["enabled"]):
        return "bad", "网络状态需要检查", alerts
    if not rows:
        return "dim", "尚未添加应用", alerts
    running = sum(bool(a["running"]) for a, _, _ in rows)
    if not running:
        return "dim", "已添加的应用均未启动", alerts
    return ("good" if count == running else "dim",
            f"{running} 个应用运行中，{count} 个检测到代理连接", alerts)
