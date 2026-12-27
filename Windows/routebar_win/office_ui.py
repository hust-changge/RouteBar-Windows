"""Display only the local evidence supplied by the periodic service snapshot."""
from PySide6.QtCore import Qt

from .symbols import Symbol
from .widgets import card, label, row


_SCOPES = {
    "none": "未检测到",
    "split": "部分网段",
    "ipv4": "IPv4 大范围",
    "ipv6": "IPv6 大范围",
    "dual": "IPv4 / IPv6 大范围",
}


def _flag(value, yes, no):
    return yes if value is True else no if value is False else "未知"


def _status(data):
    state = data.get("state")
    vpn = data.get("vpn_connected")
    if (state == "connected" and vpn is True and data.get("adapter_up") is True
            and data.get("service_running") is True and data.get("route_scope") in ("split", "ipv4", "ipv6", "dual")):
        return "本机隧道已连接", "good"
    if state == "disconnected" and vpn is not True:
        return "隧道未连接", "dim"
    tunnel = "隧道未连接" if vpn is False else "隧道待确认"
    if state in ("not_running", "running"):
        client = "未运行" if state == "not_running" else "运行中"
        return f"{client} · {tunnel}", "dim"
    if state == "degraded":
        return "状态异常 · " + ("检测到本机隧道" if vpn is True else tunnel), "bad"
    return "隧道状态未知", "dim"


def office_card(snapshot):
    data = snapshot if isinstance(snapshot, dict) else {}
    text, kind = _status(data)
    status = label("●  " + text, kind)
    client = _flag(data.get("corplink_running"), "运行中", "未运行")
    service = _flag(data.get("service_running"), "运行中", "未运行")
    adapter = _flag(data.get("adapter_up"), "活动", "未活动")
    status.setToolTip(f"飞连客户端  {client}\n后台服务  {service}\n隧道网卡  {adapter}")

    scope = _SCOPES.get(str(data.get("route_scope")), "未知")
    dns = _flag(data.get("dns_configured"), "已配置", "未配置")
    blocked = data.get("full_tun_guard_blocked")
    guard = _flag(blocked, "阻止开启", "未触发")
    summary = row(Symbol("building-2-line", 18), label("飞连", "name", False), status,
                  label("仅检查本机，未验证登录和内网访问", "meta", False))
    summary.setStretch(2, 1)
    protection = label("全网 TUN 保护  " + guard, "bad" if blocked is True else "")
    protection.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
    details = row(label("路由范围  " + scope), label("DNS  " + dns, wrap=False), protection)
    details.setContentsMargins(26, 0, 0, 0)
    details.setStretch(0, 1)
    details.setStretch(2, 1)
    return card(summary, details)
