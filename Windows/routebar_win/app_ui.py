"""Advanced app routing and TUN settings."""
from PySide6.QtWidgets import QMenu, QPushButton

from . import guard_ui
from .widgets import ElidedLabel, button, card, column, label, row


def route_text(lane):
    # list_lanes supplies the masked address and public chain description.
    chain = lane.get("chain") or "链路未知"
    if lane.get("relayCount", 0) > 1:
        chain += f"（中转 {lane.get('activeRelay', 0) + 1}/{lane['relayCount']}）"
    return f"127.0.0.1:{lane['port']} → {lane['name']} · {chain} → 出口 {lane['ip']}"


class AppsPage:
    def toggle_tun(self, locked):
        if locked:
            if self.confirm("关闭强制分流", "关闭后，忽略启动代理或在外部打开的应用可能直连。建议先退出应用。", "关闭强制分流"):
                self.run("正在释放 TUN 路由…", "force", mode="off")
        elif self.confirm("开启强制分流（实验性）",
                          "需要管理员授权。TUN 将临时修改系统路由，可能中断现有连接。请先退出目标应用，"
                          "关闭系统代理、其他 TUN 或 VPN。\n\n"
                          "只有成功识别且路径完全匹配的程序才会按线路转发 TCP 并拒绝 UDP。"
                          "未匹配流量直连。系统 DNS、本机代理、回环及不同路径的辅助进程可能绕过。"
                          "TUN 退出后不再拦截。", "继续并请求授权"):
            self.run("正在核对绑定和系统路由…", "force", mode="on")

    def change_route(self, app, lane=None):
        if app.get("guard", {}).get("managed") or app.get("strict"):
            from . import switch_ui
            if lane:
                return switch_ui.change(self, app, lane)
            return switch_ui.release(self, app)
        port = lane["port"] if lane else 0
        title = "更改线路" if lane else "解除分流"
        detail = f"改用 {route_text(lane)}" if lane else "解除后，RouteBar 将不再为它指定线路"
        if self.confirm(title, f"「{app['name']}」当前入口 127.0.0.1:{app['port']}。\n{detail}，确认继续？", title):
            self.run("正在更新应用分流…", "assign",
                     target=dict(id=app["id"], expectedPort=app["port"]), port=port)

    def apps_page(self, layout):
        force = self.data.get("force", {})
        locked, active = force.get("locked", False), force.get("enabled", False)
        office = self.data.get("office") or {}
        blocked = office.get("full_tun_guard_blocked") is True
        self.head(layout, "应用分流", "换线前请完全退出应用并关闭强制分流。连接数仅统计当前 TCP。",
                  button("添加应用…", self.add_app, True, not self.busy and not locked))
        heading = "部分入口异常" if force.get("unavailable") else "已开启" if active else "未就绪" if locked else "未开启"
        detail = ("按完整程序路径转发 TCP，拒绝匹配的 UDP。系统 DNS、回环和其他路径的进程可能绕过。"
                  if active else "等待启动或路由已中断。若持续异常，请先关闭再重试。" if locked else
                  "默认从 RouteBar 启动。可选 TUN 接管已绑定 EXE 的新连接，须管理员授权。")
        overlap = active and not force.get("probeOnly") and office.get("adapter_up") is True
        if overlap:
            heading = "请检查路由冲突"
            detail = "飞连网卡与全网 TUN 同时活动。建议先退出已绑定应用，再关闭强制分流，保留飞连。"
        elif blocked and not locked:
            heading = "已阻止开启"
            detail = ("检测到飞连网卡正在使用。可继续从 RouteBar 启动应用，保留现有办公网络。"
                      if office.get("adapter_up") else "当前网络路由有冲突或无法确认，暂不启用全网 TUN。")
        actions = [] if locked else [
            button("检查配置", lambda: self.run("正在检查…", "force", mode="check"),
                   enabled=bool(self.data["apps"]) and not self.busy)]
        layout.addWidget(card(
            row(label("强制分流 · " + heading, "name"), None, *actions,
                button("关闭强制分流" if locked else "开启强制分流…", lambda: self.toggle_tun(locked),
                       enabled=not self.busy and (locked or (not blocked and bool(self.data["apps"]))))),
            label(detail, "bad" if overlap or (locked and not active) else "dim")))
        if not self.data["apps"]:
            text = "点击「添加应用」选择应用，可以使用已有线路，也可以直接导入订阅。"
            layout.addWidget(card(label(text), row(button("去导入订阅", lambda: self.go_to("节点与订阅")),
                                                   button("去新增线路", lambda: self.go_to("出口线路")), None)))
        for app in self.data["apps"]:
            lane = next((r for r in self.data["routes"] if r["port"] == app["port"]), None)
            ready = bool(lane and lane["online"] and app["port"] not in force.get("unavailable", []))
            path = route_text(lane) if lane else f"127.0.0.1:{app['port']} → 线路已缺失"
            status = "未运行"
            if app["running"]:
                status = (f"运行中 · 显式代理 {app['proxied']} 条 · 公网目标 {app.get('publicSockets', 0)} 条（无法仅凭连接表判断直连）"
                          if active else f"运行中 · 经入口 {app['proxied']} 条 · 公网直连 {app['direct']} 条")
            if not ready:
                status += " · 线路离线，禁止启动"
            if not guard_ui.can_launch(app):
                ready = False
                status += " · 防直连未通过核对，已暂停启动"
            if app["warning"]:
                status += " · " + app["warning"]
            state = label(status, "bad" if app["warning"] or not ready else "dim")
            kind = "Chromium / Electron 主程序使用显式代理参数" if app["forced"] else "仅环境变量，应用可能忽略"
            if app.get("codexCLI"):
                kind = "Codex CLI · 复制命令后在工作目录的 PowerShell 中启动"
            if active:
                kind = "TUN · 按程序完整路径匹配"
            choose = QPushButton("更改线路")
            menu = QMenu(choose)
            for route in self.data["routes"]:
                item = menu.addAction(route_text(route).replace("&", "&&") + ("" if route["online"] else "（未就绪）"))
                item.setEnabled(route["online"] and route["port"] != app["port"])
                item.triggered.connect(lambda _=False, a=app, r=route: self.change_route(a, r))
            menu.addSeparator()
            guard_ui.add_mode(menu, self, app, locked)
            unlink = menu.addAction("解除应用代理…")
            unlink.triggered.connect(lambda _=False, a=app: self.change_route(a))
            choose.setMenu(menu)
            choose.setEnabled(not self.busy and not app["running"] and not locked
                              and app.get("guard", {}).get("state") != "issue")
            layout.addWidget(card(
                row(column(ElidedLabel(app["name"], "name"), label(kind, "dim")), choose,
                    button("复制启动命令", lambda a=app: guard_ui.copy_command(self, a), True, ready)
                    if app.get("codexCLI") else
                    button("从 RouteBar 启动", lambda a=app: self.run("正在核验并打开应用…", "launch",
                           id=a["id"], expectedPort=a["port"], strict=a.get("strict", False), verify=True),
                           True, not self.busy and ready and not app["running"] and (not locked or active))),
                row(guard_ui.details(app), None, guard_ui.rule_button(self, app, locked)),
                ElidedLabel(app.get("path") or app.get("aumid", ""), "dim"), label(path), state))
