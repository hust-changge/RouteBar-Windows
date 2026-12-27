"""Overview of the user's setup, without reading any raw subscription data."""
from pathlib import Path
from PySide6.QtCore import QFileInfo, Qt, QStandardPaths
from PySide6.QtWidgets import QFileDialog, QFileIconProvider, QMenu, QMessageBox, QPushButton, QVBoxLayout

from . import guard_ui
from .app_health import assessments
from .empty_state import empty_state
from .office_ui import office_card
from .symbols import Symbol
from .widgets import ElidedLabel, ago, button, card, column, divider, label, row


def _tips():
    tips = row()
    tips.setSpacing(24)
    tips.setContentsMargins(0, 4, 0, 4)
    for icon, title, text in (
            ("lock-2-line", "锁定出口 IP", "出口 IP 核验失败时暂停线路，恢复后再放行。"),
            ("external-link-line", "专用快捷方式", "在「更多」中创建，启动前自动核验出口。"),
            ("shield-check-line", "默认严格保护", "支持的应用需授权防直连，核对规则后启动。")):
        group = QVBoxLayout()
        group.setSpacing(8)
        group.addLayout(row(Symbol(icon), label(title, "name", False), None))
        group.addWidget(label(text, "dim"))
        group.addStretch()
        tips.addLayout(group, 1)
    return tips


class Overview:
    def add_app(self, path=None):
        from .quickstart import open_wizard
        if self.busy or not self.data:
            return
        if self.data.get("force", {}).get("locked"):
            self.notice("请先到设置关闭强制分流，再添加应用。", True)
            return
        open_wizard(self, path)

    def check_app(self, app):
        def report(result):
            box = QMessageBox(self)
            box.setTextFormat(Qt.TextFormat.PlainText)
            box.setWindowTitle(app["name"] + " · 检查保护状态")
            box.setText(result["title"] + "\n" + result["detail"])
            box.setInformativeText(
                "线路出口\n" + result["exit"] + "\n\n应用连接\n" + result["connections"] +
                "\n\n防直连\n" + result["guard"] +
                "\n\nDNS\n" + result.get("dns", "未核对 DNS 参数。") +
                "\n\n检查只反映当前 TCP 连接，不能证明应用从未直连。")
            box.setIcon(QMessageBox.Icon.Warning if result["alert"] else QMessageBox.Icon.Information)
            box.exec()
        self.run("正在核验出口并检查应用连接…", "inspect", then=report,
                 id=app["id"], expectedPort=app["port"])

    def make_shortcut(self, app):
        from . import shortcut
        desktop = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DesktopLocation)
        dest, _ = QFileDialog.getSaveFileName(
            self, "保存专用快捷方式", str(Path(desktop) / shortcut.suggested_name(app)),
            "Windows 快捷方式 (*.lnk)", options=(QFileDialog.Option.DontResolveSymlinks |
                                             QFileDialog.Option.DontConfirmOverwrite))
        if dest:
            self.background(lambda: shortcut.create(app, dest),
                            lambda message, error: self.notice(error or message, bool(error)))

    def switch_app(self, app, route=None):
        from . import switch_ui
        switch_ui.change(self, app, route)

    def release_app(self, app):
        from . import switch_ui
        switch_ui.release(self, app)

    def edit_chain(self, app, *, keep_exit):
        """Build a new route first, leaving shared routes and bindings intact."""
        from . import fixed_exits
        exit_id = fixed_exits.match_route(app["port"]) if keep_exit else None
        if keep_exit and not exit_id:
            if not self.confirm("选择固定出口", "固定 IP 库里找不到当前出口。可在下一步重新选择或粘贴，"
                                "原线路会继续保留。", "选择出口"):
                return
        route = self.new_chain(exit_id=exit_id)
        if route:
            self.switch_app(app, route)

    def _menu(self, app, locked):
        needs_review = app.get("guard", {}).get("state") == "issue"
        more = QPushButton("更多")
        more.setCursor(Qt.CursorShape.PointingHandCursor)
        menu = QMenu(more)
        check = menu.addAction("检查保护状态")
        check.triggered.connect(lambda: self.check_app(app))
        if not app.get("codexCLI"):
            shortcut = menu.addAction("创建专用快捷方式…")
            shortcut.triggered.connect(lambda: self.make_shortcut(app))
        route = next((r for r in self.data["routes"] if r["port"] == app["port"]), None)
        if route and not route.get("nodeExit") and not route.get("physicalExit"):
            menu.addSeparator()
            relay = menu.addAction("修改中转节点…" if route.get("relayCount") else "添加中转节点…")
            relay.setEnabled(not locked and not needs_review)
            relay.triggered.connect(lambda: self.edit_chain(app, keep_exit=True))
        if route and route.get("relayCount"):
            change_exit = menu.addAction("更换固定出口…")
            change_exit.setEnabled(not locked and not needs_review)
            change_exit.triggered.connect(lambda: self.edit_chain(app, keep_exit=False))
        guard_ui.add_mode(menu, self, app, locked)
        menu.addSeparator()
        unlink = menu.addAction("解除应用代理…")
        unlink.setEnabled(not locked and not needs_review)
        if needs_review:
            unlink.setText("解除应用代理（请先检查防直连）")
        unlink.triggered.connect(lambda: self.release_app(app))
        more.setMenu(menu)
        more.setEnabled(not self.busy)
        more.setAccessibleName(app["name"] + " 的更多操作")
        return more

    def _cover(self, app, route, state, locked):
        ready = not self.busy
        guard = app.get("guard", {})
        control = guard_ui.rule_button(self, app, locked)
        if state.key == "force":
            primary = button("查看设置", lambda: self.go_to("应用分流"))
        elif (app.get("strict") and guard.get("state") == "off" and route and route["online"]
              and not app["running"] and not locked):
            primary = button("启用独占线路…" if app.get("codexCLI") else "启用并打开…",
                             lambda: guard_ui.manage(self, app, launch=True), True, ready)
        elif not guard_ui.can_launch(app):
            primary = button("检查状态", lambda: self.check_app(app), enabled=ready)
        elif app.get("codexCLI"):
            primary = button("复制启动命令", lambda: guard_ui.copy_command(self, app), True, ready)
        elif not route:
            primary = button("管理线路", lambda: self.go_to("出口线路"))
        elif not route["online"] or app["running"]:
            primary = button("重新核验" if not route["online"] else "检查状态", lambda: self.check_app(app),
                             not route["online"], ready)
        else:
            primary = button("打开", lambda: self.run("正在核验并打开应用…", "launch", id=app["id"],
                                                       expectedPort=app["port"], strict=app.get("strict", False),
                                                       verify=True), True, ready)
        letter = label(app["name"][:1].upper(), "avatar", False)
        letter.setAlignment(Qt.AlignmentFlag.AlignCenter)
        letter.setFixedSize(44, 44)
        path = Path(app.get("path") or "")
        if path.is_absolute() and len(path.drive) == 2 and path.suffix.lower() == ".exe":
            if path not in self.app_icons:
                self.app_icons[path] = QFileIconProvider().icon(QFileInfo(str(path))).pixmap(32, 32)
            if not self.app_icons[path].isNull():
                letter.setObjectName("appIcon")
                letter.setPixmap(self.app_icons[path])
        kind = "bad" if state.alert else "good" if state.key == "connected" else "dim"
        name = ElidedLabel(app["name"], "appName", app.get("path") or app.get("aumid", ""))
        info = column(name, label("●  " + state.title, kind))
        primary.setMinimumWidth(80)
        if primary.objectName() == "primary":
            primary.setObjectName("appAction")
        switch = button("更换线路", lambda: self.switch_app(app),
                        enabled=ready and not locked and guard.get("state") != "issue")
        switch.setAccessibleName(app["name"] + " 的更换线路")
        switch.setToolTip("请先关闭强制分流" if locked else
                          "请先检查防直连" if guard.get("state") == "issue" else "选择已有线路或新建链式代理")
        top = row(letter, info, primary, switch, self._menu(app, locked))
        top.setSpacing(12)
        rows = [top, divider()]
        if route:
            status = "锁定 IP " + route["ip"]
            if route.get("checked") and route["online"]:
                status += "  ·  " + ago(route["checked"])
            if route.get("activeRelay"):
                status += f"  ·  备用中转 {route['activeRelay']}"
            chain = route.get("chain", "")
            title = route["name"]
            if route.get("relayCount") and "→" not in title:
                title += "   ·   " + chain
            timing = getattr(self, "timings", {}).get(route["port"])
            if timing and route["online"]:
                status += "  ·  链路延迟 " + str(timing)
            route_info = column(ElidedLabel(title, "name", chain), label(status, "meta"))
            rows.append(row(Symbol("route-line", 18), route_info, control))
        else:
            rows.append(row(label("请更换线路或解除应用代理。", "dim"), None, control))
        details = guard_ui.details(app)
        details.setContentsMargins(26, 0, 0, 0)
        rows.append(details)
        if state.alert or state.key == "unknown":
            rows.append(label(state.detail, kind))
        return card(*rows)

    def overview_page(self, layout):
        locked = self.data.get("force", {}).get("locked", False)
        proxy = self.data["globalProxy"]
        note = ("全局代理已开启，其他应用也可能使用代理。" if proxy["enabled"] else
                "系统代理设置待恢复，请前往设置检查。" if proxy["owned"] else
                "强制分流会改变系统路由，请留意未匹配的连接。" if locked else
                "全局代理已关闭。其他应用沿用原来的网络。")
        can_add = not self.busy and not locked
        apps = list(assessments(self.data))
        if apps:
            self.head(layout, "我的应用", note,
                      button("＋ 添加应用", self.add_app, True, can_add))
        else:
            self.head(layout, "我的应用", note)
        if self.data["issue"] or not self.data["engine"] or locked or proxy["owned"]:
            issue = self.data["issue"] or ("未找到内核，请检查程序目录是否完整。" if not self.data["engine"]
                                           else "强制分流期间不能更改绑定。" if locked else "全局代理设置")
            layout.addWidget(card(row(column(label(issue, "bad" if self.data["issue"] else "dim")),
                                      button("查看设置", lambda: self.go_to("应用分流" if locked else
                                             "全局代理" if proxy["owned"] else "保护状态")))))
        empty = not apps and not self.data["issue"]
        if empty:
            intro = empty_state(
                "route-line", "为应用选择专属线路", "支持机场节点、固定 IP，或通过机场中转到固定 IP。",
                button("＋ 选择应用", self.add_app, True, can_add), "或将 .exe 文件拖到这里")
            intro.layout().setContentsMargins(24, 12, 24, 16)
            intro.layout().addWidget(divider())
            intro.layout().addLayout(_tips())
            layout.addWidget(intro)
        office = self.data.get("office")
        if not office or office.get("state") != "not_running" or office.get("adapter_up"):
            layout.addWidget(office_card(office))
        for app, route, status in sorted(apps, key=lambda item: not item[2].alert):
            layout.addWidget(self._cover(app, route, status, locked))
        if apps:
            hint = label("从这里或专用快捷方式启动。恢复默认网络请选「更多 → 解除应用代理」。", "meta", False)
            hint.setProperty("caption", True)
            layout.addWidget(hint, alignment=Qt.AlignmentFlag.AlignLeft)
