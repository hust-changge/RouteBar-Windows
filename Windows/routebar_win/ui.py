"""Tray icon and management window. All work runs off the UI thread through service."""
import sys
from PySide6.QtCore import QEasingCurve, QEvent, QObject, QPropertyAnimation, QRunnable, QSize, Qt, QThreadPool, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QIcon, QPainter
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (QApplication, QCheckBox, QFrame, QGraphicsOpacityEffect,
                               QHBoxLayout, QLineEdit, QMenu, QMessageBox, QScrollArea,
                               QSystemTrayIcon, QVBoxLayout, QWidget)

from . import VERSION, compat, globalgate, service, sysproxy
from .widgets import ChoiceBox, label, button, row, card, divider, segmented_control
from .app_ui import AppsPage
from .feed_ui import FeedsPage, SubscriptionDialog
from .lane_ui import LanesPage, LaneDialog
from .overview import Overview
from .appearance import DARK, LIGHT, icon_path, stylesheet
from .glass import GlassNavigation, GlassPage, GlassPanel, motion_enabled, paint_background, transparency_enabled
from .symbols import Symbol, nav_icon
from .app_health import tray_summary

PAGES = ("我的应用", "我的代理", "设置")
SECTIONS = (("我的应用",), ("出口线路", "节点与订阅", "固定 IP"), ("保护状态", "全局代理", "应用分流"))
TITLES = {"出口线路": "已保存线路", "应用分流": "高级分流", "保护状态": "常规与诊断"}


class _Signals(QObject):
    done = Signal(object, object)


class _Job(QRunnable):
    def __init__(self, fn):
        super().__init__()
        self.fn, self.signals = fn, _Signals()

    def run(self):
        value = error = None
        try:
            value = self.fn()
        except service.ERRORS as exc:
            error = str(exc)
        except Exception:
            error = "未能完成操作，请核对本机服务、文件和权限。"
        self.signals.done.emit(value, error)


class Window(QWidget, Overview, AppsPage, LanesPage, FeedsPage):
    def __init__(self, icon):
        super().__init__(objectName="root")
        self.glass_enabled = transparency_enabled()
        hints = QApplication.styleHints()
        hints.accessibility().contrastPreferenceChanged.connect(self.update_glass)
        self.data, self.pending, self.busy, self.timings, self.picked = None, set(), False, {}, None
        self.setWindowTitle("RouteBar")
        self.setAcceptDrops(True)
        self.sections = [group[0] for group in SECTIONS]
        self.app_icons = {}
        self.setWindowIcon(icon)
        self.resize(1000, 704)
        self.setMinimumSize(820, 500)
        rail = GlassPanel("sidebar")
        rail.setFixedWidth(188)
        sidebar = QVBoxLayout(rail)
        sidebar.setContentsMargins(12, 16, 12, 20)
        sidebar.setSpacing(16)
        logo = label("")
        logo.setPixmap(icon.pixmap(QSize(40, 40), self.devicePixelRatioF()))
        branding = row(logo, label("RouteBar", "brand", False), None)
        branding.setContentsMargins(8, 0, 0, 8)
        sidebar.addLayout(branding)
        self.nav = GlassNavigation()
        self.nav.setAccessibleName("主导航")
        self.nav.setIconSize(QSize(28, 20))
        self.nav.viewport().setCursor(Qt.CursorShape.PointingHandCursor)
        self.nav.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.nav.addItems(PAGES)
        self.set_nav_icons()
        self.nav.setCurrentRow(0)
        self.nav.currentRowChanged.connect(lambda *_: self.render())
        sidebar.addWidget(self.nav, 1)
        self.indicator = QFrame(objectName="indicator")
        self.indicator.setFixedSize(8, 8)
        self.engine_status = label("正在检查内核…")
        footer = QVBoxLayout()
        footer.setContentsMargins(12, 0, 8, 0)
        footer.setSpacing(8)
        footer.addLayout(row(self.indicator, self.engine_status))
        footer.addWidget(label("Windows  ·  " + VERSION, "meta"))
        sidebar.addLayout(footer)
        self._shown_page = None
        self._refresh_again = False
        self.area = QScrollArea(widgetResizable=True)
        self.area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.bar = label("正在读取状态…", "dim")
        self.bar.setProperty("notice", True)
        right = QVBoxLayout()
        right.setContentsMargins(0, 0, 0, 0)
        right.setSpacing(0)
        right.addWidget(self.area, 1)
        self.bar.setContentsMargins(28, 8, 28, 12)
        right.addWidget(self.bar)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        left = QVBoxLayout()
        left.setContentsMargins(12, 12, 0, 12)
        left.addWidget(rail)
        layout.addLayout(left)
        layout.addLayout(right, 1)
        self.on_change = lambda: None
        self.timer = QTimer(self, interval=8000)
        self.timer.timeout.connect(self.refresh)
        self.timer.start()

    def paintEvent(self, event):
        paint_background(self, event)

    def update_glass(self):
        enabled = transparency_enabled()
        if enabled != self.glass_enabled:
            self.glass_enabled = enabled
            self.update()

    def changeEvent(self, event):
        if event.type() == QEvent.Type.ActivationChange and self.isActiveWindow():
            self.update_glass()
        super().changeEvent(event)

    def set_nav_icons(self):
        dark = QApplication.styleHints().colorScheme() == Qt.ColorScheme.Dark
        palette = DARK if dark else LIGHT
        for i, name in enumerate(("apps-2", "route", "settings-3")):
            self.nav.item(i).setIcon(nav_icon(name, palette))

    def go_to(self, page):
        if page in PAGES:
            index = PAGES.index(page)
            page = SECTIONS[index][0]
        else:
            index = next(i for i, group in enumerate(SECTIONS) if page in group)
        self.sections[index] = page
        if self.nav.currentRow() == index:
            self.render()
        else:
            self.nav.setCurrentRow(index)

    def _drop_path(self, event):
        if self.nav.currentRow() != 0 or not self.data or self.busy or self.data.get("force", {}).get("locked"):
            return None
        from .quickstart import drop_path
        return drop_path(event)

    def dragEnterEvent(self, event):
        if self._drop_path(event):
            event.setDropAction(Qt.DropAction.CopyAction)
            event.accept()
            self._highlight_drop(True)

    def _highlight_drop(self, active):
        page = self.area.widget()
        if page:
            page.setProperty("dropTarget", active)
            page.style().polish(page)
            page.update()

    def dragLeaveEvent(self, event):
        self._highlight_drop(False)
        event.accept()

    def dropEvent(self, event):
        self._highlight_drop(False)
        path = self._drop_path(event)
        if path:
            event.setDropAction(Qt.DropAction.CopyAction)
            event.accept()
            QTimer.singleShot(0, self, lambda: self.add_app(path))

    # --- work ---

    def background(self, fn, then):
        job = _Job(fn)
        job.setAutoDelete(False)
        self.pending.add(job)

        def finish(value, error):
            self.pending.discard(job)
            then(value, error)
        job.signals.done.connect(finish, Qt.ConnectionType.QueuedConnection)
        QThreadPool.globalInstance().start(job)

    def refresh(self):
        if getattr(self, "reading", False):
            self._refresh_again = True
            return
        self.reading = True

        def load():
            if (any(compat.lanes.ROOT.glob("*/enabled")) or globalgate.owned()) and not service.agent.running():
                service.agent.ensure()  # restart a crashed background service
            return service.snapshot()

        def finish(value, error):
            self.reading = False
            if value:
                changed = value.get("issue") or not self.data or self.data.get("issue")
                self.data = value
                if hasattr(self, "_node_metrics"):
                    self._node_metrics.sync(value["feeds"])
                self.engine_status.setText("内核运行中" if value["engine"] and value["agent"] else
                                           "内核就绪" if value["engine"] else "未找到内核")
                self.indicator.setProperty("state", "ready" if value["engine"] else "error")
                self.indicator.style().polish(self.indicator)
                if changed and value["issue"]:
                    self.notice(value["issue"], True)
                elif self.bar.text() == "正在读取状态…":
                    self.notice("")
            elif error:
                self.notice(error, True)
            # Do not close an open list or menu under the pointer.
            focus = QApplication.focusWidget()
            editing = isinstance(focus, QLineEdit) and self.area.isAncestorOf(focus)
            same_catalog = (value and self._shown_page == "节点与订阅" and getattr(self, "_before_import", None) is None
                            and getattr(self, "_catalog_view", None) == (value["feeds"], self.busy))
            if not (QApplication.activePopupWidget() or editing or same_catalog):
                self.render()
            self.on_change()
            if self._refresh_again:
                self._refresh_again = False
                QTimer.singleShot(0, self.refresh)
        self.background(load, finish)

    def notice(self, text, bad=False):
        self.bar.setObjectName("bad" if bad else "dim")
        self.bar.setText(text if isinstance(text, str) else "")
        self.bar.setVisible(bool(self.bar.text()))
        self.bar.style().polish(self.bar)

    def run(self, message, action, then=None, **params):
        if self.busy:
            return
        self.busy = True
        self.notice(message)
        self.render()

        def finish(value, error):
            self.busy = False
            self.notice(error or value, bool(error))
            if then and not error:
                then(value)
            if error and not self.isVisible():
                self.failed(error)
            self.refresh()
        self.background(lambda: service.perform(action, **params), finish)

    failed = staticmethod(lambda text: None)

    def confirm(self, title, text, accept):
        box = QMessageBox(QMessageBox.Icon.Question, title, text, parent=self)
        box.setTextFormat(Qt.TextFormat.PlainText)
        yes = box.addButton(accept, QMessageBox.ButtonRole.AcceptRole)
        box.addButton("取消", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        return box.clickedButton() is yes

    # --- pages ---

    def render(self):
        if not self.data:
            return
        current = self.nav.currentRow()
        if current < 0:
            return
        section = self.sections[current]
        switched = self._shown_page is not None and section != self._shown_page
        position = self.area.verticalScrollBar().value() if section == self._shown_page else 0
        self._shown_page = section
        page = GlassPage(objectName="page")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)
        if current:
            tabs = []
            for destination in SECTIONS[current]:
                control = button(TITLES.get(destination, destination), lambda name=destination: self.go_to(name))
                control.setCheckable(True)
                control.setChecked(destination == section)
                tabs.append(control)
            layout.addLayout(row(segmented_control(*tabs), None))
        pages = {"我的应用": self.overview_page, "节点与订阅": self.feeds_page, "出口线路": self.lanes_page,
                 "固定 IP": self.fixed_page,
                 "应用分流": self.apps_page, "全局代理": self.global_page, "保护状态": self.health_page}
        pages[section](layout)
        self._catalog_view = (self.data["feeds"], self.busy) if section == "节点与订阅" else None
        layout.addStretch(1)
        self.area.setWidget(page)
        page.setAutoFillBackground(False)
        if switched and self.isVisible() and motion_enabled():
            effect = QGraphicsOpacityEffect(page)
            page.setGraphicsEffect(effect)
            fade = QPropertyAnimation(effect, b"opacity", page)
            fade.setDuration(140)
            fade.setEasingCurve(QEasingCurve.Type.OutCubic)
            fade.setStartValue(.55)
            fade.setEndValue(1.)
            fade.finished.connect(lambda: page.setGraphicsEffect(None))
            fade.start()
        QTimer.singleShot(0, page, lambda: self.area.verticalScrollBar().setValue(position))

    def fixed_page(self, layout):
        from . import fixed_ui
        fixed_ui.show_library(self, layout)

    def new_chain(self, *, relay=True, exit_id=None, app_name=None):
        from . import chain_ui
        if self.busy or not self.data:
            self.notice("当前操作尚未完成，请稍后再试。", True)
            return None
        route = chain_ui.create_chain(self, relay=relay, exit_id=exit_id, app_name=app_name)
        if route:
            port = route["port"]
            self.timings.pop(port, None)
            if route.get("delay_ms"):
                self.timings[port] = f"{route['delay_ms']} ms"
            self.notice(f"已核验并保存线路「{route['name']}」。")
        return route

    def head(self, layout, title, note, *actions):
        heading = QVBoxLayout()
        heading.setSpacing(4)
        heading.addLayout(row(label(title, "title", False), None, *actions))
        heading.addWidget(label(note, "dim"))
        layout.addLayout(heading)

    def lane_name(self, port):
        return next((r["name"] for r in self.data["routes"] if r["port"] == port), "线路已删除")

    def global_page(self, layout):
        state = self.data["globalProxy"]
        self.head(layout, "全局代理", "把 Windows 系统代理指向一条线路。只想分流个别应用时，请保持关闭。")
        online = [r for r in self.data["routes"] if r["online"] and not r.get("physicalExit")]
        select = ChoiceBox()
        select.setAccessibleName("全局代理线路")
        if not online:
            select.setPlaceholderText("暂无可用的代理线路")
        select.setMinimumContentsLength(12)
        select.setSizeAdjustPolicy(ChoiceBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        for lane in online:
            select.addItem(f"{lane['name']} · {lane['ip']}", lane["port"])
        index = select.findData(self.picked or state["port"])
        if index >= 0:
            select.setCurrentIndex(index)
        select.setEnabled(bool(online) and not self.busy)
        select.activated.connect(lambda _: setattr(self, "picked", select.currentData()))
        text, kind = ("已开启 · " + self.lane_name(state["port"]), "good") if state["enabled"] else \
            ("待恢复", "bad") if state["owned"] else ("已关闭", "dim")
        turn = lambda on: self.run("正在核验并设置系统代理…" if on else "正在恢复系统代理…", "global",
                                   enabled=on, port=select.currentData() or 0)
        actions = [button("切换到此线路" if state["enabled"] else "核验并开启", lambda: turn(True), not state["owned"],
                          bool(online) and not self.busy and (state["enabled"] or not state["note"]))]
        if state["owned"]:
            actions.append(button("关闭并恢复原设置", lambda: turn(False), True, not self.busy))
        items = [row(Symbol("global-line"), label("系统代理", "name"), None, label(text, kind)),
                 select, row(*actions, None)]
        if state["note"]:
            items.insert(1, label(state["note"], "bad"))
        details = label("局域网、本机地址和已识别的飞连组件使用直连规则。UDP、自带代理的程序和部分命令行工具不受系统代理控制。"
                        "注销或关机时会自动恢复原设置。", "dim")
        layout.addWidget(card(*items, divider(), details))

    def health_page(self, layout):
        self.head(layout, "保护状态", "RouteBar " + VERSION, button("刷新", self.refresh))
        routes = self.data["routes"]
        tun = self.data.get("force", {})
        warnings = sum(bool(a["warning"]) for a in self.data["apps"])
        rows = []
        for icon, name, good, text in (
                ("cpu", "独立内核", self.data["engine"], "Mihomo 已就绪" if self.data["engine"] else "程序目录中缺少内核文件"),
                ("server", "后台服务", self.data["agent"] or not routes, "正在守护线路" if self.data["agent"] else
                 "没有线路，无需运行" if not routes else "未运行，所有线路入口已关闭"),
                ("route", "线路", all(r["online"] for r in routes),
                 f"{sum(r['online'] for r in routes)}/{len(routes)} 条可用" if routes else "尚未添加线路"),
                ("git-branch", "强制分流", not tun.get("locked") or (tun.get("enabled") and not tun.get("unavailable")),
                 "部分入口异常，请检查应用分流" if tun.get("unavailable") else
                 f"TUN 路由就绪 · {tun['count']} 个应用" if tun.get("enabled") else
                 "尚未就绪，请检查应用分流" if tun.get("locked") else "未开启 · 使用应用启动参数或环境变量"),
                ("apps-2", "应用", not warnings, f"{warnings} 个应用需要检查" if warnings else
                 "没有应用警告" if self.data["apps"] else "尚未添加应用")):
            if rows:
                rows.append(divider())
            value = label(text, "dim" if good else "bad")
            value.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            line = row(Symbol(icon + "-line"), label(name, "name", False), value)
            line.setStretch(2, 1)
            line.setContentsMargins(4, 4, 4, 4)
            rows.append(line)
        layout.addWidget(card(*rows))
        auto = QCheckBox("登录 Windows 时启动")
        auto.setChecked(sysproxy.startup(service.STARTUP) is not None)
        auto.clicked.connect(lambda on: self.run("正在保存…", "startup", enabled=on))
        layout.addWidget(card(auto, label("强制分流不会随登录自动开启。不同路径的辅助程序可能自行联网。\n"
                                          "TUN 停止后系统恢复原有路由，建议先退出已绑定应用。", "dim")))

    def closeEvent(self, event):
        event.ignore()
        self.hide()


def tint(icon, color):
    """Add a small state dot to the tray icon."""
    if not color:
        return icon
    image = icon.pixmap(QSize(64, 64), 1.0)
    with QPainter(image) as painter:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setBrush(QColor(color))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(40, 40, 24, 24)
    return QIcon(image)


class Tray(QSystemTrayIcon):
    def __init__(self, window, icon):
        super().__init__(icon)
        self.window, self.base = window, icon
        self.menu = QMenu()
        self.setContextMenu(self.menu)
        self.menu.aboutToShow.connect(self.fill)
        self.activated.connect(lambda why: self.open() if why in (
            self.ActivationReason.Trigger, self.ActivationReason.DoubleClick) else None)
        window.on_change = self.update
        window.failed = lambda text: self.showMessage("RouteBar", text, self.base)
        self.alerts = {}
        self.office_overlap = False
        self.messageClicked.connect(lambda: self.open(0))
        self.fill()

    def open(self, page=None):
        if page is not None:
            self.window.nav.setCurrentRow(page)
        self.window.showNormal()
        self.window.raise_()
        self.window.activateWindow()
        self.window.refresh()

    def update(self):
        data = self.window.data
        if not data:
            return
        kind, summary, alerts = tray_summary(data)
        force = data.get("force", {})
        overlap = bool(force.get("enabled") and not force.get("probeOnly") and
                       (data.get("office") or {}).get("adapter_up") is True)
        if overlap and not self.office_overlap:
            self.showMessage("RouteBar · 办公网络", "飞连与全网 TUN 同时活动。请检查应用分流和路由冲突。", self.base)
        self.office_overlap = overlap
        self.setIcon(tint(self.base, {"bad": "#d9542b", "good": "#1fa971"}.get(kind)))
        self.setToolTip("RouteBar · " + summary)
        new = [v for k, v in alerts.items() if self.alerts.get(k) != v]
        if new:
            _, name, status = new[0]
            self.showMessage("RouteBar · " + name, status + "。点击查看我的应用。", self.base)
        self.alerts = alerts

    def fill(self):
        menu, window, data = self.menu, self.window, self.window.data
        menu.clear()
        menu.addAction("我的应用…").triggered.connect(lambda: self.open(0))
        menu.addSeparator()
        if data:
            lanes = {r["port"]: r for r in data["routes"]}
            for app in data["apps"]:
                lane = lanes.get(app["port"])
                if app.get("codexCLI"):
                    from . import guard_ui
                    item = menu.addAction("复制 Codex CLI 启动命令")
                    item.setEnabled(guard_ui.can_launch(app) and not window.busy)
                    item.triggered.connect(lambda _=False, a=app: guard_ui.copy_command(window, a))
                    continue
                item = menu.addAction(f"打开 {app['name']} · {lane['name'] if lane else '无线路'}".replace("&", "&&"))
                item.setEnabled(bool(lane and lane["online"]) and not app["running"] and not window.busy
                                and app.get("guard", {}).get("state") != "issue"
                                and (not app.get("strict") or app.get("guard", {}).get("state") == "on"))
                item.triggered.connect(lambda _=False, a=app: window.run(
                    "正在核验并打开应用…", "launch", id=a["id"], expectedPort=a["port"], verify=True,
                    strict=a.get("strict", False)))
            if data["apps"]:
                menu.addSeparator()
            state = data["globalProxy"]
            item = QAction("全局代理", menu, checkable=True, checked=state["owned"])
            usable = [r["port"] for r in data["routes"] if r["online"]]
            port = state["port"] if state["port"] in usable else usable[0] if usable else 0
            item.setEnabled(not window.busy and (state["owned"] or bool(port) and not state["note"]))
            item.triggered.connect(lambda on: window.run("正在设置全局代理…", "global", enabled=on, port=port))
            menu.addAction(item)
        menu.addSeparator()
        menu.addAction("退出并停止线路").triggered.connect(self.leave)

    def leave(self):
        running = [a["name"] for a in (self.window.data or {}).get("apps", []) if a["running"]]
        text = "所有线路会停止，系统代理会恢复原设置。"
        if (self.window.data or {}).get("force", {}).get("locked"):
            text += "\n强制分流停止后，应用可能直接联网。建议先完全退出已绑定应用。"
        if running:
            text += "\n仍在运行的应用包括 " + "、".join(running)
        if not self.window.confirm("退出 RouteBar", text, "退出并停止"):
            return

        def finish(value, error):
            if error:
                self.window.timer.start()
                self.window.notice(error, True)
                self.open()
            else:
                self.hide()
                QApplication.quit()
        self.window.timer.stop()
        if hasattr(self.window, "_node_metrics"):
            self.window._node_metrics.stop()
        self.window.background(lambda: service.perform("shutdown"), finish)


def main(show=True, *, quiet=False, review=None):
    app = QApplication(sys.argv[:1])
    app.setApplicationName("RouteBar")
    app.setQuitOnLastWindowClosed(False)
    app.setStyle("Fusion")
    compat.prepare()
    channel = f"RouteBar-{compat.win32.user_sid()}-{compat.DATA.name}"
    probe = QLocalSocket()
    probe.connectToServer(channel)
    if probe.waitForConnected(300):
        probe.write(b"quiet" if quiet else b"show")
        probe.waitForBytesWritten(500)
        return 0
    server = QLocalServer()
    server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
    server.listen(channel)

    def theme(*_):
        dark = app.styleHints().colorScheme() == Qt.ColorScheme.Dark
        app.setStyleSheet(stylesheet(DARK if dark else LIGHT))
    app.styleHints().colorSchemeChanged.connect(theme)
    theme()
    icon = QIcon(str(icon_path()))
    app.setWindowIcon(icon)
    window = Window(icon)
    app.styleHints().colorSchemeChanged.connect(lambda *_: window.set_nav_icons())
    tray = Tray(window, icon)
    tray.show()
    def connected():
        peer = server.nextPendingConnection()
        def receive():
            if peer.bytesAvailable() < 4:
                return
            command = peer.read(4)
            if bytes(command) == b"show":
                tray.open()
            peer.disconnectFromServer()
        QTimer.singleShot(2000, peer, peer.disconnectFromServer)
        peer.readyRead.connect(receive)
        peer.disconnected.connect(peer.deleteLater)
        if peer.bytesAvailable():
            receive()
    server.newConnection.connect(connected)

    def ending(*_):
        try:
            if globalgate.owned():
                globalgate.disable()
        except Exception:
            pass  # the sign-in recovery entry remains as a second chance
    app.commitDataRequest.connect(ending, Qt.ConnectionType.DirectConnection)
    if review:
        # Only a fresh desktop launch may request a review. Never forward
        # protection commands over the single-instance channel.
        def first_snapshot():
            from . import guard_ui
            window.on_change = tray.update
            tray.update()
            guard_ui.review_setup(window, review)
        window.on_change = first_snapshot
    window.refresh()
    if show or not QSystemTrayIcon.isSystemTrayAvailable():
        window.show()
    return app.exec()
