"""Application-card actions with explicit consent, inline failures and safe retries."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QComboBox, QPlainTextEdit

from . import app_switch, service
from .widgets import ChoiceBox, Dialog, button, card, label, row


def _open(window, app, removing, route=None):
    if window.busy or not window.data:
        return
    if window.data.get("force", {}).get("locked"):
        window.notice("请先在「设置 → 高级分流」关闭强制分流。", True)
        return
    try:
        rules = app_switch.review(app)
    except service.ERRORS as exc:
        window.notice(str(exc), True)
        return
    ActionDialog(window, app, rules, removing, route).exec()


def change(window, app, route=None):
    _open(window, app, False, route)


def release(window, app):
    _open(window, app, True)


class ActionDialog(Dialog):
    def __init__(self, window, app, rules, removing, route=None):
        self.target, self.rules, self.removing = app, rules, removing
        self.released = False
        title = "解除应用代理" if removing else "更换线路"
        super().__init__(window, title, "", title)
        self.setMinimumWidth(540)
        self.box.insertWidget(0, label(title, "title"))
        routes = window.data["routes"]
        old = next((r for r in routes if r["port"] == app["port"]), {})
        current = old.get("name", "原线路不可用")
        self.form.addRow(card(label(app["name"], "appName"),
                              label("当前线路  " + current, "meta")))
        if removing:
            self._release_options(window.data)
        else:
            self._route_options(routes, route)
        if app.get("running"):
            self.form.addRow(label("请先保存工作，正常退出应用及后台进程后继续。RouteBar 不会强制关闭应用。", "dim"))
        self.ok.setAutoDefault(False)
        self.cancel.setDefault(True)
        self.cancel.setFocus()

    def _release_options(self, data):
        rules = self.rules
        if rules.marker_digest:
            if rules.exclusive:
                text = "解除当前账户的独占保护。"
                if rules.chrome:
                    text += "同时移除 RouteBar 为此账户所有 Chrome 个人资料设置的固定代理。"
            else:
                text = "解除以下程序在所有 Windows 账户中的 RouteBar 防直连规则。"
            self.rule_note = label(text + " 如有系统提示，请确认管理员授权。")
            self.form.addRow(self.rule_note)
            paths = QPlainTextEdit("\n".join([self.target["path"], *rules.helpers]))
            paths.setReadOnly(True)
            paths.setAccessibleName("将解除保护的主程序和辅助程序")
            paths.setFixedHeight(94)
            self.paths = paths
            self.form.addRow(paths)
        text = "应用将沿用系统网络，网站可能看到你的真实 IP。"
        if data.get("globalProxy", {}).get("owned"):
            text += "全局代理设置保留，仍可能影响此应用。"
        self.form.addRow(label(text, "bad"))
        self.keep = QCheckBox("保留原线路，方便下次使用")
        self.keep.setChecked(True)
        self.form.addRow(self.keep)
        self.form.addRow(label("取消勾选将删除未被其他应用或全局代理使用的原线路。", "dim"))
        self.ok.setText("解除并恢复网络")

    def _route_options(self, routes, selected):
        self.choices = ChoiceBox()
        self.choices.setAccessibleName("新线路")
        self.choices.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.choices.setMinimumContentsLength(24)
        self.choices.setPlaceholderText("请先创建或选择另一条在线线路")
        self.add = button("＋ 新建线路…", self._new)
        self.form.addRow(row(self.choices, self.add))
        self.detail = label("", "meta")
        self.form.addRow(self.detail)
        if self.rules.exclusive:
            text = "先核验新出口，保留原独占入口和系统保护。独占线路不支持备用中转。"
        elif self.target.get("strict") and not self.rules.marker_digest:
            text = "更换线路后，仍需先在卡片启用防直连。"
        elif self.rules.marker_digest:
            text = "先核验新出口，原有防直连规则继续生效。"
        else:
            text = "先核验新出口。普通代理允许应用直连。"
        self.form.addRow(label(text, "dim"))
        self.launch = not self.target.get("codexCLI") and (not self.target.get("strict") or bool(self.rules.marker_digest))
        self.ok.setText("切换并打开" if self.launch else "更换线路")
        self.choices.currentIndexChanged.connect(self._select)
        for route in routes:
            if route["port"] != self.target["port"] and (not selected or route["port"] != selected["port"]):
                self._append(route)
        if selected:
            self._append(selected, select=True)
        self._select()

    def _append(self, route, select=False):
        if route["port"] == self.target["port"]:
            return
        reason = ""
        if self.rules.exclusive and route.get("relayCount", 0) > 1:
            reason = "含备用中转"
        elif not route.get("online", True):
            reason = "离线"
        caption = route["name"] + ("  ·  " + reason if reason else "")
        self.choices.addItem(caption, route)
        i = self.choices.count() - 1
        if reason:
            self.choices.model().item(i).setEnabled(False)
        elif select or self.choices.currentIndex() < 0:
            self.choices.setCurrentIndex(i)

    def _select(self):
        self.route = None
        self.ok.setEnabled(False)
        self.message.clear()
        self.detail.clear()
        raw = self.choices.currentData()
        if not raw or not self.choices.model().item(self.choices.currentIndex()).isEnabled():
            return
        try:
            route = app_switch.preview(raw)
        except service.ERRORS as exc:
            self.message.setText(str(exc))
            return
        if self.rules.exclusive and route.get("relayCount", 0) > 1:
            self.message.setText("独占线路不支持备用中转，请选择固定线路。")
            return
        self.route = route
        self.ok.setEnabled(True)
        self.detail.setText("  ·  ".join(x for x in (route.get("chain"), route.get("ip")) if x))

    def _new(self):
        route = self.window_.new_chain()
        if route:
            self._append(route, select=True)

    def submit(self):
        if self.busy or not self.ok.isEnabled():
            return
        if self.released:
            notice = "正在打开原程序…"
            task = lambda: app_switch.reopen(self.target)
        elif self.removing:
            keep = self.keep.isChecked()
            notice = "正在解除代理，请留意 Windows 授权提示…"

            def task():
                try:
                    return app_switch.release(self.target, self.rules, keep=keep)
                except app_switch.CleanupPending as pending:
                    return pending
        else:
            route = self.route
            if not route:
                return
            notice = "正在核验新出口并切换线路…"
            task = lambda: app_switch.change(self.target, route, self.rules, launch=self.launch)
        self.busy = True
        self.setEnabled(False)
        self.message.setText(notice)
        self.window_.background(task, self._finish)

    def _finish(self, result, error):
        self.busy = False
        self.setEnabled(True)
        self.window_.refresh()
        if isinstance(result, app_switch.CleanupPending):
            self.rules = app_switch.Review()
            self.form.setRowVisible(self.rule_note, False)
            self.form.setRowVisible(self.paths, False)
            self.ok.setText("重试清理分流")
            self.message.setText(str(result))
            return
        if error:
            self.message.setText(error)
            if not self.ok.text().startswith("重试"):
                self.ok.setText("重试" + self.ok.text())
            return
        self.window_.notice(result)
        if self.removing and not self.released and self.target.get("path") and not self.target.get("codexCLI"):
            self.released = True
            for i in range(self.form.rowCount()):
                self.form.setRowVisible(i, False)
            self.form.addRow(label(result, "good"))
            self.form.addRow(label("现在可以通过原程序打开应用。应用可能直接联网，暴露真实 IP。", "dim"))
            self.message.clear()
            self.ok.setText("重新打开应用")
            self.cancel.setText("完成")
            self.cancel.setFocus(Qt.FocusReason.OtherFocusReason)
            self.adjustSize()
        else:
            self.accept()
