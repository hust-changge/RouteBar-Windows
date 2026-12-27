"""Interactive application protection. Only an explicit consent can edit firewall rules."""
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QTextOption
from PySide6.QtWidgets import (QApplication, QCheckBox, QDialog, QDialogButtonBox, QListWidget, QListWidgetItem,
                               QMessageBox, QPlainTextEdit, QVBoxLayout)

from . import chrome_policy, codex, exclusive, guard, service
from .widgets import button, label, row


def confirm_basic(window, app):
    box = QMessageBox(QMessageBox.Icon.Warning, "仅使用普通代理？", "", parent=window)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setText(f"「{app['name']}」\n{app.get('path') or app.get('aumid', '')}\n\n"
                "普通代理不会阻止直连。如果代理中断或应用忽略设置，网站可能看到你的真实 IP。")
    yes = box.addButton("接受风险，使用普通代理", QMessageBox.ButtonRole.AcceptRole)
    no = box.addButton("取消", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(no)
    box.setEscapeButton(no)
    box.exec()
    return box.clickedButton() is yes


class RuleDialog(QDialog):
    """Review the main executable and the complete set of optional helper paths."""
    def __init__(self, window, app, enable, helpers):
        super().__init__(window)
        self.setWindowTitle("启用防直连" if enable else "解除防直连")
        self.resize(620, 420)
        box = QVBoxLayout(self)
        box.setContentsMargins(22, 18, 22, 18)
        box.setSpacing(12)
        self.required = set(codex.required(Path(app["path"]), helpers)) if enable else set()
        self.all_modes = Path(app["path"]).name.lower() == "antigravity.exe"
        self.exclusive = QCheckBox("独占线路 · 仅允许连接专属代理入口")
        if self.all_modes:
            self.exclusive.setText("独占线路 · 仅允许专属代理与本机语言服务")
        self.exclusive.setChecked(bool(enable and app.get("strict")))
        self.exclusive.setEnabled(not app.get("codexCLI"))
        self.chrome_consent = None
        if enable:
            note = "核对将被限制的程序。规则在退出 RouteBar 和重启后保留，原图标启动可能无法联网。"
            action = "设置并请求授权"
        else:
            state = app.get("guard", {})
            if state.get("chromePolicy"):
                note = ("将解除独占保护并释放专属入口。固定代理涉及当前 Windows 用户的所有 Google Chrome 个人资料。"
                        "仅当策略值与 RouteBar 写入的值一致时才会移除。解除后程序可能直接联网。")
            else:
                note = ("将解除当前账户对以下程序的独占保护，并释放专属入口。"
                        if state.get("exclusive") else
                        "将移除以下程序的 RouteBar 出站阻止规则，影响所有账户。")
                note += "解除后程序可能直接联网。若规则已不存在，仅清除本机记录。"
            if app.get("strict"):
                note += " 仍保留严格模式，重新启用前无法从 RouteBar 启动。"
            action = "解除并请求授权"
        box.addWidget(label(note))
        if enable and app.get("strict"):
            box.addWidget(self.exclusive)
        self.explanation = label("", "dim")
        box.addWidget(self.explanation)
        if enable and app.get("strict") and chrome_policy.applies(app["path"]):
            self.chrome_consent = QCheckBox("我同意为当前 Windows 用户的所有 Google Chrome 设置固定代理")
            box.addWidget(self.chrome_consent)
            self.chrome_consent.toggled.connect(self.update_selection)
            self.exclusive.toggled.connect(self._toggle_chrome)
        box.addWidget(label("主程序", "name"))
        self.path = QPlainTextEdit(app["path"])
        self.path.setAccessibleName("主程序完整路径")
        self.path.setReadOnly(True)
        self.path.setWordWrapMode(QTextOption.WrapMode.WrapAnywhere)
        self.path.setFixedHeight(self.path.fontMetrics().lineSpacing() * 3 + 12)
        box.addWidget(self.path)
        self.files = QListWidget()
        self.files.setTextElideMode(Qt.TextElideMode.ElideNone)
        self.files.setAccessibleName("辅助程序完整路径")
        self.count = label("", "dim")
        if helpers:
            if enable and len(helpers) > guard.MAX_HELPERS:
                box.addLayout(row(self.count, None, button("清空勾选", self.clear_selection)))
            else:
                box.addWidget(self.count)
            for path in helpers:
                item = QListWidgetItem(f"{Path(path).name}    {path}")
                item.setData(Qt.ItemDataRole.UserRole, path)
                item.setToolTip(path)
                if enable:
                    item.setCheckState(Qt.CheckState.Checked if not self.required or path in self.required
                                       else Qt.CheckState.Unchecked)
                self.files.addItem(item)
            box.addWidget(self.files, 1)
        if enable:
            box.addWidget(label("未勾选程序、系统 DNS 和其他程序代发的请求不保证受控。卸载前请先解除保护。", "dim"))
        box.addWidget(label("更改系统过滤规则需要 Windows 管理员授权。", "dim"))
        buttons = QDialogButtonBox()
        self.agree = buttons.addButton(action, QDialogButtonBox.ButtonRole.AcceptRole)
        self.agree.setAutoDefault(False)
        self.cancel = buttons.addButton("取消", QDialogButtonBox.ButtonRole.RejectRole)
        self.cancel.setDefault(True)
        self.cancel.setFocus()
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        box.addWidget(buttons)
        if enable:
            self.files.itemChanged.connect(self.update_selection)
            self.exclusive.toggled.connect(self.update_selection)
            self.update_selection()
        elif helpers:
            self.count.setText(f"辅助程序 · {len(helpers)} 个")

    def selection(self):
        return [self.files.item(i).data(Qt.ItemDataRole.UserRole) for i in range(self.files.count())
                if self.files.item(i).checkState() == Qt.CheckState.Checked]

    def clear_selection(self):
        for i in range(self.files.count()):
            self.files.item(i).setCheckState(Qt.CheckState.Unchecked)

    def _toggle_chrome(self, exclusive):
        self.chrome_consent.setChecked(False)
        self.chrome_consent.setVisible(exclusive)

    def update_selection(self):
        chosen = self.selection()
        only = self.exclusive.isChecked()
        limit = exclusive.MAX_FILES if only else guard.MAX_HELPERS
        missing = (only or self.all_modes) and not self.required.issubset(chosen)
        chrome = only and self.chrome_consent is not None
        consented = not chrome or self.chrome_consent.isChecked()
        self.agree.setEnabled(len(chosen) <= limit and not missing and consented)
        note = ("仅限当前账户和固定链路，阻止其他本机代理和外网直连。未确认的子进程会暂停入口，部分功能可能不可用。"
                if only else "按程序阻止所有账户的外网及局域网直连，仍允许其他本机代理。")
        if chrome:
            note = ("单靠过滤规则无法阻止系统代发 DNS。固定代理影响所有个人资料，退出或重启后仍生效。请从 RouteBar 启动 Chrome。"
                    "未受保护的扩展助手会被单独拦截。Chrome 可能显示“由贵单位管理”。")
        elif only and self.all_modes:
            note = "仅主程序可额外连接本机认证端口，端口由已核验的语言服务独占。阻止其他本机代理和外网直连。"
        self.explanation.setText(note)
        self.count.setText("请同时勾选此应用必需的运行组件。" if missing else
                           f"辅助程序 · 已选 {len(chosen)}/{self.files.count()} 个，最多 {limit} 个。")


def _consent(window, app, enable, paths):
    dialog = RuleDialog(window, app, enable, paths)
    try:
        if not dialog.exec():
            return None
        if not enable:
            return dict(helpers=paths)
        if not dialog.agree.isEnabled():
            return None
        only = dialog.exclusive.isChecked()
        consent = dict(helpers=dialog.selection(), reviewed=paths, exclusive_mode=only)
        if only and dialog.chrome_consent is not None:
            if not dialog.chrome_consent.isChecked():
                return None
            consent["chrome_consent"] = True
        return consent
    finally:
        dialog.deleteLater()


def review_setup(window, key):
    """Show the regular enable dialog only for a pending strict desktop binding."""
    data = window.data or {}
    matches = [a for a in data.get("apps", []) if a["id"] == key]
    if len(matches) == 1 and not data.get("issue"):
        app = matches[0]
        state = app.get("guard", {})
        if (app.get("strict") and not app.get("running") and not app.get("codexCLI")
                and state.get("state") == "off" and state.get("managed") is False
                and not data.get("force", {}).get("locked") and not window.busy):
            manage(window, app)
            return
    window.notice("请在「我的应用」中检查绑定和保护状态。", True)


def manage(window, app, *, launch=False):
    if window.busy:
        return
    state = app.get("guard", {})
    if not state or not (app.get("path") or app.get("aumid")):
        window.notice("请先刷新应用状态。", True)
        return
    if state["state"] == "unsupported":
        window.notice(state["message"], True)
        return
    if app.get("running") or window.data.get("force", {}).get("locked"):
        window.notice("请完全退出此应用，并关闭强制分流后再操作。", True)
        return
    enable = not state["managed"]
    if launch and (not enable or not app.get("strict")):
        window.notice("防直连状态已改变，未启动。请在应用卡片中检查。", True)
        return
    try:
        paths = guard.candidates(app) if enable else guard.recorded_helpers(app)
    except service.ERRORS as exc:
        window.notice(str(exc), True)
        return
    consent = _consent(window, app, enable, paths)
    if not consent:
        if enable and app.get("strict"):
            window.notice("已保存严格保护绑定。尚未启用防直连，已暂停启动。", True)
        return
    window.busy = True
    window.notice("正在检查防火墙规则，请留意 Windows 授权提示…")
    window.render()

    def change():
        message = guard.change(app, enable, **consent)
        if launch and app.get("codexCLI"):
            return "已设置独占线路，请在应用卡片复制终端命令。"
        if launch:
            return service.perform("launch", id=app["id"], expectedPort=app["port"], strict=True, verify=True)
        return message

    def finish(value, error):
        window.busy = False
        if error and launch:
            error = "已保存严格保护绑定，未完成启动。" + error
        window.notice(error or value, bool(error))
        window.refresh()

    window.background(change, finish)


def switch_mode(window, app):
    strict = not app.get("strict", False)
    managed = app.get("guard", {}).get("managed", False)
    if not strict and (managed or not confirm_basic(window, app)):
        return

    def setup(_):
        if strict and not managed:
            manage(window, dict(app, strict=True))

    window.run("正在更新保护模式…", "protection", then=setup, id=app["id"],
               expectedPort=app["port"], strict=strict)


def add_mode(menu, window, app, locked):
    if app.get("codexCLI") and app.get("strict"):
        return
    managed = app.get("guard", {}).get("managed")
    if app.get("strict") or managed:
        must_remove = app.get("strict") and managed
        text = ("改用普通代理（请先解除防直连）" if must_remove else
                "改用普通代理…" if app.get("strict") else "改用严格保护")
        mode = menu.addAction(text)
        mode.setEnabled(not must_remove and not locked and not app["running"])
        mode.triggered.connect(lambda: switch_mode(window, app))


def repair_service(window, app):
    if window.busy or app.get("running"):
        return
    box = QMessageBox(QMessageBox.Icon.Information, "修复本机连接", "", parent=window)
    box.setText("Antigravity 启动时需要连接自己的语言服务。只为主程序增加一个本机认证端口，"
                "保留对其他代理和公网直连的限制。修复需 Windows 管理员授权。")
    repair = box.addButton("授权修复并打开", QMessageBox.ButtonRole.AcceptRole)
    remove = box.addButton("查看或解除保护…", QMessageBox.ButtonRole.ActionRole)
    box.addButton("取消", QMessageBox.ButtonRole.RejectRole)
    box.exec()
    if box.clickedButton() is remove:
        return manage(window, app)
    if box.clickedButton() is not repair:
        return
    window.busy = True
    window.notice("正在修复本机连接，请留意 Windows 授权提示…")
    window.render()

    def change():
        service.perform("repair-antigravity", id=app["id"], expectedPort=app["port"])
        return service.perform("launch", id=app["id"], expectedPort=app["port"], strict=True, verify=True)

    def finish(value, error):
        window.busy = False
        window.notice(error or value, bool(error))
        window.refresh()

    window.background(change, finish)


def rule_button(window, app, locked):
    state = app.get("guard", {})
    key = state.get("state")
    caption = {"on": "防直连 · 已设规则", "issue": "检查防直连", "unsupported": "不支持防直连"}
    if key == "off" and not app.get("strict"):
        action = switch_mode
        text = "启用严格保护…"
    else:
        action = manage
        text = caption.get(key, "仅启用防直连…")
    if key == "on" and state.get("exclusive"):
        text = "独占线路 · 已启用"
    if state.get("serviceUpgrade"):
        action, text = repair_service, "修复本机连接…"
    control = button(text, lambda: action(window, app),
                     enabled=bool(state) and not window.busy and not locked and
                     not app.get("running") and key != "unsupported")
    tip = state.get("message", "请刷新后检查防直连状态。")
    if state.get("managed"):
        tip += " 点击可查看并解除原有规则。"
    control.setToolTip(tip)
    return control


def can_launch(app):
    state = app.get("guard", {}).get("state")
    return state != "issue" and (not app.get("strict") or state == "on")


def copy_command(window, app):
    import re
    from . import agent
    binary = Path(agent.command()[0]).with_name("RouteBarCLI.exe")
    if not re.fullmatch("[a-f0-9]{16}", app["id"]) or not binary.is_file():
        window.notice("请使用包含 RouteBarCLI.exe 的便携包。", True)
        return
    quoted = str(binary).replace("'", "''")
    QApplication.clipboard().setText(f"& '{quoted}' codex {app['id']}")
    window.notice("已复制启动命令，请在工作目录的 PowerShell 中运行。")


def details(app):
    state = app.get("guard", {})
    helpers = state.get("helpers", [])
    uncovered = state.get("uncovered", [])
    mode = "严格保护" if app.get("strict") else "普通代理"
    dns = {"applied": "已检测到 DNS 参数", "missing": "DNS 或代理参数异常",
           "unknown": "DNS 参数未确认", "unsupported": "不支持 DNS 参数",
           "tun": "TUN 下未核对 DNS 参数"}.get(app.get("dnsState"))
    if not dns:
        dns = "启动时指定 DNS 参数" if app.get("forced") else "不支持 DNS 参数"
    parts = ["独占线路" if state.get("exclusive") else mode]
    if state.get("instances"):
        parts.append(f"监控 {state['instances']} 个进程")
    if state.get("managed"):
        parts.append(f"辅助程序 {len(helpers)} 个")
    if uncovered:
        parts.append(f"{len(uncovered)} 个未覆盖")
    parts.append("仅通过终端启动" if app.get("codexCLI") else dns)
    if state.get("chromePolicy") and state.get("blocked"):
        label_text = {"chatgpt": "ChatGPT 本机助手", "native": "扩展助手"}.get(state.get("blockedSource"))
        parts.append(f"已拦截{label_text}" if label_text else f"已拦截 {state['blocked']} 次启动")
    hint = label("  ·  ".join(parts), "bad" if uncovered or app.get("dnsState") == "missing" else "meta")
    lines = [state.get("message", "")]
    if helpers:
        lines.append("辅助程序\n" + "\n".join(helpers))
    if uncovered:
        lines.append("未覆盖，可能直连\n" + "\n".join(uncovered))
    hint.setToolTip("\n\n".join(lines))
    return hint
