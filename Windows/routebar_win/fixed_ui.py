"""Import and reuse a fixed proxy without displaying saved credentials."""
from PySide6.QtCore import QSignalBlocker
from PySide6.QtWidgets import QApplication, QLineEdit, QPushButton, QVBoxLayout, QWidget

from . import fixed_exits
from .empty_state import empty_state
from .widgets import ChoiceBox, Dialog, ElidedLabel, button, card, column, label, row


def _field(name, placeholder, *, secret=False):
    field = QLineEdit(placeholderText=placeholder)
    field.setAccessibleName(name)
    if secret:
        field.setEchoMode(QLineEdit.EchoMode.Password)
    return field


def _detail(item):
    state = "已锁定" if item["verified"] else "待核验"
    return f"{item['kind']}  ·  {item['address']}  ·  {state}"


class FixedExitEditor(QWidget):
    """Share the same inputs between the local library and the lane wizard."""

    def __init__(self, parent=None, *, allow_saved=True):
        super().__init__(parent)
        self._pending = None
        self._error = ""
        self.source = ChoiceBox()
        self.source.setAccessibleName("固定出口来源")
        self.source.setSizeAdjustPolicy(ChoiceBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.source.addItem("添加新的固定 IP", None)
        self._titles = {}
        if allow_saved:
            try:
                for item in fixed_exits.choices():
                    prefix = "已有线路 · " if item.get("lane") else ""
                    self.source.addItem(prefix + item["title"] + "   ·   " + _detail(item), item["id"])
                    self._titles[item["id"]] = item["title"]
            except ValueError as exc:
                self._error = str(exc)
        self.source.setVisible(self.source.count() > 1)
        self.inputs = QWidget()
        form = QVBoxLayout(self.inputs)
        form.setContentsMargins(0, 0, 0, 0)
        form.setSpacing(8)
        self.raw = _field("代理信息", "粘贴代理链接或 地址:端口:用户名:密码", secret=True)
        self.raw.setClearButtonEnabled(True)
        self.paste = button("粘贴", self._paste)
        self.manual_title = label("手动填写", "name", False)
        self.manual = QPushButton("手动填写", checkable=True)
        self.manual.setAutoDefault(False)
        self.manual.toggled.connect(self._mode)
        entry = row(self.raw, self.paste, self.manual_title, self.manual)
        entry.setStretch(0, 1)
        entry.setStretch(2, 1)
        form.addLayout(entry)

        self.host = _field("出口服务器", "服务器 IP 或域名")
        self.port = _field("出口端口", "端口")
        self.port.setMaximumWidth(110)
        self.user = _field("代理用户名", "用户名（可选）", secret=True)
        self.password = _field("代理密码", "密码（可选）", secret=True)
        form.addLayout(row(self.host, self.port))
        form.addLayout(row(self.user, self.password))
        self.kind = ChoiceBox()
        self.kind.setAccessibleName("出口协议")
        self.kind.addItem("选择协议", "")
        for protocol in ("SOCKS5", "HTTP"):
            self.kind.addItem(protocol, protocol.lower())
        self.ip = _field("预期公网 IP", "预期公网 IP（可选）")
        self.name = _field("出口名称", "名称（可选）")
        form.addLayout(row(self.kind, self.ip, self.name))

        self.hint = label("", "meta")
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(8)
        box.addWidget(self.source)
        box.addWidget(self.inputs)
        box.addWidget(self.hint)
        self.source.currentIndexChanged.connect(self._source)
        self.raw.textChanged.connect(self._detect)
        self.kind.currentIndexChanged.connect(self._preview)
        for field in (self.host, self.port, self.user, self.password, self.ip):
            field.textChanged.connect(self._preview)
        self._mode(False)
        if self._error:
            self.inputs.setEnabled(False)

    def select_exit(self, exit_id):
        if exit_id not in self._titles:
            raise ValueError(self._error or "这个固定出口已移除，请重新选择。")
        self.source.setCurrentIndex(self.source.findData(exit_id))

    def _source(self):
        self.inputs.setVisible(not self.source.currentData())
        self._preview()

    def _paste(self):
        # Explicit click only. Never read clipboard contents on window open.
        text = QApplication.clipboard().text()
        self.raw.setText(text if len(text) <= 4096 else "")
        if len(text) > 4096:
            self.hint.setText("请只粘贴一条代理信息。")

    def _detect(self):
        scheme, sep, _ = self.raw.text().strip().partition("://")
        automatic = bool(sep and scheme.lower() in ("socks5", "http"))
        with QSignalBlocker(self.kind):
            if automatic:
                self.kind.setCurrentIndex(self.kind.findData(scheme.lower()))
            elif not self.kind.isEnabled():
                self.kind.setCurrentIndex(0)
            self.kind.setEnabled(not automatic)
        self._preview()

    def _mode(self, manual):
        # Each mode owns its inputs. No invisible credentials are sent when
        # switching between a pasted proxy and the manual form.
        self.manual_title.setVisible(manual)
        self.manual.setText("改用粘贴" if manual else "手动填写")
        self.raw.setVisible(not manual)
        self.paste.setVisible(not manual)
        for field in (self.host, self.port, self.user, self.password):
            field.setVisible(manual)
        if manual:
            self.kind.setEnabled(True)
            self._preview()
        else:
            self._detect()

    def _input(self):
        kind = self.kind.currentData()
        if not self.manual.isChecked():
            return fixed_exits.parse(self.raw.text(), kind, self.ip.text())
        port = self.port.text().strip()
        if not kind:
            raise ValueError("请选择 SOCKS5 或 HTTP。")
        if not (port.isascii() and port.isdecimal() and len(port) <= 5):
            raise ValueError("请填写 1 至 65535 之间的出口端口。")
        return fixed_exits.validate(dict(kind=kind, host=self.host.text().strip(), port=int(port),
                                         user=self.user.text(), password=self.password.text(), ip=self.ip.text()))

    def _preview(self):
        if self._error:
            self.hint.setText(self._error)
        elif self.source.currentData():
            self.hint.setText("将复用加密保存的代理信息，创建线路时再次核验出口。")
        elif not (self.host.text() if self.manual.isChecked() else self.raw.text()):
            self.hint.setText("支持 HTTP 和 SOCKS5。预期公网 IP 留空可在创建线路时核验。")
        else:
            try:
                spec = self._input()
            except ValueError as exc:
                self.hint.setText(str(exc))
            else:
                self.hint.setText(f"{spec['kind'].upper()}  ·  {fixed_exits.masked(spec)}  ·  待核验")

    def title(self):
        key = self.source.currentData()
        return self._titles[key] if key else fixed_exits.check_title(self.name.text())

    def spec(self):
        if self._error:
            raise ValueError(self._error)
        key = self.source.currentData()
        spec = fixed_exits.get(key) if key else fixed_exits.reuse_pin(self._input())
        # Keep the exact inputs that the wizard is about to verify. Never pin
        # the returned IP to fields edited while a background probe was busy.
        self._pending = (dict(spec), self.title(), key)
        return spec

    def remember(self, ip):
        if not self._pending or not ip:
            raise ValueError("请先核验出口公网 IP。")
        spec, title, key = self._pending
        return fixed_exits.save(spec, title, verified_ip=ip, key=key)


class _AddExit(Dialog):
    def __init__(self, window):
        super().__init__(window, "添加固定 IP", "", "加密保存")
        self.resize(580, 290)
        self.editor = FixedExitEditor(self, allow_saved=False)
        self.form.addRow(label("添加固定 IP", "title"))
        self.form.addRow(label("代理信息仅在本机保存，使用当前 Windows 账户加密。", "dim"))
        self.form.addRow(self.editor)
        self.editor.raw.setFocus()

    def submit(self):
        try:
            fixed_exits.save(self.editor.spec(), self.editor.title())
        except ValueError as exc:
            self.message.setText(str(exc))
            return
        self.accept()


def show_library(window, layout):
    def add():
        if not window.busy and _AddExit(window).exec():
            window.render()

    def remove(item):
        if window.busy or not window.confirm("移除固定 IP", f"仅从固定 IP 库中移除「{item['title']}」？"
                                              "已创建的线路会继续使用各自保存的代理信息。", "移除"):
            return
        try:
            fixed_exits.remove(item["id"])
        except ValueError as exc:
            window.notice(str(exc), True)
        window.render()

    try:
        items = fixed_exits.catalog()
    except ValueError as exc:
        window.head(layout, "固定 IP", str(exc))
        return
    action = button("＋ 添加固定 IP", add, True, not window.busy)
    note = "将固定出口与不同中转节点组合，创建独立线路。"
    if not items:
        window.head(layout, "固定 IP", note)
        layout.addWidget(empty_state("global-line", "添加你的固定出口",
                                     "粘贴服务商提供的代理信息，或在创建线路时复用已有线路的出口。", action,
                                     "保存在本机，使用当前 Windows 账户加密。"))
        return
    window.head(layout, "固定 IP", note, action)
    for item in items:
        create = button("创建线路…", lambda key=item["id"]: window.new_chain(exit_id=key),
                        enabled=not window.busy)
        delete = button("移除", lambda x=item: remove(x), enabled=not window.busy)
        layout.addWidget(card(row(column(ElidedLabel(item["title"], "name"),
                                         label(_detail(item), "meta")), create, delete)))
