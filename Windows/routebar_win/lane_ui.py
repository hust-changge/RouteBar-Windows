"""Lanes page and dialog."""
from collections import Counter
import re

from PySide6.QtCore import QSignalBlocker, Qt, QTimer
from PySide6.QtWidgets import (QApplication, QCheckBox, QFormLayout, QLineEdit, QScrollArea, QSpinBox,
                               QStyledItemDelegate, QWidget)

from . import node_metrics
from .empty_state import empty_state
from .symbols import Symbol
from .relay_picker import RelayPicker
from .route_picker import RoutePicker
from .node_picker import source_titles
from .widgets import ChoiceBox, Dialog, ElidedLabel, button, card, column, label, row, ago


def _choices(feeds):
    ids = Counter(node["id"] for feed in feeds for node in feed["nodes"])
    for source, feed in zip(source_titles(feeds), feeds):
        for node in feed["nodes"]:
            key = node["id"]
            if isinstance(key, str) and key and ids[key] == 1:
                yield source, node


def _exit(node):
    return node.get("insecure") is False


def _backup(node):
    return _exit(node) and node.get("relayEligible") is True


def _adapters(data):
    adapters = data.get("adapters", [])
    ids = Counter(a["id"] for a in adapters)
    for adapter in adapters:
        key = adapter["id"]
        reason = "" if adapter["available"] is True else adapter["reason"] or "不可用"
        if not isinstance(key, str) or not re.fullmatch(r"nic_[0-9a-f]{16}", key) or ids[key] != 1:
            reason = "网卡标识无效或重复"
        yield key, adapter["name"], reason


class LaneDialog(Dialog):
    def __init__(self, window, *, initial_node=None):
        super().__init__(window, "新增出口线路", "只有核验到出口 IP 后才会保存线路。核验不通过时线路会拒绝连接，不会改走直连。",
                         "核验并创建")
        # A wizard may have just refreshed its feeds while the main window
        # (later assigned to window_ for background work) still has old data.
        self.catalog = window
        data = window.data
        area = self.screen().availableGeometry()
        self.metrics = node_metrics.for_window(window)
        self.metrics.sync(data["feeds"])
        nodes = list(_choices(data["feeds"]))
        self.form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        self.name = QLineEdit(maxLength=24, placeholderText="例如：美国家宽")
        self.form.addRow("线路名称", self.name)
        self.listen = QLineEdit(placeholderText="留空自动分配，或输入 17900–18898 的偶数")
        self.form.addRow("本机 HTTP 入口", self.listen)
        self.form.addRow(label("仅监听 127.0.0.1，下一端口用于核验。17952、17954 已保留。", "dim"))
        self.relay_header = QWidget()
        self.relay = ChoiceBox()
        self.relay.setAccessibleName("中转方式")
        if nodes:
            self.relay.addItem("已导入节点", "node")
        self.relay.addItem("不使用中转", "none")
        self.relay.addItem("自定义 SOCKS5", "socks5")
        self.relay.addItem("自定义 HTTP", "http")
        self.backup_toggle = QCheckBox("启用备用中转")
        self.relay_header.setLayout(row(label("中转 · 可选", "name"), self.relay, None, self.backup_toggle))
        self.form.addRow(self.relay_header)
        self.relay_node = RelayPicker(self.metrics, nodes, 2 if area.height() >= 860 else 1)
        self.form.addRow(self.relay_node)
        self.backup = [self.nodes(nodes, _backup, "不设置") for _ in range(2)]
        self.form.addRow("备用中转 1", self.backup[0])
        self.form.addRow("备用中转 2", self.backup[1])
        self.rhost, self.rport = QLineEdit(placeholderText="中转服务器"), self.ports()
        self.ruser, self.rpassword = QLineEdit(placeholderText="可选"), self.secret()
        for title, item in (("中转服务器", self.rhost), ("中转端口", self.rport),
                            ("中转用户名", self.ruser), ("中转密码", self.rpassword)):
            self.form.addRow(title, item)
        self.form.addRow(label("最终出口", "name"))
        self.mode = ChoiceBox()
        self.mode.addItem("从订阅选择出口节点", "node")
        self.mode.addItem("手动填写固定 IP 代理", "manual")
        self.reusable = [r for r in data["routes"] if not r.get("physicalExit") and not r["nodeExit"]]
        if self.reusable:
            self.mode.addItem("复用已有的固定出口", "reuse")
        self.mode.addItem("本机物理网卡", "physical")
        self.form.addRow("出口来源", self.mode)
        self.adapter = ChoiceBox()
        self.adapter.setItemDelegate(QStyledItemDelegate(self.adapter))
        self.adapter.setMinimumContentsLength(12)
        self.adapter.setSizeAdjustPolicy(ChoiceBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.form.addRow("物理网卡", self.adapter)
        self.adapter_info = label("", "dim")
        self.form.addRow(self.adapter_info)
        self.adapter_timer = QTimer(self, interval=1200)
        self.adapter_timer.timeout.connect(self.sync_adapters)
        self.adapter_timer.start()

        self.exit_node = self.nodes(nodes, _exit)
        self.form.addRow("出口节点", self.exit_node)
        self.saved = RoutePicker(self.metrics, "搜索线路名称或本机端口")
        for route in self.reusable:
            self.saved.add_choice(f"{route['name']} · 本机 {route['port']}", route["port"])
        self.form.addRow("已有出口", self.saved)
        self.kind = self.kinds()
        self.host, self.port = QLineEdit(placeholderText="服务器 IP 或域名"), self.ports()
        self.user, self.password = QLineEdit(placeholderText="可选"), self.secret()
        self.ip = QLineEdit(placeholderText="服务商提供的公网 IP，可能与服务器地址不同")
        for title, item in (("出口协议", self.kind), ("出口服务器", self.host), ("出口端口", self.port),
                            ("用户名", self.user), ("密码", self.password), ("预期公网 IP", self.ip)):
            self.form.addRow(title, item)

        self.mode.currentIndexChanged.connect(self.update_rows)
        self.mode.currentIndexChanged.connect(self.message.clear)
        self.adapter.currentIndexChanged.connect(self.message.clear)
        self.relay.currentIndexChanged.connect(self.update_rows)
        self.relay_node.selectionChanged.connect(self.relay_changed)
        self.backup_toggle.toggled.connect(self.update_rows)
        self.preview = label("", "dim")
        self.box.removeItem(self.form)
        fields = QWidget()
        fields.setLayout(self.form)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(fields)
        fields.setAutoFillBackground(False)
        scroll.viewport().setAutoFillBackground(False)
        self.box.insertWidget(1, scroll, 1)
        self.box.insertWidget(2, self.preview)
        self.setMinimumWidth(min(480, area.width() - 40))
        self.resize(min(852 if nodes else 600, area.width() - 40), self.height())
        self.listen.textChanged.connect(self.update_preview)
        for box in (self.exit_node, self.saved, self.kind, self.adapter, *self.backup):
            box.currentIndexChanged.connect(self.update_preview)
        for box in (self.port, self.rport):
            box.valueChanged.connect(self.update_preview)
        if initial_node is not None:
            index = self.exit_node.findData(initial_node) if isinstance(initial_node, str) and initial_node else -1
            self.exit_node.setCurrentIndex(index)
            if index < 0:
                self.exit_node.setPlaceholderText("请重新选择出口节点")
                self.message.setText("预选节点已失效或未开启证书校验，请重新选择出口。")
                self.exit_node.currentIndexChanged.connect(self.message.clear)
        elif not self.exit_node.currentData():
            self.mode.setCurrentIndex(1)
        self.update_rows()

    def nodes(self, choices, allowed, empty=None):
        box = RoutePicker(self.metrics)
        if empty:
            box.add_choice(empty, None)
        for number, (source, node) in enumerate(choices, 1):
            if allowed(node):
                title = f"#{number} · {node['name']}"
                status = node["kind"].upper()
                if not _exit(node):
                    status += " · 未校验证书"
                box.add_choice(title, node["id"], source, status, "dim" if _exit(node) else "bad")
        if not box.count():
            box.add_choice("没有可用节点，请先导入订阅", None)
        return box

    @staticmethod
    def kinds():
        box = ChoiceBox()
        box.addItem("SOCKS5", "socks5")
        box.addItem("HTTP", "http")
        return box

    @staticmethod
    def ports():
        box = QSpinBox(minimum=1, maximum=65535, value=1080)
        box.setButtonSymbols(QSpinBox.ButtonSymbols.NoButtons)
        return box

    @staticmethod
    def secret():
        return QLineEdit(placeholderText="可选", echoMode=QLineEdit.EchoMode.Password)

    def load_adapters(self, *, select_first=True):
        # The app wizard attaches the main window (and its live snapshot) after construction.
        info = ["此线路通过所选物理网卡连接，仅支持 TCP/IPv4，使用系统 DNS。",
                "本机出口会锁定公网 IP，不会更改飞连或系统默认路由。"]
        first = -1
        self._adapter_rows = list(_adapters(self.window_.data))
        with QSignalBlocker(self.adapter):
            self.adapter.clear()
            for key, name, reason in self._adapter_rows:
                index = self.adapter.count()
                self.adapter.addItem(f"{name} · {reason}" if reason else name, key)
                if reason:
                    item = self.adapter.model().item(index)
                    item.setEnabled(False)
                    item.setForeground(self.adapter_info.palette().windowText())
                    # Keep the reason visible even if the popup clips a long adapter name.
                    short = self.adapter_info.fontMetrics().elidedText(name, Qt.TextElideMode.ElideMiddle, 180)
                    info.append(f"{short} · {reason}")
                elif first < 0:
                    first = index
            self.adapter.setPlaceholderText("请选择物理网卡" if first >= 0 else "没有可用的物理网卡")
            self.adapter.setCurrentIndex(first if select_first else -1)
        self.adapter_info.setText("\n".join(info))

    def sync_adapters(self):
        # Reuse the window's background snapshot. Never move a pending selection
        # onto a different NIC just because the old one disappeared.
        if (not self.isVisible() or self.busy or self.mode.currentData() != "physical"
                or self.adapter.view().isVisible() or not self.window_.data
                or list(_adapters(self.window_.data)) == self._adapter_rows):
            return
        original = self.selected_adapter()
        self.load_adapters(select_first=False)
        index = self.adapter.findData(original) if original else -1
        if index >= 0 and self.adapter.model().item(index).isEnabled():
            self.adapter.setCurrentIndex(index)
        else:
            self.message.setText("网卡状态已变化，请重新选择可用的物理网卡。")
        self.update_preview()

    def selected_adapter(self):
        index = self.adapter.currentIndex()
        if index >= 0 and self.adapter.model().item(index).isEnabled():
            return self.adapter.currentData()
        return None

    def relay_mode(self):
        mode = self.relay.currentData()
        # Showing the catalog does not authorize an extra hop. Keep a selected
        # ID even if a search hides it, and validate it again on submission.
        if mode == "node" and self.relay_node.currentData() is None:
            return "none"
        return mode

    def relay_changed(self):
        if not self.relay_node.currentData():
            self.backup_toggle.setChecked(False)
        self.backup_toggle.setVisible(bool(self.relay_node.currentData()) and self.backup[0].count() > 1)
        self.update_preview()

    def update_rows(self):
        mode = self.mode.currentData()
        physical = mode == "physical"
        self.form.setRowVisible(self.relay_header, not physical)
        for item in (self.relay, self.relay_node, *self.backup, self.rhost, self.rport, self.ruser, self.rpassword):
            item.setEnabled(not physical)
        if physical:
            with QSignalBlocker(self.relay):
                self.relay.setCurrentIndex(self.relay.findData("none"))
            for item in (self.rhost, self.ruser, self.rpassword):
                item.clear()
            self.rport.setValue(1080)
            self.load_adapters()
        relay = self.relay.currentData()
        if relay != "node":
            with QSignalBlocker(self.relay_node):
                self.relay_node.clear_selection()
        has_relay = relay == "node" and bool(self.relay_node.currentData())
        self.backup_toggle.setVisible(has_relay and self.backup[0].count() > 1)
        if not has_relay:
            with QSignalBlocker(self.backup_toggle):
                self.backup_toggle.setChecked(False)
        visible = {self.exit_node: mode == "node", self.saved: mode == "reuse",
                   self.adapter: physical, self.adapter_info: physical,
                   self.relay_node: relay == "node"}
        for item in (self.kind, self.host, self.port, self.user, self.password, self.ip):
            visible[item] = mode == "manual"
        for item in self.backup:
            visible[item] = self.backup_toggle.isChecked()
            if not visible[item]:
                item.setCurrentIndex(0)
        for item in (self.rhost, self.rport, self.ruser, self.rpassword):
            visible[item] = relay in ("http", "socks5")
        for item, shown in visible.items():
            self.form.setRowVisible(item, shown)
        self.update_preview()
        # Expand when extra proxy fields appear, keeping the user's chosen width.
        needed = 480 + 40 * (sum(visible.values()) - 1)
        if relay == "node":
            needed += self.relay_node.sizeHint().height() - 40
        self.resize(self.width(), min(needed, self.screen().availableGeometry().height() - 80))

    def update_preview(self):
        raw = self.listen.text().strip()
        entrance = raw if raw.isascii() and raw.isdecimal() and len(raw) <= 5 else ("待修正" if raw else "自动")
        relay = self.relay_mode()
        path = [f"HTTP 127.0.0.1:{entrance}"]
        if relay == "node":
            count = sum(bool(b.currentData()) for b in self.backup)
            number = f"#{self.relay_node.currentIndex() + 1}"
            path.append(f"中转节点 {number}" + (f"（备用 {count}）" if count else ""))
        elif relay != "none":
            path.append(f"{relay.upper()} 中转 :{self.rport.value()}")
        mode = self.mode.currentData()
        adapter = self.selected_adapter() if mode == "physical" else None
        self.relay_node.mark_exit(self.exit_node.currentData() if mode == "node" else None)
        duplicate = (relay == "node" and mode == "node"
                     and self.relay_node.currentData() == self.exit_node.currentData())
        self.ok.setEnabled((mode != "physical" or bool(adapter)) and not duplicate)
        if mode == "physical":
            name = self.adapter.currentText() if adapter else "待选"
            path.append("物理网卡 · " + self.preview.fontMetrics().elidedText(name, Qt.TextElideMode.ElideMiddle, 160))
        elif mode == "node":
            number = self.exit_node.currentText().split(" · ")[0] if self.exit_node.currentData() else "待选"
            path.append("出口节点 " + number)
        elif mode == "reuse":
            path.append(f"复用线路 {self.saved.currentData()} 的出口")
        else:
            path.append(f"{self.kind.currentText()} 出口 :{self.port.value()}")
        self.preview.setText("中转和出口相同，请更换其中一个节点。" if duplicate else " → ".join(path))

    def request(self):
        spec = dict(name=self.name.text().strip())
        raw = self.listen.text().strip()
        if raw:
            if not (len(raw) == 5 and raw.isascii() and raw.isdecimal()):
                self.message.setText("请输入五位本机入口端口，或留空自动分配。")
                return None
            spec["listenPort"] = int(raw)
            if spec["listenPort"] not in range(17900, 18900, 2) or spec["listenPort"] in (17952, 17954):
                self.message.setText("请选择 17900 至 18898 的偶数端口，避开保留端口 17952、17954。")
                return None
        mode, relay = self.mode.currentData(), self.relay_mode()
        if mode == "physical":
            key = self.selected_adapter()
            if not key or not any(k == key and not reason for k, _, reason in _adapters(self.window_.data)):
                self.load_adapters(select_first=False)
                self.update_preview()
                self.message.setText("所选物理网卡不可用或已变更，请重新选择。")
                return None
            spec["adapterID"] = key
            return "create", dict(spec=spec)
        current = {n["id"]: n for _, n in _choices(self.catalog.data["feeds"])}
        if mode == "node":
            if not _exit(current.get(self.exit_node.currentData(), {})):
                self.message.setText("请重新选择启用证书校验的出口节点，或先导入订阅。")
                return None
            spec["exitNodeID"] = self.exit_node.currentData()
            if relay == "none":
                return "create", dict(spec=spec)
        elif mode == "reuse":
            spec["exitPort"] = self.saved.currentData()
            if any(r.get("physicalExit") and r["port"] == spec["exitPort"] for r in self.window_.data["routes"]):
                self.message.setText("该线路已改为物理网卡出口，无法复用。")
                return None
        else:
            spec.update(kind=self.kind.currentData(), host=self.host.text().strip(), port=self.port.value(),
                        user=self.user.text(), password=self.password.text(), ip=self.ip.text().strip())
        spec["relay"] = relay
        if relay == "node":
            if self.relay_node.currentData() not in current:
                self.message.setText("请选择中转节点。")
                return None
            spec["nodeID"] = self.relay_node.currentData()
            spec["backupNodeIDs"] = [b.currentData() for b in self.backup if b.currentData()]
            if not all(_backup(current.get(key, {})) for key in spec["backupNodeIDs"]):
                self.message.setText("备用节点已不可用，请重新选择。")
                return None
            ids = [spec["nodeID"], *spec["backupNodeIDs"]]
            if len(ids) != len(set(ids)) or spec.get("exitNodeID") in ids:
                self.message.setText("请为中转、备用中转和出口选择不同的节点。")
                return None
        elif relay != "none":
            spec.update(relayHost=self.rhost.text().strip(), relayPort=self.rport.value(),
                        relayUser=self.ruser.text(), relayPassword=self.rpassword.text())
        return "create", dict(spec=spec)


class LanesPage:
    def lanes_page(self, layout):
        add = button("＋ 链式代理", lambda: self.new_chain(), True, not self.busy)
        manual = button("高级设置…", lambda: LaneDialog(self).exec(), enabled=not self.busy)
        manual.setToolTip("手动创建出口线路、备用中转或本机物理网卡线路")
        self.head(layout, "已保存线路", "可供多个应用共用。出口 IP 核验失败时，线路会暂停连接。",
                  *([add] if self.data["routes"] else []), manual)
        if not self.data["routes"]:
            layout.addWidget(empty_state("git-branch-line", "创建第一条线路",
                                         "通过机场中转到固定 IP，或在「节点与订阅」里选择单个节点。", add))
        for lane in self.data["routes"]:
            note = ""
            if lane.get("physicalExit") and not lane["online"]:
                reason = next((reason for key, _, reason in _adapters(self.data) if key == lane["adapterID"]),
                              "原网卡未连接")
                note = reason or "请核对宽带公网 IP 是否变化"
            state = label("可用" if lane["online"] else "已阻断", "good" if lane["online"] else "bad", False)
            checked = ago(lane["checked"])
            if lane["port"] in self.timings:
                checked += f" · 链路延迟 {self.timings[lane['port']]}"
            relay = f" · 当前中转 {lane['activeRelay'] + 1}/{lane['relayCount']}" if lane.get("relayCount", 0) > 1 else ""
            address = f"127.0.0.1:{lane['port']}"
            remove = button("删除", lambda l=lane: self.remove_lane(l), False, not self.busy)
            remove.setObjectName("destructive")
            test = button("测链路延迟", lambda p=lane["port"]: self.run(
                "正在测量链路延迟…", "latency", port=p, then=lambda value: self.timings.update({p: value})),
                enabled=not self.busy and lane["online"])
            test.setToolTip("通过整条线路核验出口 IP，取 3 次测量的中位数。")
            heading = row(Symbol("route-line"), ElidedLabel(lane["name"], "appName"),
                          label(checked, "meta", False), state)
            heading.setStretch(1, 1)
            description = column(ElidedLabel(lane["chain"] + relay, "dim"))
            if note:
                description.addWidget(label(note, "bad"))
            layout.addWidget(card(
                heading, description,
                row(column(label("本机 HTTP 代理", "meta"), label(address, "name")),
                    column(label("出口 IP", "meta"), label(lane["ip"], "name"))),
                row(button("立即核验", lambda p=lane["port"]: self.run("正在核验出口…", "verify", port=p), False, not self.busy),
                    test,
                    button("复制代理地址", lambda a=address: (QApplication.clipboard().setText("http://" + a),
                                                       self.notice("已复制 http://" + a))),
                    None, remove)))

    def remove_lane(self, lane):
        if self.confirm("删除线路", f"删除「{lane['name']}」及其本机配置？此操作无法撤销。", "删除线路"):
            self.run("正在删除线路…", "remove", port=lane["port"],
                     then=lambda _: self.timings.pop(lane["port"], None))
