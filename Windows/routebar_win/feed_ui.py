"""Feeds page and dialog."""
from pathlib import Path

from PySide6.QtCore import QSignalBlocker, Qt, QTimer
from PySide6.QtWidgets import (QApplication, QButtonGroup, QFileDialog, QLineEdit,
                               QPushButton, QSizePolicy, QStackedWidget, QWidget)

from .import_source import inspect_source, read_qr_file, read_qr_image
from .widgets import Dialog, button, card, column, label, row, segmented_control


def read_text_file(path):
    try:
        with Path(path).open("rb") as stream:
            data = stream.read(4 * 1024 * 1024 + 1)
        if len(data) > 4 * 1024 * 1024:
            raise ValueError
        return data.decode("utf-8-sig")
    except (OSError, ValueError):
        raise ValueError("请选择不超过 4 MiB 的 UTF-8 文本文件。") from None


class SubscriptionDialog(Dialog):
    def __init__(self, window):
        super().__init__(window, "导入订阅或节点", "", "确认导入")
        self.setMinimumWidth(520)
        self.form.setVerticalSpacing(15)
        self.form.addRow(column(label("导入节点", "title"),
                                label("在本机识别，确认后才会访问 HTTPS 订阅。导入内容加密保存。", "meta")))

        self.tabs = QButtonGroup(self)
        for index, title in enumerate(("链接或文本", "二维码", "配置文件")):
            tab = QPushButton(title, checkable=True)
            self.tabs.addButton(tab, index)
        self.tabs.button(0).setChecked(True)
        self.tabs.idClicked.connect(self.select_source)
        self.url = QLineEdit(placeholderText="输入 HTTPS 订阅链接或粘贴节点内容",
                             echoMode=QLineEdit.EchoMode.Password, maxLength=4 * 1024 * 1024 + 1)
        self.url.setAccessibleName("订阅链接或节点文本")
        self.url.setClearButtonEnabled(True)
        self.pages = QStackedWidget()
        self.pages.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.hints = []
        self.add_source(row(self.url, button("粘贴", self.paste_text)),
                        "支持批量节点链接、Base64、Clash 和 JSON，最多 4 MiB。")
        self.add_source(row(button("选择二维码图片…", lambda: self.pick(True)),
                            button("粘贴剪贴板图片", self.paste_image)),
                        "每张图片包含一个二维码。支持 PNG、JPEG、WebP 和 BMP。")
        self.add_source(row(button("选择配置文件…", lambda: self.pick(False))),
                        "支持 YAML、JSON 和 TXT。请使用 UTF-8 编码，最多 4 MiB。")
        self.hint = label("", "meta")
        self.result = label("", "good")
        self.form.addRow(card(segmented_control(*self.tabs.buttons()), self.pages, self.hint, self.result))
        self.name = QLineEdit(maxLength=24, placeholderText="例如：日常网络")
        self.name.setAccessibleName("订阅名称")
        self.form.addRow(row(label("名称", "name"), self.name))

        self.url.setFocus()
        self._revision = 0
        self._delay = QTimer(self, singleShot=True, interval=400)
        self._delay.timeout.connect(lambda: self.preview(self.url.text(), automatic=True))
        self.url.textChanged.connect(self.edited)
        self.finished.connect(self.discard)
        self.reset_preview()

    def keyPressEvent(self, event):
        # QDialogButtonBox promotes its accept button to the default on show.
        # Pressing Return in a text field must never authorize a network fetch.
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and not isinstance(self.focusWidget(), QPushButton):
            event.accept()
            return
        super().keyPressEvent(event)

    def add_source(self, controls, hint):
        page = QWidget()
        page.setLayout(controls)
        self.hints.append(hint)
        self.pages.addWidget(page)

    def select_source(self, index):
        if index != self.pages.currentIndex():
            self.tabs.button(index).setChecked(True)
            self.pages.setCurrentIndex(index)
            self.discard()
            if index == 0:
                self.url.setFocus()

    def discard(self, accepted=False):
        # setText clears the undo history as well as the masked input.
        with QSignalBlocker(self.url):
            self.url.setText("")
        self.reset_preview(keep_result=accepted)

    def edited(self, text):
        self.reset_preview()
        if text:
            self._delay.start()

    def reset_preview(self, *, keep_result=False):
        self._delay.stop()
        self._revision += 1
        self.source = None
        self.ok.setEnabled(False)
        self.message.clear()
        if not keep_result:
            self.result.clear()
            self.result.hide()
            self.hint.setText(self.hints[self.pages.currentIndex()])
            self.hint.show()

    def pick(self, qr):
        filters = ("二维码图片 (*.png *.jpg *.jpeg *.webp *.bmp)" if qr else
                   "订阅文件 (*.yaml *.yml *.json *.txt);;所有文件 (*)")
        path, _ = QFileDialog.getOpenFileName(self, "选择图片" if qr else "选择订阅文件", "", filters)
        if path:
            self.select_source(1 if qr else 2)
            self.preview(lambda: read_qr_file(path) if qr else read_text_file(path))

    def paste_text(self):
        text = QApplication.clipboard().text()
        # Do not render megabytes of password dots for a pasted configuration.
        self.url.setText(text if len(text) <= 65536 else "")
        self.preview(text)

    def paste_image(self):
        self.select_source(1)
        image = QApplication.clipboard().image()
        self.preview(lambda: read_qr_image(image))

    def preview(self, read, *, automatic=False):
        if self.busy:
            return
        self.reset_preview()
        revision = self._revision
        if not automatic:
            self.busy = True
            self.setEnabled(False)
        self.hint.setText("正在本机识别…")

        def inspect():
            try:
                return inspect_source(read() if callable(read) else read)
            except ValueError as error:
                return None, str(error)

        def finish(value, error):
            if not automatic:
                self.busy = False
                self.setEnabled(True)
            # The user may have edited, switched tabs or dismissed the dialog
            # while a debounced inspection was running.
            if revision != self._revision:
                return
            self.hint.setText(self.hints[self.pages.currentIndex()])
            self.source, summary = value if value else (None, error)
            if self.source:
                if "url" in self.source:
                    summary = summary.splitlines()[0] + " · 可刷新"
                self.hint.hide()
                self.result.setText(summary)
                self.result.show()
                self.ok.setEnabled(True)
            else:
                self.message.setText(summary)
        self.window_.background(inspect, finish)

    def request(self):
        if not self.source:
            return
        name = self.name.text().strip()
        if not name:
            self.message.setText("请输入订阅名称。")
            return
        return "subscribe", dict(name=name, **self.source)


class FeedsPage:
    def feeds_page(self, layout):
        from .node_library import show_library
        show_library(self, layout, SubscriptionDialog)

    def remove_feed(self, feed):
        if self.confirm("移除订阅", f"移除「{feed['name']}」？已创建的线路会继续工作。", "移除订阅"):
            self.run("正在移除订阅…", "unsubscribe", id=feed["id"])
