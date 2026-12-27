"""Optional local corrections to offline node labels. Never change proxy records."""
import json
import unicodedata

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QComboBox, QDialogButtonBox, QLineEdit

from . import compat
from .node_flags import flag_pixmap
from .node_location import Location, countries, locate
from .widgets import ChoiceBox, Dialog

_COUNTRIES = countries()
_PURPOSE = "node-locations-v1"


class Places:
    def __init__(self):
        self.path = compat.DATA / "node-locations.json"
        self.custom = {}
        self.read_error = False
        try:
            payload = json.loads(self.path.read_bytes())
            data = compat.vault.open_sealed(payload, _PURPOSE)
            if not isinstance(data, dict):
                raise ValueError
            self.custom = data
        except FileNotFoundError:
            pass
        except (OSError, ValueError, RecursionError):
            self.read_error = True

    def get(self, key, name):
        value = self.custom.get(key)
        if isinstance(value, list) and len(value) == 2:
            code, city = value
            if isinstance(code, str) and code in _COUNTRIES and isinstance(city, str):
                return Location(_COUNTRIES[code], city or "未知城市", code)
        return locate(name)

    def save(self, key, code, city):
        if self.read_error:
            raise ValueError
        updated = self.custom.copy()
        if code:
            updated[key] = [code, city]
        else:
            updated.pop(key, None)
        compat._write(self.path, compat.vault.seal(updated, _PURPOSE))
        self.custom = updated


class LocationDialog(Dialog):
    def __init__(self, parent, places, node):
        super().__init__(parent, "编辑节点位置", "仅用于本机显示和搜索，不会改变节点或核验出口 IP。", "保存")
        self.places = places
        self.key = node["id"]
        self.country = ChoiceBox()
        self.country.setEditable(True)
        self.country.setAccessibleName("国家或地区")
        self.country.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.country.setMaxVisibleItems(10)
        self.country.completer().setFilterMode(Qt.MatchFlag.MatchContains)
        self.country.completer().setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.country.lineEdit().setPlaceholderText("输入名称或两位代码查找")
        for code, country in sorted(_COUNTRIES.items()):
            icon = QIcon(flag_pixmap(code, 21, self.devicePixelRatioF()))
            self.country.addItem(icon, f"{country}  ·  {code}", code)
        self.city = QLineEdit(maxLength=32, placeholderText="选填")
        self.form.addRow("国家或地区", self.country)
        self.form.addRow("城市", self.city)
        location = places.get(self.key, node["name"])
        self.country.setCurrentIndex(self.country.findData(location.code))
        self.city.setText("" if location.city == "未知城市" else location.city)
        self.country.currentIndexChanged.connect(self.city.clear)
        reset = self.buttons.addButton("恢复自动识别", QDialogButtonBox.ButtonRole.ResetRole)
        reset.setEnabled(self.key in places.custom)
        reset.clicked.connect(lambda: self._save("", ""))

    def submit(self):
        text = self.country.currentText().strip()
        code = next((k for k, v in _COUNTRIES.items()
                     if text.upper() == k or text in (v, f"{v}  ·  {k}")), "")
        if not code:
            self.message.setText("请从列表选择国家或地区。")
            return
        city = self.city.text().strip()
        if any(unicodedata.category(c).startswith("C") for c in city):
            self.message.setText("请检查城市名称。")
            return
        self._save(code, city)

    def _save(self, code, city):
        try:
            self.places.save(self.key, code, city)
        except (OSError, ValueError):
            self.message.setText("未能保存位置，请检查本机账户和文件权限。")
            return
        self.accept()
