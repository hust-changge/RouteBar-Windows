"""Semantic colours and Qt styles shared by the desktop windows."""
from pathlib import Path


def icon_path():
    return Path(__file__).with_name("routebar.ico")


LIGHT = dict(
    bg="#f7f7f8", side="#eeeef0", card="#ffffff", line="#e4e4e7", border="#d7d7dc",
    text="#151922", dim="#4f5b6c", muted="#727c8a", fill="#eff2f7", hover="#e2e9f3",
    selected="#ffffff", segments="#e8e8ec", accent="#0666d5", on="#ffffff", pressed="#054fae", pick="#e8f2ff",
    good="#086440", bad="#a41f26", danger="#fff0ef", dot="#16a167", track="#adb7c5",
    glaze="rgba(255,255,255,215)", base="rgba(228,235,245,170)", edge="rgba(255,255,255,240)",
    seam="rgba(42,64,94,35)", tint="rgba(255,255,255,108)", field="rgba(255,255,255,190)",
    blue="#1274ef", blueEnd="#035bcb", action="#353b47", actionEnd="#151820",
    caption="rgba(248,251,255,220)", tile="#acffffff", tileEdge="#d9ffffff",
)
DARK = dict(
    bg="#161618", side="#1e1e20", card="#242426", line="#363638", border="#4b4b50",
    text="#f8faff", dim="#c3cfde", muted="#a1adbb", fill="#303640", hover="#424b59",
    selected="#414145", segments="#29292c", accent="#70b4ff", on="#07172d", pressed="#4b9af5", pick="#203755",
    good="#65d89b", bad="#ff8e88", danger="#412729", dot="#45d887", track="#626269",
    glaze="rgba(255,255,255,38)", base="rgba(184,201,229,17)", edge="rgba(255,255,255,55)",
    seam="rgba(233,240,255,38)", tint="rgba(255,255,255,22)", field="rgba(11,16,24,114)",
    blue="#96cfff", blueEnd="#569fff", action="#ffffff", actionEnd="#d3dfec",
    caption="rgba(24,29,37,220)", tile="#164c607a", tileEdge="#29ffffff",
)


def stylesheet(c):
    return """
* { font-family: "Microsoft YaHei UI", "Segoe UI"; font-size: 13px; color: %(text)s;
    selection-color: %(on)s; selection-background-color: %(accent)s; }
QWidget#root, QDialog, QMessageBox { background: %(bg)s; }
QScrollArea, QWidget#page { background: transparent; border: none; }
QWidget#page[dropTarget="true"] { background: %(pick)s; }
QFrame#sidebar, QFrame#card, QFrame#segments { background: transparent; border: none; }
QFrame#routePopup { background: %(card)s; border: 1px solid %(border)s; }
QFrame#routePopup QListView { background: %(card)s; }
QListWidget#nav { background: transparent; border: none; padding: 0; outline: 0; font-size: 14px; }
QListWidget#nav::item { padding: 11px 14px; border-radius: 20px; margin: 2px 0; }
QListWidget#nav::item:selected { background: transparent; color: %(text)s; }
QListWidget#nav::item:hover:!selected { background: %(tint)s; }
QFrame#divider { background: %(seam)s; border: none; }
QFrame#indicator { background: %(muted)s; border-radius: 4px; }
QFrame#indicator[state="ready"] { background: %(dot)s; }
QFrame#indicator[state="error"] { background: %(bad)s; }
QLabel#title { font-size: 26px; font-weight: 700; }
QLabel#brand { font-family: "Segoe UI Variable Display", "Segoe UI", "Microsoft YaHei UI";
               font-size: 20px; font-weight: 700; }
QLabel#headline { font-size: 21px; font-weight: 700; }
QLabel#avatar { font-size: 19px; font-weight: 600; background: %(glaze)s;
                border: 1px solid %(edge)s; border-radius: 13px; }
QLabel#step { font-size: 14px; font-weight: 600; color: %(accent)s; background: %(pick)s;
              border-radius: 15px; padding: 0; }
QLabel#meta, QLabel#time { color: %(dim)s; font-size: 12px; }
QLabel[caption="true"] { background: %(caption)s; border-radius: 13px; padding: 6px 12px; }
QLabel[notice="true"] { background: %(caption)s; border-top: 1px solid %(seam)s; }
QLabel#name { font-size: 14px; font-weight: 600; }
QLabel#appName { font-size: 16px; font-weight: 600; }
QLabel#dim { color: %(dim)s; } QLabel#good { color: %(good)s; } QLabel#bad { color: %(bad)s; }
QPushButton { background: qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 %(glaze)s,stop:1 %(base)s);
              border: 1px solid %(seam)s; border-top-color: %(edge)s; border-radius: 15px; padding: 7px 13px; }
QPushButton:hover { background: %(hover)s; border-color: %(border)s; }
QPushButton:pressed { background: %(border)s; }
QPushButton:disabled { color: %(muted)s; background: %(tint)s; border-color: %(seam)s; }
QPushButton:focus { border-color: %(accent)s; }
QPushButton#primary, QPushButton#allow {
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 %(blue)s,stop:1 %(blueEnd)s);
    border-color: %(accent)s; color: %(on)s; font-weight: 600; }
QPushButton#primary[large="true"] { border-radius: 19px; font-size: 14px; }
QPushButton#primary:hover, QPushButton#allow:hover {
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 %(accent)s,stop:1 %(pressed)s); }
QPushButton#primary:pressed, QPushButton#allow:pressed { background: %(pressed)s; }
QPushButton#primary:focus, QPushButton#allow:focus { border-color: %(text)s; }
QPushButton#primary:disabled { background: %(hover)s; border-color: transparent; color: %(dim)s; }
QPushButton#appAction:enabled { color: %(card)s; font-weight: 600;
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 %(action)s,stop:1 %(actionEnd)s); }
QPushButton#appAction:enabled:hover { background: %(dim)s; }
QPushButton#appAction:enabled:pressed { background: %(pressed)s; color: %(on)s; }
QPushButton#destructive { color: %(bad)s; background: transparent; border-color: transparent; }
QPushButton#destructive:hover { background: %(danger)s; }
QPushButton#destructive:disabled { color: %(muted)s; }
QPushButton#tab { background: transparent; border-radius: 14px; padding: 6px 16px;
                  border-color: transparent; color: %(dim)s; }
QPushButton#tab:checked { color: %(text)s; background: %(glaze)s; border-color: %(edge)s; font-weight: 600; }
QPushButton#tab:hover:!checked { color: %(text)s; background: %(tint)s; }
QPushButton#tab:focus, QPushButton#destructive:focus { border-color: %(accent)s; }
QLineEdit, QSpinBox, QComboBox, QPlainTextEdit, QDialog QListWidget {
  background: %(field)s; border: 1px solid %(seam)s; border-radius: 11px; padding: 6px 8px; }
QLineEdit:focus, QSpinBox:focus, QComboBox:focus, QPlainTextEdit:focus,
QDialog QListWidget:focus { border-color: %(accent)s; }
QComboBox:disabled, QSpinBox:disabled, QLineEdit:disabled { color: %(muted)s; background: %(fill)s; }
ChoiceBox::drop-down { width: 26px; border: none; background: transparent; }
ChoiceBox::down-arrow { image: none; border: none; }
QComboBox QAbstractItemView { background: %(card)s; selection-background-color: %(pick)s; selection-color: %(text)s; }
QListWidget#nodeLibrary { background: transparent; border: none; outline: 0; padding: 0; }
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: %(track)s; border-radius: 3px; min-height: 32px; }
QScrollBar::handle:vertical:hover { background: %(muted)s; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: transparent; }
QMenu { background: %(card)s; border: 1px solid %(line)s; padding: 4px; }
QMenu::item { padding: 7px 24px; border-radius: 6px; }
QMenu::item:selected { background: %(accent)s; color: %(on)s; }
QMenu::item:disabled { color: %(dim)s; } QMenu::separator { height: 1px; background: %(line)s; margin: 4px 8px; }
QToolTip { background: %(card)s; color: %(text)s; border: 1px solid %(line)s; padding: 4px; }
""" % c
