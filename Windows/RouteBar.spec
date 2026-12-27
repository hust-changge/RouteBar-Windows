# PyInstaller: one folder, a windowed program and a console tool sharing it.
from pathlib import Path
from PyInstaller.utils.hooks import collect_delvewheel_libs_directory

root = Path(SPECPATH).parent
icon = str(root / "Windows/routebar_win/routebar.ico")
qr_data, qr_libs = collect_delvewheel_libs_directory("zxingcpp", libdir_name="zxing_cpp.libs")
a = Analysis(
    [str(root / "Windows/run.py")],
    pathex=[str(root / "Windows"), str(root / "Backend")],
    hiddenimports=["routebar_win.ui", "routebar_win.agent", "routebar_win.globalgate"],
    datas=[(icon, "routebar_win"),
           (str(root / "Windows/routebar_win/glass-*.jpg"), "routebar_win"),
           (str(root / "Windows/routebar_win/node_flags.png"), "routebar_win"),
           (str(root / "Windows/routebar_win/icons/*.svg"), "routebar_win/icons"),
           (str(root / "Windows/LICENSE-remixicon.txt"), "."),
           (str(root / "Windows/LICENSE-country-flag-icons.txt"), "."), *qr_data],
    binaries=qr_libs,
    excludes=["tkinter", "unittest", "pydoc", "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtPdf"],
)
drop = ("opengl32sw", "qt6quick", "qt6qml", "qt6pdf", "qt6virtualkeyboard", "translations")
a.binaries = [b for b in a.binaries if not any(d in b[0].lower() for d in drop)]
a.datas = [d for d in a.datas if "translations" not in d[0].lower()]
pyz = PYZ(a.pure)
window = EXE(pyz, a.scripts, [], exclude_binaries=True, name="RouteBar", console=False, icon=icon, upx=False)
cli = EXE(pyz, a.scripts, [], exclude_binaries=True, name="RouteBarCLI", console=True, icon=icon, upx=False)
COLLECT(window, cli, a.binaries, a.datas, name="RouteBar", upx=False)
