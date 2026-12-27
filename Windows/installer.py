"""Build Windows x64 Setup.exe, MSI and portable ZIP. Use CPython 3.12 x64.

Uses only the Windows Installer and Cabinet APIs shipped with Windows and
Python's standard msilib bindings. Build the application separately first.
"""
import ctypes as c
import hashlib
from pathlib import Path
import re
import sys
import uuid
import zipfile

if sys.version_info[:2] != (3, 12) or sys.platform != "win32" or sys.maxsize < 2**32:
    raise SystemExit("Use 64-bit Python 3.12 on Windows for the MSI packaging step.")

import msilib as m
from msilib import schema, sequence

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
PACKAGE = DIST / "RouteBar"
WORK = ROOT / "build" / "installer"
APP = "RouteBar for Windows"
UPGRADE = "{9AC8E202-90F3-4291-9D30-3EEB43EBC335}"
VERSION = re.search(r'VERSION = "([0-9.]+-win[0-9]+)"',
                    (ROOT / "Windows/routebar_win/__init__.py").read_text("utf8"))[1]
MAJOR, MINOR, PATCH, BUILD = map(int, re.findall(r"\d+", VERSION))
# Windows Installer compares only the first three integer fields.
if BUILD >= 1000 or PATCH * 1000 + BUILD > 65535:
    raise ValueError("Select a new monotonically increasing MSI version")
MSI_VERSION = f"{MAJOR}.{MINOR}.{PATCH * 1000 + BUILD}"
STEM = f"RouteBar-{VERSION}-windows-x64"


def guid(key):
    return "{" + str(uuid.uuid5(uuid.UUID(UPGRADE), key)).upper() + "}"


def sql(db, statement):
    v = db.OpenView(statement)
    v.Execute(None)
    v.Close()


def code_page(file):
    # Set the database string pool to Simplified Chinese before adding UI text.
    table = WORK / "_ForceCodepage.idt"
    table.write_bytes(b"\r\n\r\n936\t_ForceCodepage\r\n")
    api = c.WinDLL("msi.dll", winmode=0x800)

    def check(rc):
        if rc:
            raise c.WinError(rc)

    handle = c.c_uint()
    check(api.MsiOpenDatabaseW(str(file), 1, c.byref(handle)))
    try:
        check(api.MsiDatabaseImportW(handle, str(WORK), table.name))
        check(api.MsiDatabaseCommit(handle))
    finally:
        api.MsiCloseHandle(handle)


def shell(db):
    info = db.GetSummaryInformation(20)
    for key, value in ((m.PID_TEMPLATE, "x64;2052"), (m.PID_WORDCOUNT, 10),
                       (m.PID_PAGECOUNT, 500), (m.PID_APPNAME, "RouteBar Windows Packager"),
                       (m.PID_SUBJECT, APP + " " + VERSION)):
        info.SetProperty(key, value)
    info.Persist()
    sql(db, "UPDATE `Property` SET `Value`='2052' WHERE `Property`='ProductLanguage'")
    m.add_data(db, "Property", [
        ("UpgradeCode", UPGRADE), ("ARPNOMODIFY", "1"), ("ARPPRODUCTICON", "RouteBar.ico"),
        ("ARPURLINFOABOUT", "https://github.com/hust-changge/RouteBar-Windows"),
        ("SecureCustomProperties", "RBPREVIOUS;RBNEWER"), ("DefaultUIFont", "Regular"),
        ("INSTALLLEVEL", "1"), ("MSIRESTARTMANAGERCONTROL", "Disable"),
    ])
    m.add_data(db, "Icon", [("RouteBar.ico", m.Binary(str(ROOT / "Windows/routebar_win/routebar.ico")))])
    m.add_data(db, "Upgrade", [
        (UPGRADE, None, MSI_VERSION, None, 1, None, "RBPREVIOUS"),
        (UPGRADE, MSI_VERSION, None, None, 258, None, "RBNEWER"),
    ])
    m.add_data(db, "LaunchCondition", [
        ("Installed OR (VersionNT64 >= 603 AND NOT ALLUSERS)",
         "请在 Windows 10 或 11 的 64 位系统中为当前用户安装。"),
        ("Installed OR NOT RBNEWER", "已安装较新的 RouteBar，请从开始菜单打开。"),
    ])
    m.add_data(db, "CustomAction", [("SetLocation", 51, "ARPINSTALLLOCATION", "[INSTALLDIR]")])
    for table in sequence.tables:
        rows = list(getattr(sequence, table))
        if table in ("InstallUISequence", "InstallExecuteSequence"):
            rows = [(act, cond, 410 if act == "LaunchConditions" else
                     1501 if act == "RemoveExistingProducts" else order) for act, cond, order in rows]
        if table == "InstallExecuteSequence":
            rows.append(("SetLocation", "NOT REMOVE", 1010))
        if table == "InstallUISequence":
            rows = [r for r in rows if r[2] > 0]
            rows += [("Welcome", "NOT Installed", 1220),
                     ("RemoveApp", "Installed AND NOT REMOVE AND NOT REINSTALL AND NOT RESUME", 650),
                     ("Progress", None, 1250), ("Done", 'NOT (REMOVE~="ALL")', -1)]
        m.add_data(db, table, rows)


def wizard(db):
    m.add_data(db, "TextStyle", [("Regular", "Microsoft YaHei UI", 9, None, 0),
                                ("Title", "Microsoft YaHei UI", 15, 0x3D3120, 1),
                                ("Accent", "Microsoft YaHei UI", 9, 0x726000, 1)])

    def dialog(name, title, label, text, action, *, cancel=True):
        dlg = m.Dialog(db, name, 50, 50, 370, 236, 3, APP, "Next", "Next", "Back" if cancel else "Next")
        dlg.control("Brand", "Icon", 18, 17, 31, 31, 0x600001, None, "RouteBarIcon", None, None)
        dlg.text("Title", 59, 15, 294, 23, 3, "{\\Title}" + title)
        dlg.text("Edition", 60, 40, 290, 14, 3, "{\\Accent}" + VERSION + "    /    Windows x64")
        dlg.line("Top", 18, 62, 334, 1)
        dlg.text("Label", 19, 76, 330, 23, 3, label)
        dlg.text("Info", 19, 103, 330, 76, 3, text)
        dlg.line("Bottom", 18, 187, 334, 1)
        btn = dlg.pushbutton("Next", 190 if cancel else 266, 200, 85, 22, 3, action, "Back" if cancel else "Next")
        if cancel:
            dlg.pushbutton("Back", 282, 200, 69, 22, 3, "取消", "Next").event("EndDialog", "Exit")
        return btn

    m.add_data(db, "Binary", [("RouteBarIcon", m.Binary(str(ROOT / "Windows/routebar_win/routebar.ico")))])
    btn = dialog("Welcome", "安装 RouteBar", "为当前用户安装，在开始菜单创建快捷方式。",
                 "安装位置\r\n[INSTALLDIR]\r\n\r\n如从便携版迁移，请先在原程序解除防直连、关闭系统代理和强制分流，并从托盘退出和停止线路。",
                 "安装")
    btn.event("EndDialog", "Return")
    btn = dialog("RemoveApp", "卸载 RouteBar", "本机配置会保留。请先在原程序中解除所有防直连规则。",
                 "请关闭强制分流、全局代理和登录启动，然后从托盘退出并停止线路。\r\n\r\n未解除的规则可能导致受保护的应用无法联网。",
                 "卸载")
    btn.event("[REMOVE]", "ALL", ordering=1)
    btn.event("EndDialog", "Return", ordering=2)
    dlg = m.Dialog(db, "Progress", 50, 50, 370, 110, 1, APP, "Brand", None, None)
    dlg.text("Brand", 19, 18, 329, 24, 3, "{\\Title}RouteBar")
    dlg.text("Label", 20, 48, 328, 17, 3, "Windows 正在配置应用，请稍候。")
    dlg.control("Bar", "ProgressBar", 20, 75, 330, 11, 1, None, None, None, None)
    m.add_data(db, "EventMapping", [("Progress", "Bar", "SetProgress", "Progress")])
    btn = dialog("Done", "安装完成", "从开始菜单打开 RouteBar for Windows。",
                 "首次使用时，请添加出口线路并核验，再选择需要保护的应用。\r\n\r\n安装不会自动开启系统代理或更改现有网络规则。", "完成", cancel=False)
    btn.event("EndDialog", "Return")

def short_name(name, index):
    if re.fullmatch(r"[a-zA-Z0-9_]{1,8}(?:\.[a-zA-Z0-9_]{1,3})?", name):
        return name
    ext = re.sub("[^A-Za-z0-9]", "", Path(name).suffix)[:3].upper()
    return f"RB{index:06X}" + ("." + ext if ext else "") + "|" + name


def payload(db, files):
    dirs = {Path("."): "INSTALLDIR"}
    rows = [("TARGETDIR", None, "SourceDir"), ("LocalAppDataFolder", "TARGETDIR", "."),
            ("ProgramMenuFolder", "TARGETDIR", "."), ("RBPrograms", "LocalAppDataFolder", "Programs"),
            ("INSTALLDIR", "RBPrograms", "RouteBar")]
    folders = sorted({d for f in files for d in f.parents if d != Path(".")},
                     key=lambda d: (len(d.parts), str(d)))
    for i, d in enumerate(folders, 1):
        dirs[d] = "dir" + str(i)
        rows.append((dirs[d], dirs[d.parent], short_name(d.name, i + 100000)))
    m.add_data(db, "Directory", rows)
    m.add_data(db, "Feature", [("Core", None, APP, None, 1, 1, "INSTALLDIR", 24)])
    components, records, links, cabinet = [], [], [], []
    for i, rel in enumerate(files, 1):
        key = rel.as_posix().lower()
        fid, cid = "file" + str(i), "part" + str(i)
        name = rel.name
        components.append((cid, guid("component/" + key), dirs[rel.parent], 256, None, fid))
        links.append(("Core", cid))
        records.append((fid, cid, short_name(name, i), (PACKAGE / rel).stat().st_size, None, None, 512, i))
        cabinet.append((str(PACKAGE / rel), fid))
        if key == "routebar.exe":
            m.add_data(db, "Shortcut", [
                ("StartApp", "ProgramMenuFolder", "RTBARWIN|RouteBar for Windows", cid,
                 "[#" + fid + "]", "--show", APP, None, "RouteBar.ico", 0, 1, "INSTALLDIR")])
    m.add_data(db, "Component", components)
    m.add_data(db, "FeatureComponents", links)
    m.add_data(db, "File", records)
    cab = WORK / "payload.cab"
    cab.unlink(missing_ok=True)
    m.FCICreate(str(cab), cabinet)
    m.add_data(db, "Media", [(1, len(records), None, "#payload.cab", None, None)])
    m.add_stream(db, "payload.cab", str(cab))


def build():
    WORK.mkdir(parents=True, exist_ok=True)
    for name in ("RouteBar.exe", "RouteBarCLI.exe", "engine/mihomo.exe", "LICENSE", "LICENSE-LGPL-3.0.txt",
                 "LICENSE-GPL-3.0.txt", "README.md", "THIRD_PARTY_WINDOWS.md"):
        if not (PACKAGE / name).is_file():
            raise FileNotFoundError(name)
    files = []
    for f in PACKAGE.rglob("*"):
        if f.is_symlink() or f.resolve() != f:
            raise ValueError("Refusing a link in the payload")
        if f.is_file():
            rel = f.relative_to(PACKAGE)
            if rel.parts[0] not in ("_internal", "engine") and not (
                    rel.suffix in (".md", ".txt") or rel.name in ("LICENSE", "RouteBar.exe", "RouteBarCLI.exe")):
                raise ValueError("Unexpected file in package")
            files.append(rel)
    files.sort()
    temp = WORK / "RouteBar.msi"
    db = m.init_database(str(temp), schema, APP, guid("release/" + VERSION), MSI_VERSION, "RouteBar contributors")
    db.Close()
    code_page(temp)
    db = m.OpenDatabase(str(temp), m.MSIDBOPEN_TRANSACT)
    try:
        shell(db)
        wizard(db)
        payload(db, files)
        db.Commit()
    finally:
        db.Close()
    setup = DIST / (STEM + ".msi")
    temp.replace(setup)
    portable = DIST / (STEM + "-portable.zip")
    with zipfile.ZipFile(portable, "w", zipfile.ZIP_DEFLATED, compresslevel=7) as z:
        for rel in files:
            z.write(PACKAGE / rel, "RouteBar/" + rel.as_posix())
    with zipfile.ZipFile(portable) as z:
        if z.testzip() is not None or len(z.namelist()) != len(files):
            raise OSError("Portable ZIP verification failed")
    hashes = []
    for f in (setup, portable):
        with f.open("rb") as src:
            digest = hashlib.file_digest(src, "sha256").hexdigest()
        hashes.append(digest + "  " + f.name)
    (DIST / "SHA256SUMS.txt").write_text("\n".join(hashes) + "\n", "ascii", newline="\n")
    print(len(files), "files packaged")
    print(*hashes, sep="\n")


if __name__ == "__main__":
    import runpy
    build()
    runpy.run_path(str(ROOT / "Windows/setup_exe.py"))["build"]()
