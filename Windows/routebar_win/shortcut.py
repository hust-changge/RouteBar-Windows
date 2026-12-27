"""A per-app .lnk carries only the binding ID. Resolve and verify its route at launch."""
import ctypes as c
import os
from pathlib import Path
import re
import subprocess
import tempfile
import uuid

from . import agent, apps, force, service
from .compat import lanes

_ID = re.compile("[0-9a-f]{16}")
_INVALID = re.compile(r'[\x00-\x1f<>:"/\\|?*\u202a-\u202e\u2066-\u2069]')


def suggested_name(app):
    label = _INVALID.sub("_", app["name"]).strip(" .")[:40] or "应用"
    return f"RouteBar - {label}.lnk"


def _save_link(file, target, arguments, icon):
    """IShellLinkW + IPersistFile. No scripting host, shell commands or interpolated code."""
    ole = c.WinDLL("ole32")
    ptr = c.c_void_p
    text = c.c_wchar_p

    def guid(value):
        return c.create_string_buffer(uuid.UUID(value).bytes_le, 16)

    def check(hr):
        if hr < 0:
            raise OSError("Shell link operation failed")

    def call(obj, index, types=(), *args):
        vtable = c.cast(obj, c.POINTER(c.POINTER(ptr)))[0]
        return c.WINFUNCTYPE(c.c_long, ptr, *types)(vtable[index])(obj, *args)

    link, persist = ptr(), ptr()
    initialized = ole.CoInitializeEx(None, 2)  # Already initialized by Qt on some threads.
    try:
        check(ole.CoCreateInstance(guid("00021401-0000-0000-c000-000000000046"), None, 1,
                                   guid("000214f9-0000-0000-c000-000000000046"), c.byref(link)))
        check(call(link, 20, (text,), str(target)))  # SetPath
        check(call(link, 11, (text,), arguments))  # SetArguments
        check(call(link, 9, (text,), str(target.parent)))  # SetWorkingDirectory
        check(call(link, 7, (text,), "通过 RouteBar 核验当前线路并打开应用"))
        if icon:
            check(call(link, 17, (text, c.c_int), icon, 0))
        check(call(link, 0, (ptr, ptr), guid("0000010b-0000-0000-c000-000000000046"), c.byref(persist)))
        check(call(persist, 6, (text, c.c_int), str(file), 1))  # Save
    finally:
        for obj in (persist, link):
            if obj:
                call(obj, 2)  # Release
        if initialized >= 0:
            ole.CoUninitialize()


def create(app, destination):
    """Publish an entirely new link in the folder picked by the user."""
    key = app.get("id")
    if not isinstance(key, str) or not _ID.fullmatch(key):
        raise lanes._Error("应用标识无效，请刷新后重试。")
    path = Path(destination)
    if (not path.is_absolute() or not re.fullmatch("[a-zA-Z]:", path.drive)
            or not path.name or _INVALID.search(path.name)
            or (os.path.isreserved(path) if hasattr(os.path, "isreserved") else path.is_reserved())
            or path.name.endswith((".", " "))):
        raise lanes._Error("请在本机选择有效的快捷方式文件名。")
    if path.suffix.lower() != ".lnk":
        path = path.with_name(path.name + ".lnk")
    try:
        row = next((r for r in apps.load() if r["id"] == key), None)
        if not row:
            raise lanes._Error("应用分配已改变，请刷新后重试。")
        command = agent.command("--open-app", key)
        target = Path(command[0])
        if not target.is_absolute() or not target.is_file():
            raise lanes._Error("找不到 RouteBar，请确认程序目录完整。")
        icon = row.get("path")
        if icon and (not re.fullmatch("[a-zA-Z]:", Path(icon).drive) or Path(icon).suffix.lower() != ".exe"):
            icon = None
        if os.path.lexists(path):
            raise FileExistsError
        with tempfile.TemporaryDirectory(dir=path.parent, prefix=".routebar-") as folder:
            temporary = Path(folder) / "new.lnk"
            _save_link(temporary, target, subprocess.list2cmdline(command[1:]), icon)
            # Windows rename refuses existing files, including a racing writer.
            temporary.rename(path)
    except FileExistsError:
        raise lanes._Error("已存在同名快捷方式，未覆盖。请选择其他名称。") from None
    except lanes._Error:
        raise
    except (OSError, ValueError):
        raise lanes._Error("无法创建快捷方式，请检查保存位置和文件名。") from None
    return "已创建快捷方式，打开时将核验应用当前使用的线路。"


def _warn(message):
    c.windll.user32.MessageBoxW(None, message, "RouteBar · 应用快捷方式", 0x30)
    return 1


def _tray():
    from . import ui
    return ui.main(show=False, quiet=True)


def open_app(args):
    """Run before Qt startup, under the same operation lock as an ordinary launch."""
    if len(args) != 1 or not _ID.fullmatch(args[0]):
        return _warn("快捷方式无效，请在 RouteBar 中重新创建。")
    try:
        if force.elevated():
            return _warn("请用普通权限打开快捷方式，不要以管理员身份运行。")
        service.perform("launch", id=args[0], verify=True)
    except service.ERRORS as exc:
        message = str(exc)
        if "应用分配已改变" in message:
            return _warn("快捷方式对应的应用绑定已移除。请重新添加应用，再创建快捷方式。")
        return _warn(message)
    except Exception:
        return _warn("无法核验并打开应用。请在 RouteBar 中检查应用绑定和线路状态。")
    return _tray()
