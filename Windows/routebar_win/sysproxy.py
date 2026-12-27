"""The per-user WinINet proxy (Settings > Network > Proxy)."""
import ctypes
from ctypes import wintypes as w
import winreg

wininet = ctypes.WinDLL("wininet", use_last_error=True)
DIRECT, PROXY, PAC, DETECT = 1, 2, 4, 8
_KINDS = {"flags": 1, "server": 2, "bypass": 3, "pac": 4}


class _Value(ctypes.Union):
    _fields_ = [("number", w.DWORD), ("text", ctypes.c_void_p), ("time", w.FILETIME)]


class _Option(ctypes.Structure):
    _fields_ = [("option", w.DWORD), ("value", _Value)]


class _List(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("connection", w.LPWSTR), ("count", w.DWORD),
                ("error", w.DWORD), ("options", ctypes.POINTER(_Option))]


_set = wininet.InternetSetOptionW
_set.argtypes, _set.restype = (ctypes.c_void_p, w.DWORD, ctypes.c_void_p, w.DWORD), w.BOOL
_query = wininet.InternetQueryOptionW
_query.argtypes = (ctypes.c_void_p, w.DWORD, ctypes.c_void_p, ctypes.POINTER(w.DWORD))
_query.restype = w.BOOL
_free = ctypes.WinDLL("kernel32").GlobalFree
_free.argtypes = (ctypes.c_void_p,)


def read(connection=None):
    options = (_Option * 4)(*[_Option(option=k) for k in _KINDS.values()])
    request = _List(ctypes.sizeof(_List), connection, 4, 0, options)
    size = w.DWORD(ctypes.sizeof(request))
    if not _query(None, 75, ctypes.byref(request), ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    result = {"flags": options[0].value.number}
    for option, key in zip(options[1:], ("server", "bypass", "pac")):
        pointer = option.value.text
        result[key] = ctypes.wstring_at(pointer) if pointer else ""
        if pointer:
            _free(pointer)
    return result


def write(state, connection=None):
    options = (_Option * 4)()
    keep = []
    for option, (key, kind) in zip(options, _KINDS.items()):
        option.option = kind
        if key == "flags":
            option.value.number = state[key]
        else:
            keep.append(ctypes.create_unicode_buffer(state[key]))
            option.value.text = ctypes.addressof(keep[-1])
    request = _List(ctypes.sizeof(_List), connection, 4, 0, options)
    if not _set(None, 75, ctypes.byref(request), ctypes.sizeof(request)):
        raise ctypes.WinError(ctypes.get_last_error())
    _set(None, 39, None, 0)  # SETTINGS_CHANGED
    _set(None, 37, None, 0)  # REFRESH


RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"


def startup(name):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN) as key:
            return winreg.QueryValueEx(key, name)[0]
    except FileNotFoundError:
        return None


def set_startup(name, command):
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN) as key:
        if command is not None:
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, command)
            return
        try:
            winreg.DeleteValue(key, name)
        except FileNotFoundError:
            pass
