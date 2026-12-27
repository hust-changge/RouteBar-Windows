"""User-scoped Google Chrome policy for a consented exclusive binding.

Chrome may ask the Windows resolver for a name before WFP sees the socket.
Use a mandatory HTTP proxy even when Chrome starts without RouteBar's flags.
Only the UAC worker calls install/remove. Never change Windows DNS or a
pre-existing proxy policy, including one installed by another administrator.
"""
import json
from pathlib import Path
import winreg

from . import codex_signer
from .compat import lanes

_CHROME = r"Software\Policies\Google\Chrome"
_OWNER = r"Software\Policies\RouteBar"
_NAME = "ProxySettings"
_TOKEN = "ChromeProxyOwner"
_CONFLICT = "已存在 Chrome 代理策略或其他独占绑定。请先核对原有策略，RouteBar 不会覆盖。"
_CHANGED = "Chrome 固定代理策略已变化，手动启动可能泄露 DNS。请退出 Chrome，解除后重新设置独占保护。"


def applies(path):
    return Path(path).name.lower() == "chrome.exe"


def _identity(record):
    if record.get("chromePolicy") is not True:
        raise lanes._Error("此 Chrome 绑定未启用 DNS 保护。请先解除，再重新启用独占线路。")
    path = Path(record["main"])
    if not applies(path) or codex_signer.organization(path) != "Google LLC":
        raise lanes._Error("无法验证 Google Chrome 签名，已暂停独占保护。")


def _value(record):
    port = record["ingress"]
    return json.dumps(dict(ProxyMode="fixed_servers", ProxyServer=f"http://127.0.0.1:{port}",
                           ProxyBypassList="<-loopback>"), separators=(",", ":"))


def _read(path, name):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
            return winreg.QueryValueEx(key, name)
    except FileNotFoundError:
        return None


def _proxy_keys(root, path):
    try:
        key = winreg.OpenKey(root, path)
    except FileNotFoundError:
        return set()
    with key:
        subkeys, values, _ = winreg.QueryInfoKey(key)
        names = [winreg.EnumValue(key, i)[0].lower() for i in range(values)]
        names.extend(winreg.EnumKey(key, i).lower() + "\\" for i in range(subkeys))
        return {n for n in names if n.startswith("proxy")}


def _conflicts(installed):
    for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        expected = {_NAME.lower()} if installed and root == winreg.HKEY_CURRENT_USER else set()
        if (_proxy_keys(root, _CHROME) != expected or
                _proxy_keys(root, _CHROME + r"\Recommended")):
            return True
    return False


def preflight(record):
    _identity(record)
    if _read(_OWNER, _TOKEN) is not None or _conflicts(False):
        raise lanes._Error(_CONFLICT)


def _exists(path):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path):
            return True
    except FileNotFoundError:
        return False


def _ownership(record):
    # Only remove empty registry keys if this install created them.
    marker = _read(_OWNER, _TOKEN)
    for mask in range(4):
        if marker == (record["nonce"] + str(mask), winreg.REG_SZ):
            return mask
    return None


def owned(record):
    return _ownership(record) is not None


def verify(record):
    _identity(record)
    if (not owned(record) or _conflicts(True) or
            _read(_CHROME, _NAME) != (_value(record), winreg.REG_SZ)):
        raise lanes._Error(_CHANGED)


def _create(path, name, value):
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
        try:
            winreg.QueryValueEx(key, name)
        except FileNotFoundError:
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
            return
        raise lanes._Error(_CONFLICT)


def _delete_matching(path, name, expected):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
            if winreg.QueryValueEx(key, name) == (expected, winreg.REG_SZ):
                winreg.DeleteValue(key, name)
    except FileNotFoundError:
        pass


def install(record):
    preflight(record)
    mask = int(not _exists(_OWNER)) + 2 * int(not _exists(_CHROME))
    _create(_OWNER, _TOKEN, record["nonce"] + str(mask))
    try:
        _create(_CHROME, _NAME, _value(record))
    except Exception:
        _forget(record, mask)
        raise
    try:
        verify(record)
    except Exception:
        remove(record)
        raise


def _forget(record, mask):
    _delete_matching(_OWNER, _TOKEN, record["nonce"] + str(mask))
    for flag, path in ((1, _OWNER), (2, _CHROME)):
        if mask & flag:
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
                    if winreg.QueryInfoKey(key)[:2] == (0, 0):
                        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
            except OSError:
                pass  # Empty keys carry no settings.


def remove(record):
    # Also works after Chrome has been uninstalled. Preserve external edits.
    mask = _ownership(record)
    if mask is not None:
        _delete_matching(_CHROME, _NAME, _value(record))
        _forget(record, mask)
