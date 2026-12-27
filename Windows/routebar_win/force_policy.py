"""Build the opt-in TUN policy without loading runtime state or opening sockets.

The caller checks resolved paths, lane ownership/health and conflicting proxies.
Only flows reaching the TUN with an identifiable process path can be matched.
Windows DNS, loopback and executables at other paths remain outside this scope.
"""
import ntpath
from pathlib import PureWindowsPath
import re

from . import office_names

DEVICE = "RouteBarTun"
# Keep the privileged policy builder independent of the GUI and backend adapters.
_BLOCKED = {
    "routebar.exe", "routebarcli.exe", "mihomo.exe", "verge-mihomo.exe", "clash-verge.exe",
    "clash verge.exe", "tailscale.exe", "tailscaled.exe", "explorer.exe",
    "svchost.exe", "cmd.exe", "powershell.exe", "pwsh.exe",
} | office_names.BLOCKED


def _exe(raw):
    if not isinstance(raw, str) or not re.match(r"^[A-Za-z]:\\", raw):
        raise ValueError("强制分流需要本机应用的完整 .exe 路径。")
    path = PureWindowsPath(raw)
    # Commas separate fields even in a quoted YAML rule. Do not silently
    # normalise aliases here, as the path must match the actual process image.
    if (str(path) != raw or path.suffix.lower() != ".exe"
            or re.search(r'[,<>:"|?*/\x00-\x1f\x7f-\x9f\ud800-\udfff\u2028\u2029]', raw[3:])
            or any(part.endswith((" ", ".")) for part in path.parts[1:])):
        raise ValueError("应用路径含有无法精确匹配的字符，请重新选择应用。")
    # ntpath.isreserved was added in Python 3.13.
    reserved = (ntpath.isreserved(raw) if hasattr(ntpath, "isreserved")
                else any(PureWindowsPath(part).is_reserved() for part in path.parts[1:]))
    if (reserved or path.name.casefold() in _BLOCKED
            or path.parts[1].casefold() == "windows" or "\\windowsapps\\" in raw.casefold()):
        raise ValueError("强制分流不支持系统组件、代理内核或商店应用。")
    return raw


def build_policy(bindings: list[dict]) -> dict:
    """Return a fresh mihomo configuration or reject the entire assignment."""
    if not isinstance(bindings, list) or not bindings:
        raise ValueError("请先为至少一个应用分配线路。")
    seen = set()
    ports = set()
    tcp, reject = [], []
    for row in bindings:
        if not isinstance(row, dict) or row.get("aumid"):
            raise ValueError("强制分流只支持具有完整路径的 .exe 应用。")
        path = _exe(row.get("path"))
        if path.casefold() in seen:
            raise ValueError("同一应用存在重复绑定，请检查分流设置。")
        seen.add(path.casefold())
        port = row.get("port")
        if type(port) is not int or port not in range(17900, 18900, 2) or port in (17952, 17954):
            raise ValueError("应用绑定的入口端口无效，请重新选择线路。")
        ports.add(port)
        tcp.append(f"PROCESS-PATH,{path},Guard{port}")
        reject.append(f"PROCESS-PATH,{path},REJECT")

    return {
        "mode": "rule", "allow-lan": False, "bind-address": "127.0.0.1",
        "find-process-mode": "always", "ipv6": True, "log-level": "silent",
        "external-controller": "", "dns": {"enable": False},
        "profile": {"store-selected": False},
        "tun": {
            "enable": True, "device": DEVICE, "stack": "mixed",
            "auto-route": True, "auto-detect-interface": True,
            # Do not install Windows-wide DNS firewall rules or take over DNS.
            "dns-mode": "disabled", "dns-hijack": [], "strict-route": False,
        },
        "proxies": [
            dict(name=f"Lane{p}", type="http", server="127.0.0.1", port=p, udp=False)
            for p in sorted(ports)
        ],
        # The session controller can isolate one missing or foreign listener
        # without removing the TUN or interrupting the other routes.
        "proxy-groups": [
            dict(name=f"Guard{p}", type="select", proxies=[f"Lane{p}", "REJECT"])
            for p in sorted(ports)
        ],
        # Keep user paths outside the logic expression grammar, e.g. (x86).
        # HTTP cannot carry UDP. Reject remaining selected traffic explicitly
        # instead of relying on the core to skip unsupported proxy protocols.
        "sub-rules": {"RouteBarTCP": tcp},
        "rules": ["SUB-RULE,(NETWORK,tcp),RouteBarTCP", *reject, "MATCH,DIRECT"],
    }
