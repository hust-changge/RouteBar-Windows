"""Per-application physical exits. Only materialize the bridge in the owning process."""
from contextlib import contextmanager
import ipaddress
import re
import threading

from . import physical_bridge, physical_nic
from .compat import lanes

ID = r"nic_[0-9a-f]{16}"
KIND = "routebar-adapter"


def validate(spec):
    if (set(spec) - {"name", "listenPort", "adapterID"}
            or not isinstance(spec.get("adapterID"), str) or not re.fullmatch(ID, spec["adapterID"])):
        raise lanes._Error("请选择一张物理网卡。此线路不能同时设置代理、中转或备用节点。")


def adapters():
    """Only pass picker fields to the desktop. A failing driver must not break other lanes."""
    try:
        return [dict(id=r["id"], name=r["name"], available=r["available"] is True, reason=r["reason"])
                for r in physical_nic.list_adapters() if re.fullmatch(ID, r["id"])]
    except (OSError, ValueError, TypeError, KeyError, OverflowError):
        return []


def require(key):
    matches = [a for a in adapters() if a["id"] == key]
    if len(matches) != 1:
        raise lanes._Error("未找到原物理网卡，请检查网卡连接，或重新选择出口。")
    item = matches[0]
    if not item["available"]:
        raise lanes._Error(item["reason"] or "物理网卡暂不可用，已保留原网络。")
    try:
        physical_nic.require(key)
    except (OSError, ValueError, OverflowError):
        raise lanes._Error("网卡或路由已变化，未启用物理线路。请刷新后重试。") from None
    return item


def _marker(key):
    return dict(name="Exit", type=KIND, adapterID=key)


def configure(spec, port):
    validate(spec)
    key = spec["adapterID"]
    item = require(key)
    # No loopback port or password from a previous core may ever be reused.
    meta = dict(name=spec["name"].strip(), physicalExit=True, adapterID=key,
                chain=f"物理网卡 · {item['name']} · IPv4", ip="")
    cfg = lanes._settings(port, [_marker(key)])
    cfg["ipv6"] = False
    return meta, cfg


def ensure_pin(cfg, address):
    if identity(cfg) and ipaddress.ip_address(address).version != 4:
        raise lanes._Error("所选网卡未返回可核验的公网 IPv4，未创建线路。")


def identity(cfg, meta=None):
    proxies = cfg["proxies"]
    marked = any(p.get("type") == KIND for p in proxies)
    if meta is not None and bool(meta.get("physicalExit")) != marked:
        raise ValueError("physical exit mismatch")
    if not marked:
        return None
    key = proxies[0].get("adapterID")
    if (not isinstance(key, str) or not re.fullmatch(ID, key) or proxies != [_marker(key)]
            or cfg["rules"] != lanes._rules() or cfg["ipv6"] is not False
            or cfg["proxy-groups"] != [dict(name="Gate", type="select", proxies=["REJECT", "Exit"])]
            or (meta is not None and (meta["adapterID"] != key or meta.get("relayCount")
                                      or meta.get("nodeExit") or ipaddress.ip_address(meta["ip"]).version != 4))):
        raise ValueError("invalid physical lane")
    return key


@contextmanager
def runtime(key, cfg):
    """Only the runtime copy sent to Mihomo contains the authenticated local endpoint."""
    physical_nic.require(key)
    with physical_bridge.open_bridge(key, physical_nic.connect) as bridge:
        proxy = bridge.proxy
        if (proxy.get("name") != "Exit" or proxy.get("type") != "socks5"
                or proxy.get("server") != lanes.LOOPBACK or not proxy.get("username")
                or not proxy.get("password") or proxy.get("udp") is not False
                or proxy["port"] in (cfg["port"], cfg["port"] + 1) or not bridge.alive()):
            raise lanes._Error("无法安全启动物理网卡线路。")
        yield dict(cfg, proxies=[proxy]), bridge


@contextmanager
def watching(key, bridge, child):
    """End existing streams on a route change, even during a blocked IP check."""
    stopped = threading.Event()

    def watch():
        while not stopped.wait(0.6):
            try:
                if child.poll() is not None:
                    return
                physical_nic.require(key)
                if bridge.alive():
                    continue
            except Exception:
                pass
            # Killing just this lane's child closes its loopback connections.
            # The agent will retry with the original encrypted pin, never rediscover it.
            try:
                child.kill()
            except OSError:
                pass
            return

    watcher = threading.Thread(target=watch, daemon=True, name="RouteBar-adapter-check")
    watcher.start()
    try:
        yield
    finally:
        stopped.set()
        watcher.join(timeout=2)
