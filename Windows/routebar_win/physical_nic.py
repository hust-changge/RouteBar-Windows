"""Read-only IP Helper observations and one explicitly bound IPv4 TCP connection."""
import ctypes as c
from ctypes import wintypes as w
import hashlib
import ipaddress
import math
import re
import socket
import struct
from typing import NamedTuple

from . import win32
from .physical_bridge import is_public_ipv4
from .route_guard import _Route, _Sockaddr


# netioapi.h. Keep the full stride, including unused fields, for table iteration.
class _Interface(c.Structure):
    _fields_ = [("luid", c.c_uint64), ("index", w.DWORD), ("guid", c.c_ubyte * 16),
                ("alias", w.WCHAR * 257), ("description", w.WCHAR * 257),
                ("address_length", w.DWORD), ("addresses", c.c_ubyte * 64),
                ("mtu", w.DWORD), ("kind", w.DWORD), ("tunnel", w.DWORD),
                ("medium", w.DWORD), ("physical", w.DWORD), ("access", w.DWORD),
                ("direction", w.DWORD), ("flags", c.c_ubyte), ("oper", w.DWORD),
                ("admin", w.DWORD), ("media", w.DWORD), ("network", c.c_ubyte * 16),
                ("connection", w.DWORD), ("counters", c.c_uint64 * 20)]


class _Unicast(c.Structure):
    _fields_ = [("address", _Sockaddr), ("luid", c.c_uint64), ("index", w.DWORD),
                ("origin", w.DWORD), ("suffix", w.DWORD), ("valid", w.DWORD),
                ("preferred", w.DWORD), ("prefix", c.c_ubyte), ("skip", c.c_ubyte),
                ("dad", w.DWORD), ("scope", w.DWORD), ("created", c.c_uint64)]


# Private function objects so setting signatures cannot change another reader's calls.
_dll = c.WinDLL("iphlpapi")
_out = c.POINTER(c.c_void_p)
_interfaces = win32._api(_dll, "GetIfTable2", w.DWORD, _out)
_unicast = win32._api(_dll, "GetUnicastIpAddressTable", w.DWORD, w.USHORT, _out)
_forward = win32._api(_dll, "GetIpForwardTable2", w.DWORD, w.USHORT, _out)
_free = win32._api(_dll, "FreeMibTable", None, c.c_void_p)
_best = win32._api(_dll, "GetBestRoute2", w.DWORD, c.POINTER(c.c_uint64), w.DWORD,
                   c.POINTER(_Sockaddr), c.POINTER(_Sockaddr), w.DWORD,
                   c.POINTER(_Route), c.POINTER(_Sockaddr))
_IP_UNICAST_IF = getattr(socket, "IP_UNICAST_IF", 31)
_VIRTUAL = re.compile(r"virtual|vpn|wintun|wireguard|hyper-v|vmware|vmnet|vbox|virtio|loopback|"
                      r"corplink|feilian|tailscale|zerotier|anyconnect|飞连|虚拟|回环|隧道|"
                      r"(?:^|[^a-z])(?:tap|tun)(?:nel|windows|[^a-z]|$)", re.I)
_UNKNOWN = "无法确认 Windows 网卡或路由状态，已拒绝连接。"
_MANAGED = "检测到 VPN、大范围路由或无法确认的默认出口，已拒绝连接。"
_SPECIAL = "目标使用专用路由或无法确认物理默认出口，已拒绝连接。"
_MISSING = "未找到所选物理网卡，请重新选择。"
_CHANGED = "连接期间网络状态已变化，已关闭连接。"
_GATEWAY = "物理网卡没有可确认的 IPv4 默认网关。"


class _Link(NamedTuple):
    luid: int
    index: int


class _Adapter(NamedTuple):
    id: str
    name: str
    link: _Link
    up: bool


class _Path(NamedTuple):
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    link: _Link
    gateway: ipaddress.IPv4Address | ipaddress.IPv6Address


class _State(NamedTuple):
    adapters: dict[str, _Adapter]
    sources: dict[_Link, list[ipaddress.IPv4Interface]]
    local: set[ipaddress.IPv4Address]
    routes: frozenset[_Path]
    blocked: str


class _Denied(ValueError):
    """Only static, safe messages may cross the public boundary."""


def _rows(query, kind, *args):
    # All three MIB tables have a ULONG count and an 8-byte aligned first row.
    if (c.sizeof(_Interface), c.sizeof(_Unicast), c.sizeof(_Route)) != (1352, 80, 104):
        raise OSError
    ptr = c.c_void_p()
    if query(*args, c.byref(ptr)) or not ptr.value:
        raise OSError
    try:
        count = w.DWORD.from_address(ptr.value).value
        if count > 1_000_000 or c.alignment(kind) != 8:
            raise OSError
        rows = (kind * count).from_address(ptr.value + 8)
        return type(rows).from_buffer_copy(rows)
    finally:
        _free(ptr)


def _adapter(row):
    # Only NdisPhysicalMedium802_3, WirelessLan or Native802_11, with
    # HardwareInterface and ConnectorPresent, no FilterInterface or EndPointInterface.
    if (row.tunnel or row.flags & 0x87 != 0x05 or row.access != 2 or row.direction
            or not (row.kind == 6 and row.physical == 14 and row.medium == 0
                    or row.kind == 71 and row.physical in (1, 9) and row.medium in (0, 16))
            or _VIRTUAL.search(row.alias) or _VIRTUAL.search(row.description)):
        return None
    guid = bytes(row.guid)
    if not (row.alias and any(guid) and row.luid and row.index):
        raise OSError
    key = "nic_" + hashlib.sha256(guid).hexdigest()[:16]
    up = row.oper == row.admin == row.media == 1 and not row.flags & 0x78
    return _Adapter(key, row.alias, _Link(row.luid, row.index), up)


def _ip(addr):
    if addr.family == socket.AF_INET:
        return ipaddress.IPv4Address(bytes(addr.raw[4:8]))
    if addr.family == socket.AF_INET6:
        return ipaddress.IPv6Address(bytes(addr.raw[8:24]))
    raise OSError


def _usable(ip):
    # A local source/gateway may be private or carrier-grade NAT.
    return (ip.version == 4 and ip.packed[0] != 0 and not ip.is_loopback and not ip.is_link_local
            and not ip.is_multicast and not ip.is_reserved)


def _sources():
    result, local = {}, set()
    for row in _rows(_unicast, _Unicast, socket.AF_INET):
        ip = _ip(row.address)
        if ip.version != 4 or not row.luid or not row.index:
            raise OSError
        # SkipAsSource etc. do not make an assigned address a remote gateway.
        local.add(ip)
        if (row.skip or row.dad != 4 or not row.valid or not row.preferred
                or not 0 < row.prefix < 32 or not _usable(ip)):
            continue
        addr = ipaddress.IPv4Interface((ip, row.prefix))
        if row.prefix < 31 and ip in (addr.network.network_address, addr.network.broadcast_address):
            continue
        result.setdefault(_Link(row.luid, row.index), []).append(addr)
    return result, local


def _path(row):
    net = ipaddress.ip_network((_ip(row.prefix.address), row.prefix.length))
    gateway = _ip(row.hop)
    if not row.valid or not row.index or not row.luid or net.version != gateway.version:
        raise OSError
    return _Path(net, _Link(row.luid, row.index), gateway)


def _conflict(routes, adapters, local):
    physical = {nic.link for nic in adapters.values() if nic.up}
    for path in routes:
        if not path.network.prefixlen:
            if path.link not in physical:
                return _MANAGED
            if path.network.version == 4 and (path.gateway in local or not _usable(path.gateway)):
                return _GATEWAY
    coverage = {4: 0, 6: 0}
    for net in {p.network for p in routes if p.network.prefixlen}:
        if not net.is_multicast and not net.is_link_local:
            # Also fail closed on a split default divided into many small prefixes.
            coverage[net.version] += net.num_addresses
            if coverage[net.version] >= 1 << (net.max_prefixlen - 3):
                return _MANAGED
    return ""


def _snapshot():
    adapters = {}
    try:
        for row in _rows(_interfaces, _Interface):
            nic = _adapter(row)
            if nic:
                if nic.id in adapters or any(a.link.index == nic.link.index
                                             or a.link.luid == nic.link.luid for a in adapters.values()):
                    raise OSError
                adapters[nic.id] = nic
    except Exception:
        return _State({}, {}, set(), frozenset(), _UNKNOWN)
    try:
        sources, local = _sources()
        routes = frozenset(_path(r) for r in _rows(_forward, _Route, socket.AF_UNSPEC) if r.valid)
        return _State(adapters, sources, local, routes, _conflict(routes, adapters, local))
    except Exception:
        return _State(adapters, {}, set(), frozenset(), _UNKNOWN)


def _on_link(address, gateway):
    net = address.network
    return gateway in net and (net.prefixlen == 31 or gateway not in (
        net.network_address, net.broadcast_address))


def _reason(state, nic):
    if not nic.up:
        return "物理网卡未启用或未连接。"
    if state.blocked:
        return state.blocked
    sources = state.sources.get(nic.link)
    if not sources:
        return "物理网卡没有可用的 IPv4 地址。"
    if not any(path.link == nic.link and not path.network.prefixlen and path.network.version == 4
               and any(_on_link(addr, path.gateway) for addr in sources) for path in state.routes):
        return _GATEWAY
    return ""


def list_adapters() -> list[dict]:
    """Return local display names and opaque IDs, including unavailable physical NICs."""
    state = _snapshot()
    result = []
    for nic in state.adapters.values():
        reason = _reason(state, nic)
        result.append(dict(id=nic.id, name=nic.name, available=not reason, reason=reason))
    return result


def _selected(state, adapter_id):
    nic = state.adapters.get(adapter_id) if type(adapter_id) is str else None
    if not nic:
        raise _Denied(_UNKNOWN if state.blocked == _UNKNOWN else _MISSING)
    reason = _reason(state, nic)
    if reason:
        raise _Denied(reason)
    return nic


def require(adapter_id) -> None:
    """Validate local state only. A connection always repeats this check."""
    _selected(_snapshot(), adapter_id)


def _best_route(destination, link=None):
    dst, source, row = _Sockaddr(), _Sockaddr(), _Route()
    dst.family = socket.AF_INET
    dst.raw[4:8] = destination.packed
    luid = c.c_uint64(link.luid) if link else None
    if _best(c.byref(luid) if link else None, 0, None, c.byref(dst), 0,
             c.byref(row), c.byref(source)):
        raise OSError
    return _path(row), _ip(source)


def _plan(adapter_id, destination):
    state = _snapshot()
    nic = _selected(state, adapter_id)
    if destination in state.local or any(p.network.prefixlen and destination in p.network
                                         for p in state.routes):
        raise _Denied(_SPECIAL)
    # Ask Windows without a source/interface constraint first, then constrain
    # to the requested LUID only if both choices are ordinary physical defaults.
    for link in (None, nic.link):
        path, source = _best_route(destination, link)
        if (path not in state.routes or path.network.prefixlen or path.network.version != 4
                or not any(a.ip == source and _on_link(a, path.gateway)
                           for a in state.sources.get(path.link, ()))):
            raise _Denied(_SPECIAL)
        if path.link == nic.link:
            return path, source
    raise _Denied(_SPECIAL)


def _verify(sock, adapter_id, destination, path, source):
    # Winsock sets IP_UNICAST_IF in network order but returns it in host order.
    if (sock.getsockopt(socket.IPPROTO_IP, _IP_UNICAST_IF) != path.link.index
            or sock.getsockname()[0] != str(source)
            or _plan(adapter_id, destination) != (path, source)):
        raise _Denied(_CHANGED)


def connect(adapter_id, ip, port, timeout) -> socket.socket:
    """Connect a numeric public IPv4 endpoint, with no DNS or unbound retry."""
    try:
        if type(ip) not in (str, ipaddress.IPv4Address):
            raise ValueError
        destination = ipaddress.IPv4Address(ip)
        if (not is_public_ipv4(destination) or not _usable(destination)
                or type(port) is not int or not 1 <= port <= 65535
                or type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0):
            raise ValueError
    except (ValueError, OverflowError):
        raise ValueError("请指定有效的公网 IPv4 地址、端口和超时时间。") from None
    sock = None
    try:
        path, source = _plan(adapter_id, destination)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        sock.settimeout(timeout)
        sock.setsockopt(socket.IPPROTO_IP, _IP_UNICAST_IF, struct.pack("!I", path.link.index))
        sock.bind((str(source), 0))
        # Recheck after binding (before any SYN) and after a potentially long handshake.
        _verify(sock, adapter_id, destination, path, source)
        sock.connect((str(destination), port))
        _verify(sock, adapter_id, destination, path, source)
        sock.setblocking(True)
        connected, sock = sock, None
        return connected
    except _Denied:
        raise
    except Exception:
        raise OSError("无法确认目标路由或通过所选物理网卡建立连接。") from None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
