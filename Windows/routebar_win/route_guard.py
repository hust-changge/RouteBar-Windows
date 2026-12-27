"""Read-only Windows route checks before full TUN activation.

Use GetIpForwardTable2 to see split defaults that are invisible in the list
of /0 gateways. Never adjust the priority of an existing interface.
"""
import ctypes as c
from ctypes import wintypes as w
import ipaddress
import socket

from . import win32


class _Sockaddr(c.Union):
    _fields_ = [("family", w.USHORT), ("raw", c.c_ubyte * 28), ("align", w.DWORD)]


class _Prefix(c.Structure):
    _fields_ = [("address", _Sockaddr), ("length", c.c_ubyte)]


class _Route(c.Structure):
    # MIB_IPFORWARD_ROW2 in netioapi.h
    _fields_ = [("luid", c.c_uint64), ("index", w.DWORD), ("prefix", _Prefix),
                ("hop", _Sockaddr), ("site", c.c_ubyte), ("valid", w.DWORD),
                ("preferred", w.DWORD), ("metric", w.DWORD), ("protocol", w.DWORD),
                ("flags", c.c_ubyte * 4), ("age", w.DWORD), ("origin", w.DWORD)]


class _Table(c.Structure):
    _fields_ = [("size", w.DWORD), ("rows", _Route * 1)]


def routes(*, exclude_local=False):
    buf = c.POINTER(_Table)()
    result = win32.iphlp.GetIpForwardTable2(w.USHORT(socket.AF_UNSPEC), c.byref(buf))
    if result or not buf:
        raise OSError("route query failed")
    try:
        count = buf.contents.size
        if not 0 < count < 1_000_000 or c.sizeof(_Route) != 104:
            raise OSError("route table layout")
        entries = (_Route * count).from_address(c.addressof(buf.contents) + _Table.rows.offset)
        found = []
        for row in entries:
            if not row.valid or (exclude_local and row.protocol == 2):  # MIB_IPPROTO_LOCAL
                continue
            addr = row.prefix.address
            if addr.family == socket.AF_INET:
                packed = bytes(addr.raw[4:8])
            elif addr.family == socket.AF_INET6:
                packed = bytes(addr.raw[8:24])
            else:
                raise OSError("unexpected route family")
            found.append((ipaddress.ip_network((packed, row.prefix.length), strict=False), row.index))
        return found
    finally:
        win32.iphlp.FreeMibTable(buf)


def conflict(entries):
    # Other clients commonly install two half-defaults, or a collection of
    # quarter-defaults, leaving the original physical default in place.
    defaults = {4: set(), 6: set()}
    for net, index in entries:
        if not net.prefixlen:
            defaults[net.version].add(index)
        elif net.prefixlen <= 2 or (net.version == 6 and net == ipaddress.ip_network("2000::/3")):
            return "检测到现有 VPN 或其他上游正在接管大范围路由。为保留原出口，未开启全网 TUN。"
    if len(defaults[4]) != 1 or len(defaults[6]) > 1:
        return "默认路由缺失或存在多个上游，未开启全网 TUN。"
    if defaults[6] and defaults[4] != defaults[6]:
        return "IPv4 和 IPv6 默认出口不同，未开启全网 TUN。"
    return ""


def full_tun_conflict(entries, adapters):
    if adapters is None:
        return "无法确认飞连网卡状态，未开启全网 TUN。"
    if any(adapter.up for adapter in adapters):
        return "飞连网卡正在使用。为保留企业网络，未开启全网 TUN。"
    return conflict(entries)


def reason():
    try:
        from . import office_native
        return full_tun_conflict(routes(), office_native.adapters())
    except (OSError, ValueError, OverflowError):
        return "无法确认 Windows 网络路由，未开启全网 TUN。"


def alias(index):
    luid, text = c.c_uint64(), c.create_unicode_buffer(257)
    if (not index or win32.iphlp.ConvertInterfaceIndexToLuid(w.DWORD(index), c.byref(luid))
            or win32.iphlp.ConvertInterfaceLuidToAlias(c.byref(luid), text, c.c_size_t(len(text)))
            or not text.value):
        raise OSError("original interface not found")
    return text.value
