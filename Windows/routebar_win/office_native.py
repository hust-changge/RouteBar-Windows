"""Passive Windows observations. Never open a tunnel, application or network connection."""
import ctypes as c
from ctypes import wintypes as w
import ipaddress
import re
import socket
from typing import NamedTuple

from . import win32


class Adapter(NamedTuple):
    v4: int
    v6: int
    up: bool
    dns: bool


def client_running():
    # Toolhelp already has image names. Do not open handles to other apps.
    snap = win32.Snapshot(2, 0)
    if snap in (None, w.HANDLE(-1).value):
        raise OSError("process snapshot unavailable")
    try:
        entry = win32._Entry(size=c.sizeof(win32._Entry))
        more = win32.First(snap, c.byref(entry))
        while more:
            if entry.name.casefold() == "corplink.exe":
                return True
            more = win32.Next(snap, c.byref(entry))
        if c.get_last_error() != 18:  # ERROR_NO_MORE_FILES
            raise OSError("incomplete process snapshot")
        return False
    finally:
        win32.CloseHandle(snap)


class _ServiceStatus(c.Structure):
    _fields_ = [("kind", w.DWORD), ("state", w.DWORD), ("remaining", w.DWORD * 5)]


_open_scm = win32._api(win32.adv, "OpenSCManagerW", w.HANDLE, w.LPCWSTR, w.LPCWSTR, w.DWORD)
_open_service = win32._api(win32.adv, "OpenServiceW", w.HANDLE, w.HANDLE, w.LPCWSTR, w.DWORD)
_query = win32._api(win32.adv, "QueryServiceStatus", w.BOOL, w.HANDLE, c.POINTER(_ServiceStatus))
_close = win32._api(win32.adv, "CloseServiceHandle", w.BOOL, w.HANDLE)


def service_running():
    # A running watcher or MDM alone does not establish the data service is up.
    manager = _open_scm(None, None, 1)  # SC_MANAGER_CONNECT
    if not manager:
        raise OSError("service manager unavailable")
    try:
        service = _open_service(manager, "com.volcengine.corplink.service", 4)  # SERVICE_QUERY_STATUS
        if not service:
            if c.get_last_error() == 1060:  # ERROR_SERVICE_DOES_NOT_EXIST
                return False
            raise OSError("service unavailable")
        try:
            result = _ServiceStatus()
            if not _query(service, c.byref(result)):
                raise OSError("service query failed")
            return result.state == 4  # SERVICE_RUNNING
        finally:
            _close(service)
    finally:
        _close(manager)


class _Adapter(c.Structure):
    # IP_ADAPTER_ADDRESSES_LH prefix through Ipv6IfIndex (iptypes.h).
    _fields_ = [("length", w.ULONG), ("v4", w.ULONG), ("next", c.c_void_p),
                ("name", c.c_void_p), ("unicast", c.c_void_p), ("anycast", c.c_void_p),
                ("multicast", c.c_void_p), ("dns", c.c_void_p), ("suffix", c.c_void_p),
                ("description", c.c_wchar_p), ("friendly", c.c_wchar_p),
                ("mac", c.c_ubyte * 8), ("mac_size", w.ULONG), ("flags", w.ULONG),
                ("mtu", w.ULONG), ("kind", w.ULONG), ("state", w.ULONG), ("v6", w.ULONG)]


class _Dns(c.Structure):
    _fields_ = [("length", w.ULONG), ("reserved", w.ULONG), ("next", c.c_void_p),
                ("address", c.c_void_p), ("size", c.c_int)]


_list = win32._api(win32.iphlp, "GetAdaptersAddresses", w.ULONG, w.ULONG, w.ULONG,
                   c.c_void_p, c.c_void_p, c.POINTER(w.ULONG))
_MARKER = re.compile(r"^(?:corplink|飞连)(?:$|[\s_-])", re.I)
_TUNNEL = re.compile(r"(?:\b(?:tap|tun|wintun|vpn|tunnel)\b|虚拟网卡|隧道)", re.I)
_PLACEHOLDER = ipaddress.ip_network("fec0:0:0:ffff::/96")


def _labelled(friendly, description, kind):
    # Don't identify a regular Wi-Fi/Ethernet interface by a user-chosen alias alone.
    return bool(_MARKER.match(description) or
                (_MARKER.match(friendly) and (kind in (23, 131) or _TUNNEL.search(description)
                                              or _TUNNEL.search(friendly))))


def _rows(buf, ptr, kind):
    start, stop = c.addressof(buf), c.addressof(buf) + c.sizeof(buf)
    seen = set()
    while ptr:
        if ptr in seen or not start <= ptr <= stop - c.sizeof(kind):
            raise OSError("invalid adapter table")
        seen.add(ptr)
        row = kind.from_address(ptr)
        if row.length < c.sizeof(kind):
            raise OSError("unexpected adapter layout")
        yield row
        ptr = row.next


def _dns_set(buf, ptr):
    start, stop = c.addressof(buf), c.addressof(buf) + c.sizeof(buf)
    for dns in _rows(buf, ptr, _Dns):
        if not dns.address or dns.size < 2 or not start <= dns.address <= stop - dns.size:
            raise OSError("invalid DNS record")
        family = c.c_ushort.from_address(dns.address).value
        if family == socket.AF_INET and dns.size >= 16:
            ip = ipaddress.ip_address(c.string_at(dns.address + 4, 4))
        elif family == socket.AF_INET6 and dns.size >= 28:
            ip = ipaddress.ip_address(c.string_at(dns.address + 8, 16))
        else:
            continue
        if not ip.is_unspecified and not ip.is_multicast and ip not in _PLACEHOLDER:
            return True
    return False


def adapters():
    """Only labelled CorpLink adapters. Do not associate a generic TAP by coincidence."""
    size = w.ULONG(15 * 1024)
    for _ in range(3):
        if not 0 < size.value <= 16 * 1024 * 1024:
            break
        buf = c.create_string_buffer(size.value)
        # Skip unicast, anycast, multicast. Keep DNS and friendly names.
        result = _list(socket.AF_UNSPEC, 7, None, buf, c.byref(size))
        if result == 111:  # ERROR_BUFFER_OVERFLOW after an interface change
            continue
        if result:
            break
        found = []
        for row in _rows(buf, c.addressof(buf), _Adapter):
            if not _labelled(row.friendly or "", row.description or "", row.kind):
                continue
            up = row.state == 1  # IfOperStatusUp
            found.append(Adapter(row.v4, row.v6, up, up and _dns_set(buf, row.dns)))
        return found
    raise OSError("adapter snapshot unavailable")
