"""Persistent per-user RouteBar transport locks. Windows 10/11, user-mode WFP.

The only outbound destinations are the assigned IPv4 loopback TCP listener
and, for Antigravity's main executable, its optional adjacent local service.
No PERMIT can override another policy. Install before opening either listener
and before launching any target.
"""
from ctypes import wintypes as w
from dataclasses import replace
import hashlib
import os
from pathlib import Path
from uuid import UUID, uuid5

from . import guard_family, win32, wfp_native as native
from .wfp_native import ARRAY16, BLOB, EQ, GT, LT, NE, SD, U8, U16, U32, Record, WfpError

MAX_FILES = 17

# Windows SDK fwpmu.h: FWPM_LAYER_ALE_* and FWPM_CONDITION_*.
_CONNECT4 = UUID("c38d57d1-05a7-4c33-904f-7fbceee60e82")
_CONNECT6 = UUID("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")
_BIND4 = UUID("1247d66d-0b60-4a15-8d44-7155d0f53a0c")
_BIND6 = UUID("55a650e1-5f0a-4eca-a653-88f53b26aa8c")
_LISTEN4 = UUID("88bb5dad-76d7-4227-9c71-df0a3ed7be7e")
_LISTEN6 = UUID("7ac9de24-17dd-4814-b4bd-a9fbc95a321b")
_APP = UUID("d78e1e87-8644-4ea5-9437-d809ecefc971")
_USER = UUID("af043a0a-b34d-4f86-979c-c90371af6e66")
_PROTOCOL = UUID("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7")
_LOCAL = UUID("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957")
_REMOTE = UUID("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
_LOCAL_PORT = UUID("0c1ba1af-5765-453f-af22-a8f791ac775b")
_REMOTE_PORT = UUID("c35a604d-d22b-4e1a-91b4-68f674ee674b")
_LOOPBACK = 0x7F000001  # WFP uses host order for IPv4 and port conditions.
_NAMESPACE = UUID("615591bc-8097-4d0b-9e53-b9bab7e6e61b")


def _require(value):
    if not value:
        raise WfpError("应用路径或专用入口无效，未更改网络过滤规则。")


def _paths(paths, port, core):
    _require(type(port) is int and 19000 <= port <= 19999)
    _require(not isinstance(paths, (str, bytes)))
    names = tuple(map(os.fspath, paths))
    _require((bool(names) or core is None) and len(names) <= MAX_FILES)
    _require(all(guard_family.valid(p) and guard_family._allowed(Path(p)) for p in names))
    _require(len(set(p.lower() for p in names)) == len(names))
    if core is not None:
        core = os.fspath(core)
        _require(guard_family.valid(core) and Path(core).name.lower() == "routebar.exe")
    return sorted(names, key=str.lower), core


def _file_id(path, *, cleanup=False):
    drive_type = win32._api(win32.k32, "GetDriveTypeW", w.UINT, w.LPCWSTR)
    _require(drive_type(Path(path).anchor) == 3)
    if cleanup:
        # FwpmGetAppIdFromFileName requires an existing file. For removal only,
        # reconstruct the original local NT path without traversing stale links.
        return (win32.native_path(path) + "\0").encode("utf-16le")
    return native.app_id(path)


def _service(paths, service):
    if service is None:
        return None, None
    _require(isinstance(service, (list, tuple)) and len(service) == 2)
    main, server = map(os.fspath, service)
    _require(guard_family.valid(main) and guard_family.valid(server))
    _require(Path(main).name.lower() == "antigravity.exe")
    _require(Path(server) == Path(main).parent / "resources" / "bin" / "language_server.exe")
    reviewed = {p.lower(): p for p in paths}
    _require(main.lower() in reviewed and server.lower() in reviewed)
    return reviewed[main.lower()], reviewed[server.lower()]


def _policy(paths, port, core, *, cleanup=False, service=None):
    """core=None builds keys for read-only collision detection without file access."""
    paths, core = _paths(paths, port, core)
    main, server = _service(paths, service)
    sid = win32.user_sid()
    group = f"RouteBar Lock v1 / {port}"
    entry = uuid5(_NAMESPACE, group)
    sub = uuid5(entry, "layer")
    identity = "\0".join([group, sid, (core or "").lower(), *(p.lower() for p in paths)])
    tag = hashlib.sha256(identity.encode()).digest()
    records = [Record("SubLayer", sub, group, tag, weight=0xE000 + port - 19000)]

    def block(scope, role, layer, *conditions):
        records.append(Record("Filter", uuid5(scope, role), f"{group} / {role}", tag,
                              layer=layer, sublayer=sub, conditions=conditions))

    owner = (_USER, EQ, SD, native.user_match(sid))
    other = (_USER, EQ, SD, native.user_match(sid, other=True))
    tcp = (_PROTOCOL, EQ, U8, 6)
    for path in paths:
        # Keys deliberately exclude the port: a second binding must conflict
        # rather than silently changing the same user's application policy.
        scope = uuid5(_NAMESPACE, sid + "\0" + path.lower())
        app = (_APP, EQ, BLOB, path)
        block(scope, "protocol", _CONNECT4, app, owner, (_PROTOCOL, NE, U8, 6))
        block(scope, "address", _CONNECT4, app, owner, (_REMOTE, NE, U32, _LOOPBACK))
        if path == main:
            # The previous "port" key remains the collision anchor for this
            # app. Separate blocks leave exactly two adjacent TCP ports.
            block(scope, "port", _CONNECT4, app, owner, (_REMOTE_PORT, LT, U16, port))
            block(scope, "port-upper", _CONNECT4, app, owner, (_REMOTE_PORT, GT, U16, port + 1))
        else:
            block(scope, "port", _CONNECT4, app, owner, (_REMOTE_PORT, NE, U16, port))
        block(scope, "ipv6", _CONNECT6, app, owner)

    mapped = b"\0" * 10 + b"\xff\xff"
    addresses = (
        (_BIND4, _LISTEN4, U32, _LOOPBACK), (_BIND4, _LISTEN4, U32, 0),
        (_BIND6, _LISTEN6, ARRAY16, bytes(16)),
        (_BIND6, _LISTEN6, ARRAY16, mapped + bytes(4)),
        (_BIND6, _LISTEN6, ARRAY16, mapped + _LOOPBACK.to_bytes(4, "big")),
    )
    def reserve(scope, number, listener):
        # No other account may use the endpoint. Reserve the loopback address
        # and wildcard binds, leaving unrelated interfaces unaffected.
        block(scope, "foreign-client", _CONNECT4, other, tcp, (_REMOTE, EQ, U32, _LOOPBACK),
              (_REMOTE_PORT, EQ, U16, number))
        local_port = (_LOCAL_PORT, EQ, U16, number)
        not_listener = (_APP, NE, BLOB, listener)
        for i, (bind, listen, kind, addr) in enumerate(addresses):
            local = (_LOCAL, EQ, kind, addr)
            for role, condition in (("exe", not_listener), ("account", other)):
                block(scope, f"bind-{i}-{role}", bind, local_port, local, tcp, condition)
                # AUTH_LISTEN is TCP-only and has no IP_PROTOCOL field.
                block(scope, f"listen-{i}-{role}", listen, local_port, local, condition)

    reserve(entry, port, core)
    if server:
        # Share reservation keys with a normal ingress on the same number.
        # An existing binding must cause a conflict in either installation order.
        reserve(uuid5(_NAMESPACE, f"RouteBar Lock v1 / {port + 1}"), port + 1, server)
    if core is None:
        return records

    # Resolve the same path only once. Refuse to install anything that could
    # not later be matched exactly after an uninstall or a file move.
    ids = {p: _file_id(p, cleanup=True) for p in [*paths, core]}
    if not cleanup:
        for path, saved in ids.items():
            _require(_file_id(path) == saved)
    return [replace(item, conditions=tuple(
        (field, op, kind, ids[value] if field == _APP else value)
        for field, op, kind, value in item.conditions)) for item in records]


def _existing(engine, records):
    return [row for row in records if engine.has(row.kind, row.key, row)]


def present(paths, port):
    """Any object, including partial or conflicting installations. Errors propagate."""
    try:
        records = _policy(paths, port, None)
        with native.engine() as engine:
            return any(engine.has(row.kind, row.key) for row in records)
    except (OSError, TypeError) as exc:
        raise WfpError("无法读取 Windows 网络过滤规则。") from exc


def verify(paths, port, core, *, service=None):
    """Fail closed on any conflict, unavailable executable or unreadable object."""
    try:
        _require(core is not None)
        records = _policy(paths, port, core, service=service)
        with native.engine() as engine:
            return _existing(engine, records) == records
    except (OSError, ValueError, TypeError):
        return False


def _change(paths, port, core, *, enable, service=None):
    try:
        _require(core is not None)
        records = _policy(paths, port, core, cleanup=not enable, service=service)
        with native.engine(write=True) as engine:
            found = _existing(engine, records)
            if enable:
                keys = {row.key for row in found}
                for row in records:
                    if row.key not in keys:
                        engine.add(row)
                if _existing(engine, records) != records:
                    raise WfpError("未能核验全部专用入口规则。")
            else:
                # Validate the whole set before removing any object. BFE will
                # reject a sublayer deletion if an unknown rule uses it.
                for row in reversed(found):
                    engine.delete(row)
                if _existing(engine, records):
                    raise WfpError("专用入口规则清理未完成。")
    except (OSError, TypeError) as exc:
        raise WfpError("无法更新 Windows 网络过滤规则。") from exc


def install(paths, port, core, *, service=None):
    """Install or repair this exact group in one BFE write transaction."""
    _change(paths, port, core, enable=True, service=service)


def remove(paths, port, core, *, service=None):
    """Idempotently remove only matching RouteBar objects, including partial sets."""
    _change(paths, port, core, enable=False, service=service)


def upgrade(paths, port, core, *, service):
    """Convert a complete single-port group to a verified pair in one transaction."""
    try:
        _require(core is not None and service is not None)
        paths, core = _paths(paths, port, core)
        old = _policy(paths, port, core)
        new = _policy(paths, port, core, service=service)
        previous = {row.key: row for row in old}
        additions = [row for row in new if row.key not in previous]
        changed = [row for row in new if row.key in previous and row != previous[row.key]]
        _require(len(changed) == 1 and additions)
        with native.engine(write=True) as engine:
            if _existing(engine, additions):
                # A partial migration, conflicting reservation or mismatched
                # original port block must never be repaired as an upgrade.
                _require(_existing(engine, new) == new)
                return
            _require(_existing(engine, old) == old)
            for row in additions:
                engine.add(row)
            engine.delete(previous[changed[0].key])
            engine.add(changed[0])
            _require(_existing(engine, new) == new)
    except (OSError, TypeError) as exc:
        raise WfpError("无法升级专用入口的网络过滤规则。") from exc
