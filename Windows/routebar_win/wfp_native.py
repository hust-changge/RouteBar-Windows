"""Minimal Windows SDK fwpmu.h bindings for RouteBar's block-only ALE policy.

All keys are supplied by wfp.py. No generic permit, enumeration or wildcard
deletion is exposed. Pointers returned by BFE never leave the read scope.
"""
from contextlib import contextmanager
import ctypes as c
from ctypes import wintypes as w
from dataclasses import dataclass
from uuid import UUID

from . import win32


class WfpError(ValueError):
    pass


def _check(status, operation="Windows 网络过滤操作"):
    if status:
        raise WfpError(f"{operation}失败（0x{status:08X}）。")


def _require(ok):
    if not ok:
        raise WfpError("Windows 网络过滤规则内容不匹配，已拒绝操作。")


# fwptypes.h: FWP_DATA_TYPE, FWP_MATCH_TYPE and FWP_ACTION_TYPE.
U8, U16, U32, U64, ARRAY16, BLOB, SD = 1, 2, 3, 4, 11, 12, 14
EQ, GT, LT, NE = 0, 1, 2, 10
_BLOCK = 0x1001
_PERSISTENT = 1
_INDEXED = 0x40  # BFE may automatically index filters during insertion.
_MAX_WEIGHT = (1 << 64) - 1
_NUMERIC = {U8: "u8", U16: "u16", U32: "u32"}
_P = c.POINTER
_Word, _Dword, _Qword = c.c_uint16, c.c_uint32, c.c_uint64
_Array16 = c.c_ubyte * 16


class _Guid(c.Structure):
    _fields_ = [("d1", _Dword), ("d2", _Word), ("d3", _Word), ("d4", c.c_ubyte * 8)]

    @classmethod
    def of(cls, key):
        return cls.from_buffer_copy(key.bytes_le)

    def key(self):
        return UUID(bytes_le=bytes(self))


class _Blob(c.Structure):
    _fields_ = [("size", _Dword), ("data", _P(c.c_ubyte))]

    @classmethod
    def of(cls, data):
        return cls(len(data), (c.c_ubyte * len(data)).from_buffer_copy(data))

    def read(self):
        _require(self.data and 0 < self.size <= 65536)
        return c.string_at(self.data, self.size)


class _Data(c.Union):
    _fields_ = [("u8", c.c_uint8), ("u16", _Word), ("u32", _Dword), ("u64", _P(_Qword)),
                ("addr", _P(_Array16)), ("blob", _P(_Blob))]


class _Value(c.Structure):
    _fields_ = [("type", _Dword), ("data", _Data)]

    @classmethod
    def of(cls, kind, value):
        if kind in (BLOB, SD):
            return cls(kind, _Data(blob=c.pointer(_Blob.of(value))))
        if kind == ARRAY16:
            return cls(kind, _Data(addr=c.pointer(_Array16.from_buffer_copy(value))))
        if kind == U64:
            return cls(kind, _Data(u64=c.pointer(_Qword(value))))
        _require(kind in _NUMERIC)
        return cls(kind, _Data(**{_NUMERIC[kind]: value}))

    def read(self):
        if self.type in (BLOB, SD) and self.data.blob:
            return self.data.blob.contents.read()
        if self.type == ARRAY16 and self.data.addr:
            return bytes(self.data.addr.contents)
        if self.type == U64 and self.data.u64:
            return self.data.u64.contents.value
        _require(self.type in _NUMERIC)
        return getattr(self.data, _NUMERIC[self.type])


class _Condition(c.Structure):
    _fields_ = [("field", _Guid), ("match", _Dword), ("value", _Value)]

    def read(self):
        return self.field.key(), self.match, self.value.type, self.value.read()


class _Display(c.Structure):
    _fields_ = [("name", w.LPWSTR), ("description", w.LPWSTR)]


class _Action(c.Structure):
    _fields_ = [("type", _Dword), ("key", _Guid)]


class _Context(c.Union):
    _fields_ = [("raw", _Qword), ("key", _Guid)]


_HEADER = [("key", _Guid), ("display", _Display), ("flags", _Dword)]


class _SubLayer(c.Structure):
    _fields_ = _HEADER + [("provider", _P(_Guid)), ("data", _Blob), ("weight", _Word)]


class _Filter(c.Structure):
    _fields_ = _HEADER + [
        ("provider", _P(_Guid)), ("data", _Blob), ("layer", _Guid), ("sublayer", _Guid),
        ("weight", _Value), ("count", _Dword), ("conditions", _P(_Condition)),
        ("action", _Action), ("context", _Context), ("reserved", _P(_Guid)),
        ("id", _Qword), ("effective", _Value),
    ]


# Only the exact object-not-found result means absent. Access-denied is fatal.
_TYPES = {"SubLayer": (_SubLayer, 0x80320007), "Filter": (_Filter, 0x80320003)}


@dataclass(frozen=True)
class Record:
    kind: str
    key: UUID
    name: str
    tag: bytes
    weight: int = 0
    layer: UUID | None = None
    sublayer: UUID | None = None
    conditions: tuple = ()

    def native(self):
        obj = _TYPES[self.kind][0]()
        obj.key = _Guid.of(self.key)
        obj.flags = _PERSISTENT
        obj.display = _Display(self.name, self.tag.hex())
        # No providerKey: there is no registered Windows service whose startup
        # state should determine whether BFE loads this persistent protection.
        if self.kind == "SubLayer":
            obj.weight = self.weight
        if self.kind == "Filter":
            _require(self.conditions)
            obj.layer, obj.sublayer = _Guid.of(self.layer), _Guid.of(self.sublayer)
            obj.weight = _Value.of(U64, _MAX_WEIGHT)
            obj.action.type = _BLOCK
            obj.count = len(self.conditions)
            obj.conditions = (_Condition * obj.count)(*(
                _Condition(_Guid.of(key), op, _Value.of(kind, value))
                for key, op, kind, value in self.conditions))
        return obj

    def confirm(self, obj):
        flags = obj.flags & ~_INDEXED if self.kind == 'Filter' else obj.flags
        _require(obj.key.key() == self.key and flags == _PERSISTENT and
                 obj.display.name == self.name and obj.display.description == self.tag.hex())
        _require(not obj.provider and obj.data.size == 0)
        if self.kind == "SubLayer":
            _require(obj.weight == self.weight)
            return
        _require(obj.layer.key() == self.layer and obj.sublayer.key() == self.sublayer
                 and obj.action.type == _BLOCK and obj.context.raw == 0
                 and obj.weight.type == U64 and obj.weight.read() == _MAX_WEIGHT
                 and obj.conditions and obj.count == len(self.conditions))
        if obj.effective.type:  # computed by BFE, may be empty before commit
            _require(obj.effective.type == U64 and obj.effective.read() == _MAX_WEIGHT)
        # BFE can reorder fields, but no omitted or additional condition is valid.
        _require(sorted(obj.conditions[i].read() for i in range(obj.count)) == sorted(self.conditions))


_dll = c.WinDLL("fwpuclnt.dll", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
_Void = c.c_void_p


def _api(name, *args):
    return win32._api(_dll, "Fwpm" + name + "0", _Dword, *args)


_open = _api("EngineOpen", w.LPCWSTR, _Dword, _Void, _Void, _P(w.HANDLE))
_close = _api("EngineClose", w.HANDLE)
_begin = _api("TransactionBegin", w.HANDLE, _Dword)
_commit = _api("TransactionCommit", w.HANDLE)
_abort = _api("TransactionAbort", w.HANDLE)
_app_id = _api("GetAppIdFromFileName", w.LPCWSTR, _P(_P(_Blob)))
_free = win32._api(_dll, "FwpmFreeMemory0", None, _Void)
_get, _add, _delete = {}, {}, {}
for _kind, (_type, _) in _TYPES.items():
    _get[_kind] = _api(_kind + "GetByKey", w.HANDLE, _P(_Guid), _P(_P(_type)))
    _add[_kind] = _api(_kind + "Add", w.HANDLE, _P(_type), _Void, *([_P(_Qword)] if _kind == "Filter" else []))
    _delete[_kind] = _api(_kind + "DeleteByKey", w.HANDLE, _P(_Guid))


def app_id(path):
    data = _P(_Blob)()
    _check(_app_id(path, c.byref(data)))
    try:
        return data.contents.read()
    finally:
        _free(c.byref(data))


def _descriptor(sddl):
    convert = win32._api(win32.adv, "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                         w.BOOL, w.LPCWSTR, _Dword, _P(_Void), _P(_Dword))
    sd, size = _Void(), _Dword()
    win32._check(convert(sddl, 1, c.byref(sd), c.byref(size)))
    return sd, size.value


def user_match(sid, *, other=False):
    # At ALE_USER_ID an access check for FWP_ACTRL_MATCH_FILTER (0x1)
    # determines whether the condition matches, not the network action.
    acl = f"(D;;0x1;;;{sid})(A;;0x1;;;WD)" if other else f"(A;;0x1;;;{sid})"
    sd, length = _descriptor("D:" + acl)
    try:
        return c.string_at(sd, length)
    finally:
        win32.LocalFree(sd)


def _security():
    # The ordinary GUI may read its own objects by key, never amend or link them.
    # FWPM_ACTRL_READ = 0x80. Do not change the engine/container security policy.
    sid = win32.user_sid()
    return _descriptor(f"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x80;;;{sid})")[0]


class Engine:
    def __init__(self, handle, sd):
        self.handle, self.sd = handle, sd

    def has(self, kind, key, expected=None):
        cls, missing = _TYPES[kind]
        data = _P(cls)()
        status = _get[kind](self.handle, c.byref(_Guid.of(key)), c.byref(data))
        if status == missing:
            return False
        _check(status, f"读取网络过滤对象 {kind}")
        try:
            if expected:
                try:
                    expected.confirm(data.contents)
                except WfpError as error:
                    raise WfpError(f"{expected.name} {error}") from error
            return True
        finally:
            _free(c.byref(data))

    def add(self, record):
        _require(self.sd)
        obj = record.native()
        args = (None,) if record.kind == "Filter" else ()
        _check(_add[record.kind](self.handle, c.byref(obj), self.sd, *args), f"添加 {record.name}")

    def delete(self, record):
        _require(self.sd)
        _check(_delete[record.kind](self.handle, c.byref(_Guid.of(record.key))), f"删除 {record.name}")


@contextmanager
def engine(*, write=False):
    handle = w.HANDLE()
    _check(_open(None, 10, None, None, c.byref(handle)))  # local RPC_C_AUTHN_WINNT
    sd = None
    try:
        if write:
            sd = _security()
            _check(_begin(handle, 0))
        try:
            yield Engine(handle, sd)
            if write:
                _check(_commit(handle))
        except BaseException:
            if write:
                _abort(handle)
            raise
    finally:
        if sd:
            win32.LocalFree(sd)
        _close(handle)
