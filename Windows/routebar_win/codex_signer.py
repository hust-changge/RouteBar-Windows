"""Local Authenticode publisher verification for dedicated Codex executables.

No shell, certificate download, CRL or OCSP request. This checks the embedded
signature against the local trust store, not current revocation status.
"""
import ctypes
from ctypes import wintypes as w
from functools import lru_cache
import uuid

from .win32 import _api, crypt


class _File(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("path", w.LPCWSTR), ("handle", w.HANDLE), ("subject", w.LPVOID)]


class _Trust(ctypes.Structure):
    _fields_ = [
        ("size", w.DWORD), ("policy", w.LPVOID), ("client", w.LPVOID),
        ("ui", w.DWORD), ("revocation", w.DWORD), ("choice", w.DWORD),
        ("file", ctypes.POINTER(_File)), ("action", w.DWORD), ("state", w.HANDLE),
        ("url", w.LPCWSTR), ("flags", w.DWORD), ("context", w.DWORD), ("signature", w.LPVOID),
    ]


# Only the prefixes of the provider's read-only certificate and signer records.
class _Certificate(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("context", w.LPVOID)]


class _Signer(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("time", w.FILETIME), ("count", w.DWORD),
                ("chain", ctypes.POINTER(_Certificate))]


# X.520 organizationName, under the X.500 attributeType object identifier.
_X500_ATTRIBUTE = b"2.5.4"
_ORGANIZATION_NAME = _X500_ATTRIBUTE + b".10"
_wintrust = ctypes.WinDLL("wintrust")
_verify = _api(_wintrust, "WinVerifyTrust", w.LONG, w.HWND, w.LPVOID, ctypes.POINTER(_Trust))
_provider = _api(_wintrust, "WTHelperProvDataFromStateData", w.LPVOID, w.HANDLE)
_signer = _api(_wintrust, "WTHelperGetProvSignerFromChain", ctypes.POINTER(_Signer),
               w.LPVOID, w.DWORD, w.BOOL, w.DWORD)
_attr = _api(crypt, "CertGetNameStringW", w.DWORD, w.LPVOID, w.DWORD, w.DWORD, ctypes.c_char_p,
             w.LPWSTR, w.DWORD)
_action = ctypes.create_string_buffer(uuid.UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee").bytes_le)


@lru_cache(maxsize=32)
def _organization(path, identity):
    # WTD_UI_NONE, WTD_CHOICE_FILE, WTD_STATEACTION_VERIFY,
    # WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE.
    file = _File(ctypes.sizeof(_File), str(path))
    trust = _Trust(size=ctypes.sizeof(_Trust), ui=2, choice=1, file=ctypes.pointer(file),
                   action=1, flags=0x1000 | 0x10)
    try:
        if _verify(-1, _action, ctypes.byref(trust)) or not trust.state:
            return ""
        provider = _provider(trust.state)
        signer = provider and _signer(provider, 0, False, 0)
        if not signer or not signer.contents.count or not signer.contents.chain:
            return ""
        # Use the actual verified signer, never an unrelated embedded certificate.
        cert = signer.contents.chain.contents.context
        name = ctypes.create_unicode_buffer(256)
        if cert and _attr(cert, 3, 0, _ORGANIZATION_NAME, name, len(name)) > 1:
            return name.value
        return ""
    finally:
        if trust.state:
            trust.action = 2  # WTD_STATEACTION_CLOSE
            _verify(-1, _action, ctypes.byref(trust))


def organization(path):
    info = path.stat()
    key = info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns
    return _organization(path, key)
