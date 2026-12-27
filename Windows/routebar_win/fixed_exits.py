"""Local, account-encrypted fixed exits. No network requests during import."""
import hmac
import ipaddress
import json
import re
import secrets
import stat
from urllib.parse import unquote, urlsplit

from . import compat

_PURPOSE = "windows-fixed-exits-v1"
_MAX = 128
_SESSION = secrets.token_bytes(32)
_BAD = "无法识别固定代理。请检查协议、地址、端口和账号格式。"
_UNREADABLE = "无法读取固定 IP 库。请检查当前 Windows 账户和数据文件，原记录已保留。"
_MISSING = "这个固定出口已移除，请重新选择。"
_MISMATCH = "出口 IP 与已保存的地址不符，未修改原记录。"


def _address(value):
    ip = ipaddress.ip_address(value)
    if ("%" in value or not ip.is_global or ip.is_multicast or ip.is_reserved
            or getattr(ip, "ipv4_mapped", None) or getattr(ip, "is_site_local", False)):
        raise ValueError
    return str(ip)


def _server(value):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        # Require a DNS name. Do not allow short LAN names or legacy numeric
        # IPv4 spellings that a resolver could interpret as a loopback address.
        if ("." not in value or value.endswith((".localhost", ".local", ".internal", ".lan", ".home.arpa"))
                or value == "home.arpa" or re.fullmatch(r"(?:0x[\da-f]+|\d+)", value.rsplit(".", 1)[-1])):
            raise ValueError
        return value
    return _address(value)


def validate(spec):
    """Return only the normalized final-hop fields. Blank IP requires discovery."""
    try:
        hop = compat.lanes._hop(spec)
        host = _server(hop["server"])
    except (AttributeError, ValueError, TypeError, OverflowError):
        raise ValueError("请检查代理协议、公共服务器地址、端口和账号。") from None
    try:
        ip = spec.get("ip", "")
        if not isinstance(ip, str):
            raise ValueError
        ip = _address(ip.strip()) if ip.strip() else ""
    except ValueError:
        raise ValueError("预期公网 IP 须为单个公网地址，也可留空等待核验。") from None
    return dict(kind=hop["type"], host=host, port=hop["port"],
                user=hop.get("username", ""), password=hop.get("password", ""), ip=ip)


def parse(text, kind="", ip=""):
    """Parse provider formats locally. A missing scheme never implies SOCKS5."""
    try:
        if (not isinstance(text, str) or len(text) > 4096 or not text.strip()
                or any(ord(c) < 32 or ord(c) == 127 for c in text)):
            raise ValueError
        text = text.strip()
        scheme = "://" in text
        # Split the first three separators only. Colons and @ are valid in
        # the literal password from a provider's four-field export.
        fields = re.fullmatch(r"(\[[^\]]+\]|[^:@/]+):([0-9]{1,5}):([^:@]+):(.*)", text)
        if not scheme and fields:
            host, raw_port, user, password = fields.groups()
            if host.startswith("[") and ":" not in host:
                raise ValueError
            host = host.strip("[]")
            port = int(raw_port)
        else:
            parsed = urlsplit(text if scheme else "//" + text)
            if (parsed.path not in ("", "/") or "?" in text or "#" in text or "\\" in text
                    or parsed.netloc.count("@") > 1 or not parsed.hostname or not parsed.port
                    or not re.fullmatch(r"(?:\[[^\]]+\]|[^:\[\]\s]+):[0-9]{1,5}", parsed.netloc.rsplit("@", 1)[-1])
                    or ("@" in parsed.netloc and not parsed.username)
                    or (parsed.username and parsed.password is None)
                    or re.search(r"%(?![a-fA-F0-9]{2})", text)):
                raise ValueError
            if scheme:
                if parsed.scheme not in ("http", "socks5") or (kind and kind != parsed.scheme):
                    raise ValueError
                kind = parsed.scheme
            host, port = parsed.hostname, parsed.port
            user = unquote(parsed.username or "", errors="strict")
            password = unquote(parsed.password or "", errors="strict")
    except (ValueError, TypeError, OverflowError):
        raise ValueError(_BAD) from None
    if not kind:
        raise ValueError("这段信息未注明协议，请选择 SOCKS5 或 HTTP。")
    return validate(dict(kind=kind, host=host, port=port, user=user, password=password, ip=ip))


def check_title(value):
    if (not isinstance(value, str) or len(value) > 24 or
            (value and not re.fullmatch(r"[\w ·（）()－-]+", value))):
        raise ValueError("请用简短的名称，不要包含网址、IP 或账号信息。")
    return value.strip()


def _path():
    return compat.DATA / "fixed-exits.json"


def _load():
    path = _path()
    try:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return {}
        if (not stat.S_ISREG(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or info.st_size > 2 * 1024 * 1024):
            raise ValueError
        raw = json.loads(compat._retry(path.read_bytes))
        records = compat.vault.open_sealed(raw, _PURPOSE)
        if not isinstance(records, dict) or len(records) > _MAX:
            raise ValueError
        for key, item in records.items():
            if (not re.fullmatch("[a-f0-9]{16}", key) or not isinstance(item, dict)
                    or set(item) != {"title", "verified", "spec"}
                    or item["title"] != check_title(item["title"]) or type(item["verified"]) is not bool
                    or item["spec"] != validate(item["spec"]) or (item["verified"] and not item["spec"]["ip"])):
                raise ValueError
        return records
    except (ValueError, OSError, TypeError, RecursionError):
        raise ValueError(_UNREADABLE) from None


def _store(records):
    try:
        envelope = compat.vault.seal(records, _PURPOSE)
        if not compat.vault.is_sealed(envelope) or compat.vault.open_sealed(envelope, _PURPOSE) != records:
            raise ValueError
        compat._write(_path(), envelope)
    except (OSError, ValueError):
        raise ValueError("无法加密保存固定 IP，请检查当前账户和文件权限。") from None


def masked(spec):
    try:
        ip = ipaddress.ip_address(spec["ip"] or spec["host"])
    except ValueError:
        return "代理网关"
    if ip.version == 4:
        return ".".join(str(ip).split(".")[:2]) + ".*.*"
    return ":".join(ip.exploded.split(":")[:2]) + ":…"


def catalog():
    """Public summaries only. Never put stored credentials in Qt item data."""
    return _summaries(_load())


def _summaries(records):
    return [dict(id=key, title=item["title"] or "固定 IP " + key[:4].upper(),
                 kind=item["spec"]["kind"].upper(), address=masked(item["spec"]),
                 verified=item["verified"]) for key, item in records.items()]


def _route_spec(port):
    try:
        if type(port) is not int or port not in compat.lanes.PORTS:
            raise ValueError
        hop, ip = compat.lanes._saved_exit(port)
        if not ip:
            raise ValueError
        return validate(dict(kind=hop["type"], host=hop["server"], port=hop["port"],
                             user=hop.get("username", ""), password=hop.get("password", ""), ip=ip))
    except (ValueError, OSError, KeyError, TypeError, AttributeError):
        raise ValueError("原线路的固定出口已不可用，请刷新后重试。") from None


def _reference(port, spec):
    # A listener port can be reused. Bind the UI selection to the complete
    # exit snapshot without putting that snapshot in a Qt control.
    stamp = hmac.digest(_SESSION, json.dumps(spec, sort_keys=True).encode(), "sha256").hex()[:32]
    return f"lane:{port}:{stamp}"


def _find(records, spec):
    return next((key for key, item in records.items() if item["spec"] == spec), None)


def choices():
    """Old fixed routes are read-only candidates, never imported on sight."""
    records = _load()
    result = _summaries(records)
    try:
        routes = compat.lanes.list_lanes()
    except (ValueError, OSError):
        return result
    for route in routes:
        if route.get("nodeExit") or route.get("physicalExit") or not route.get("encrypted"):
            continue
        port = route["port"]
        try:
            spec = _route_spec(port)
        except ValueError:
            continue
        if _find(records, spec):
            continue
        try:
            # A generated chain label includes the old relay. Do not carry it
            # into the name of a new route reusing only the last hop.
            name = check_title(route["name"].rsplit(" → ", 1)[-1])
        except ValueError:
            name = ""
        result.append(dict(id=_reference(port, spec), title=name or f"线路 {port}",
                           kind=spec["kind"].upper(), address=masked(spec), verified=True, lane=True))
    return result


def get(key):
    if isinstance(key, str) and key.startswith("lane:"):
        if re.fullmatch(r"lane:[0-9]{5}:[a-f0-9]{32}", key):
            port = int(key.split(":")[1])
            spec = _route_spec(port)
            if _reference(port, spec) == key:
                return spec
        raise ValueError("原线路已更改，请重新选择固定出口。")
    item = _load().get(key)
    if item is None:
        raise ValueError(_MISSING)
    return item["spec"]


def match_route(port):
    """Do not infer identity from a shared provider host or a masked IP."""
    try:
        spec = _route_spec(port)
        return _find(_load(), spec) or _reference(port, spec)
    except ValueError:
        return None


def _same_gateway(records, spec):
    return next((k for k, row in records.items()
                 if all(row["spec"][field] == spec[field] for field in spec if field != "ip")), None)


def reuse_pin(spec):
    """Honor an existing lock before a pasted entry reaches the probe."""
    spec = validate(spec)
    records = _load()
    key = _same_gateway(records, spec)
    if key:
        old_ip = records[key]["spec"]["ip"]
        if old_ip and spec["ip"] and old_ip != spec["ip"]:
            raise ValueError(_MISMATCH)
        spec["ip"] = old_ip or spec["ip"]
    return spec


def save(spec, title="", *, verified_ip=None, key=None):
    """Store a pending entry or pin an explicitly verified exit, never rotate it."""
    spec = validate(spec)
    title = check_title(title)
    if verified_ip is not None:
        try:
            verified_ip = _address(verified_ip)
        except (TypeError, ValueError):
            raise ValueError("请先核验出口公网 IP。") from None
        if spec["ip"] and spec["ip"] != verified_ip:
            raise ValueError(_MISMATCH)
    try:
        with compat.operation():
            records = _load()
            if isinstance(key, str) and key.startswith("lane:"):
                if get(key) != spec or verified_ip is None:
                    raise ValueError("原线路已更改，请重新选择并核验。")
                key = None
            if key is not None and (key not in records or records[key]["spec"] != spec):
                raise ValueError("固定出口已更改，请重新选择并核验。")
            if key is None:
                # Re-pasting an existing gateway must not silently replace a pin.
                key = _same_gateway(records, spec)
            if key is not None:
                old = records[key]
                pinned = old["spec"]["ip"]
                if pinned and (verified_ip or spec["ip"] or pinned) != pinned:
                    raise ValueError(_MISMATCH)
                if old["verified"] or (not verified_ip and (pinned or not spec["ip"])):
                    return key
                title = old["title"] or title
            else:
                if len(records) >= _MAX:
                    raise ValueError("固定 IP 库已满，请先移除不用的记录。")
                key = secrets.token_hex(8)
            if verified_ip:
                spec["ip"] = verified_ip
            records[key] = dict(title=title, verified=bool(verified_ip), spec=spec)
            _store(records)
            return key
    except OSError:
        raise ValueError("保存固定 IP 失败，请检查数据目录权限。") from None


def remove(key):
    """Only remove the library copy. Existing lanes have immutable snapshots."""
    try:
        with compat.operation():
            records = _load()
            if key not in records:
                raise ValueError(_MISSING)
            del records[key]
            _store(records)
    except OSError:
        raise ValueError("无法移除固定 IP，请检查数据目录权限。") from None
