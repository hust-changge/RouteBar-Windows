"""Route the Antigravity UI to its own verified language server only.

An exclusive client cannot connect to arbitrary localhost ports. Its built-in
Chromium sends a proxy request here instead. The listener and connected peer
must both be the same signed helper in this exact launch's Windows Job.
"""
import os
from pathlib import Path
import re
import time

from . import instance_guard, win32

_LOOP = "127.0.0.1"
_LOCAL = re.compile(rb"(?:127\.0\.0\.1|localhost):([1-9][0-9]{0,4})", re.I)
_ABSOLUTE = re.compile(rb"(?:http|ws)://([^/?#]+)([/?][^#]*)?", re.I)
_TOKEN = re.compile(rb"[!#$%&'*+\-.^_\x60|~0-9A-Za-z]+")
_LIMIT = 32 * 1024


def _local_headers(fields, authority, version):
    # RFC 9112 §3.2.2: absolute-form chooses the Host, even on an upgrade.
    forwarded = [b"Host: " + authority]
    connection, upgrade, framing = set(), False, None
    for field in fields:
        key, sep, value = field.partition(b":")
        if not sep or not _TOKEN.fullmatch(key) or re.search(rb"[\x00-\x08\x0a-\x1f\x7f]", value):
            raise OSError("Invalid local header")
        key = key.lower()
        if key in (b"host", b"proxy-connection", b"proxy-authorization"):
            continue
        if key == b"connection":
            connection.update(item.strip().lower() for item in value.split(b","))
            continue
        if key == b"upgrade":
            upgrade = value.strip().lower() == b"websocket"
            continue
        if key in (b"content-length", b"transfer-encoding"):
            if framing or (key == b"content-length" and not value.strip().isdigit()):
                raise OSError("Ambiguous local body length")
            framing = key
        forwarded.append(field)
    # Do not let a pooled proxy connection send a subsequent request for
    # another origin to this listener. Keep real WebSocket upgrades intact.
    if upgrade and b"upgrade" in connection:
        forwarded[1:1] = [b"Connection: Upgrade", b"Upgrade: websocket"]
    elif version == b"HTTP/1.1" or b"keep-alive" in connection:
        forwarded.append(b"Connection: close")
    return forwarded


def route(client):
    """Return (local port or None, initial bytes, tunnel). Never log request data."""
    data = bytearray()
    deadline = time.monotonic() + 5
    def receive():
        left = deadline - time.monotonic()
        if left <= 0 or len(data) >= _LIMIT:
            raise OSError("Incomplete proxy request")
        client.settimeout(left)
        chunk = client.recv(8192)
        if not chunk:
            raise OSError("Client disconnected")
        data.extend(chunk)

    while b"\r\n" not in data:
        receive()
    line = bytes(data).partition(b"\r\n")[0]
    parts = line.split(b" ")
    if len(parts) != 3 or parts[2] not in (b"HTTP/1.1", b"HTTP/1.0"):
        raise OSError("Invalid proxy request")
    method, target, version = parts
    if not _TOKEN.fullmatch(method) or re.search(rb"[\x00-\x20\x7f#\\]", target):
        raise OSError("Invalid proxy request")
    tunnel = method == b"CONNECT"
    if tunnel:
        if not target or b"/" in target or b"?" in target:
            raise OSError("Invalid proxy authority")
        authority = target
    else:
        match = _ABSOLUTE.fullmatch(target)
        if not match:
            raise OSError("Invalid proxy target")
        authority, path = match[1], match[2] or b""
        if not path.startswith(b"/"):
            path = b"/" + path
    if b"@" in authority:
        raise OSError("Invalid proxy authority")
    local = _LOCAL.fullmatch(authority)
    if not local:
        # A malformed local request must not send a UI query to the remote core.
        if authority.partition(b":")[0].lower() in (b"localhost", b"localhost.", b"127.0.0.1"):
            raise OSError("Invalid local port")
        return None, bytes(data), False
    port = int(local[1])
    if not 1024 <= port <= 65535:
        raise OSError("Invalid local port")
    while b"\r\n\r\n" not in data:
        receive()
    headers, _, payload = bytes(data).partition(b"\r\n\r\n")
    if len(headers) > _LIMIT:
        raise OSError("Oversized local request")
    if tunnel:
        return port, payload, True
    forwarded = _local_headers(headers.split(b"\r\n")[1:], authority, version)
    origin = b" ".join((method, path, version))
    return port, b"\r\n".join([origin, *forwarded, b"", payload]), False


class _Pending(OSError):
    """A listening process may have just started between two job polls."""


def wait_listener(record, port, members, stop):
    pending = None
    for attempt in range(11):
        if stop.is_set():
            break
        try:
            owner = listener(record, port, members())
        except _Pending as error:
            pid = error.args[0]
            if pending not in (None, pid) or attempt == 10 or stop.wait(.04):
                break
            pending = pid
            continue
        if pending in (None, owner[0]) and not stop.is_set():
            return owner
        break
    raise OSError("Local listener not admitted")


def listener(record, port, members):
    if (record["kind"] != "antigravity" or type(port) is not int or not 1024 <= port <= 65535
            or port in (record["port"], record["port"] + 1, record["ingress"])):
        raise OSError("Not a UI endpoint")
    owners = [t.pid for t in win32.tcp_table()
              if t.state == win32.LISTEN and t.local == _LOOP and t.lport == port]
    if len(owners) != 1:
        raise OSError("Missing local listener")
    pid = owners[0]
    if pid not in members:
        raise _Pending(pid)
    stamp = members.get(pid)
    if not stamp or instance_guard.created(pid) != stamp:
        raise OSError("Listener outside the protected launch")
    expected = Path(record["main"]).parent / "resources" / "bin" / "language_server.exe"
    if expected not in map(Path, record["helpers"]):
        raise OSError("Missing verified language server")
    handle = instance_guard._open(pid)
    if not handle:
        raise OSError("Cannot inspect local listener")
    try:
        if instance_guard._created(handle) != stamp or instance_guard._image(handle) != os.path.normcase(expected):
            raise OSError("Unexpected local listener")
    finally:
        win32.CloseHandle(handle)
    return pid, stamp
