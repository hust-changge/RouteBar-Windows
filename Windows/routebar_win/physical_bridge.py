"""Per-core loopback SOCKS5 ingress for an injected, adapter-checked TCP dialer."""
from contextlib import contextmanager, suppress
import ipaddress
import re
import secrets
import select
import socket
import threading
import time


_LOOPBACK = "127.0.0.1"
_LIMIT = 64
_SETUP_TIMEOUT = 12.0
_IDLE_TIMEOUT = 300.0
_LOCAL_SUFFIXES = {
    "local", "localhost", "localdomain", "lan", "home", "arpa", "internal",
    "corp", "intranet", "private", "onion", "invalid", "test", "example",
}
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# Exclude the full IETF protocol assignment and deprecated 6to4 relay /24s.
_SPECIAL_PREFIXES = {bytes((192, 0, 0)), bytes((192, 88, 99))}


def is_public_ipv4(address):
    try:
        ip = ipaddress.IPv4Address(address)
    except ipaddress.AddressValueError:
        return False
    return (ip.is_global and not ip.is_multicast and not ip.is_reserved
            and ip.packed[:3] not in _SPECIAL_PREFIXES)


def _candidates(host, port):
    try:
        ip = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError:
        pass
    else:
        return [str(ip)] if is_public_ipv4(ip) else []

    labels = host.split(".")
    if (len(host) > 253 or len(labels) < 2 or labels[-1] in _LOCAL_SUFFIXES
            or re.fullmatch(r"\d+|0x[0-9a-f]+", labels[-1])
            or not all(_LABEL.fullmatch(label) for label in labels)):
        return []
    # Use an absolute name so Windows cannot append an adapter's search suffix.
    answers = socket.getaddrinfo(host + ".", port, socket.AF_INET, socket.SOCK_STREAM)
    return list(dict.fromkeys(addr[0] for family, _, _, _, addr in answers
                              if family == socket.AF_INET and is_public_ipv4(addr[0])))


def _read(sock, size):
    data = bytearray()
    while len(data) < size:
        block = sock.recv(size - len(data))
        if not block:
            raise EOFError
        data.extend(block)
    return bytes(data)


def _reply(sock, status):
    # No externally reachable bind endpoint is advertised.
    sock.sendall(bytes((5, status, 0, 1)) + bytes(6))


def _request(client, username, password):
    version, count = _read(client, 2)
    if version != 5 or 2 not in _read(client, count):
        client.sendall(b"\x05\xff")
        return None
    client.sendall(b"\x05\x02")
    version, size = _read(client, 2)
    user = _read(client, size)
    secret = _read(client, _read(client, 1)[0])
    valid_user = secrets.compare_digest(user, username)
    valid_password = secrets.compare_digest(secret, password)
    if version != 1 or not valid_user or not valid_password:
        client.sendall(b"\x01\x01")
        return None
    client.sendall(b"\x01\x00")
    version, command, reserved, kind = _read(client, 4)
    if version != 5 or reserved != 0:
        _reply(client, 1)
        return None
    if command != 1:
        _reply(client, 7)
        return None
    if kind == 1:
        host = socket.inet_ntoa(_read(client, 4))
    elif kind == 3:
        host = _read(client, _read(client, 1)[0]).decode("ascii").lower().removesuffix(".")
    else:
        _reply(client, 8)
        return None
    port = int.from_bytes(_read(client, 2), "big")
    if not port:
        _reply(client, 2)
        return None
    return host, port


def _relay(client, remote):
    # Keep at most one block pending per direction. A stalled reader must
    # neither block traffic in the opposite direction nor discard a half-close.
    client.setblocking(False)
    remote.setblocking(False)
    peers = {client: remote, remote: client}
    pending = {}
    while peers or pending:
        readers = [src for src, dst in peers.items() if dst not in pending]
        ready, writable, _ = select.select(readers, list(pending), [], _IDLE_TIMEOUT)
        if not ready and not writable:
            return
        for dst in writable:
            try:
                sent = dst.send(pending[dst])
            except BlockingIOError:
                continue
            if not sent:
                return
            pending[dst] = pending[dst][sent:]
            if not pending[dst]:
                del pending[dst]
        for src in ready:
            try:
                data = src.recv(65536)
            except BlockingIOError:
                continue
            if data:
                pending[peers[src]] = memoryview(data)
            else:
                peers.pop(src).shutdown(socket.SHUT_WR)


def _close(sock):
    with suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)
    with suppress(OSError):
        sock.close()


class _Connection:
    def __init__(self, client):
        self.client = client
        self.deadline = time.monotonic() + _SETUP_TIMEOUT
        self.remote = None

    def close(self):
        _close(self.client)
        if self.remote is not None:
            _close(self.remote)


class _Bridge:
    def __init__(self, listener, adapter_id, dial):
        self._listener = listener
        self._adapter_id = adapter_id
        self._dial = dial
        self._lock = threading.Lock()
        self._active = set()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self.proxy = dict(name="Exit", type="socks5", server=_LOOPBACK,
                          port=listener.getsockname()[1], username=secrets.token_hex(16),
                          password=secrets.token_hex(32), udp=False)
        self._username = self.proxy["username"].encode()
        self._password = self.proxy["password"].encode()

    def alive(self):
        return not self._stop.is_set() and self._listener.fileno() >= 0 and self._thread.is_alive()

    def _accept(self):
        try:
            while not self._stop.is_set():
                # getaddrinfo may outlive the deadline. Drop its client and
                # keep the slot charged until that worker actually returns.
                now = time.monotonic()
                with self._lock:
                    for conn in self._active:
                        if conn.remote is None and now >= conn.deadline and conn.client.fileno() >= 0:
                            _close(conn.client)
                try:
                    client, _ = self._listener.accept()
                except (TimeoutError, ConnectionAbortedError, ConnectionResetError):
                    continue
                except OSError:
                    return
                conn = _Connection(client)
                with self._lock:
                    if self._stop.is_set() or len(self._active) >= _LIMIT:
                        client.close()
                        continue
                    self._active.add(conn)
                threading.Thread(target=self._serve, args=(conn,), daemon=True).start()
        finally:
            self._stop.set()
            self._listener.close()
            with self._lock:
                for conn in self._active:
                    conn.close()

    def _serve(self, conn):
        client = conn.client
        try:
            client.settimeout(_SETUP_TIMEOUT)
            request = _request(client, self._username, self._password)
            if request is None or self._stop.is_set():
                return
            host, port = request
            try:
                candidates = _candidates(host, port)
            except OSError:
                _reply(client, 4)
                return
            for ip in candidates:
                remaining = conn.deadline - time.monotonic()
                if remaining <= 0 or self._stop.is_set():
                    return
                try:
                    remote = self._dial(self._adapter_id, ip, port, remaining)
                except OSError:
                    continue
                except Exception:
                    # An adapter validation failure must never trigger a direct dial.
                    _reply(client, 1)
                    return
                if not isinstance(remote, socket.socket):
                    _reply(client, 1)
                    return
                with self._lock:
                    conn.remote = remote
                    if self._stop.is_set() or time.monotonic() >= conn.deadline:
                        return
                _reply(client, 0)
                _relay(client, remote)
                return
            _reply(client, 4 if candidates else 2)
        except (EOFError, OSError, ValueError):
            pass
        finally:
            with self._lock:
                conn.close()
                self._active.discard(conn)


@contextmanager
def open_bridge(adapter_id, dial):
    """Yield a Mihomo proxy and liveness check for the lifetime of one core.

    dial(adapter_id, ipv4, port, timeout_seconds) must return a connected TCP
    socket or raise. The bridge owns and closes every returned socket.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind((_LOOPBACK, 0))
        listener.listen(_LIMIT)
        listener.settimeout(.1)
        bridge = _Bridge(listener, adapter_id, dial)
        bridge._thread.start()
        try:
            yield bridge
        finally:
            bridge._stop.set()
            listener.close()
            bridge._thread.join()
