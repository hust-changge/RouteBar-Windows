"""Agent-local ingress. Neither the lane's listening port nor the client's PID
alone is authority to relay bytes. No remote address is dialed by this module.
"""
from contextlib import contextmanager
import os
import select
import socket
import threading
import time

from . import apps, compat, exclusive, instance_guard, win32
from .compat import lanes

_cores = {}
_LOCK = threading.RLock()
_LOOP = lanes.LOOPBACK
_MAX_IDLE = 2.0
_LOCAL_SERVICE = object()


class _Core:
    def __init__(self, child, cfg, meta):
        self.child = child
        self.pin = exclusive.fingerprint(cfg, meta)
        self.until = 0
        self.epoch = 0

    def gate(self, allow):
        with _LOCK:
            if allow:
                self.until = time.monotonic() + lanes.INTERVAL + 10
            else:
                self.until = 0
                self.epoch += 1  # a reopened gate never revives an old connection


@contextmanager
def registering(child, cfg, meta, control):
    port = cfg["port"]
    core = _Core(child, cfg, meta)
    control.notify_gate = core.gate
    with _LOCK:
        _cores[port] = core
    try:
        yield
    finally:
        with _LOCK:
            core.gate(False)
            if _cores.get(port) is core:
                del _cores[port]


def _active(rec):
    with _LOCK:
        core = _cores.get(rec["port"])
        if (core and core.pin == rec["pin"] and core.until > time.monotonic()
                and core.child.poll() is None):
            return core, core.epoch
    return None


def _peer_pid(sock):
    """Check the OS owner of the *opposite* side of this established socket."""
    local, remote = sock.getsockname(), sock.getpeername()
    if local[0] != _LOOP or remote[0] != _LOOP:
        return 0
    owners = [r.pid for r in win32.tcp_table() if r.state == win32.ESTABLISHED
              and (r.local, r.lport) == remote and (r.remote, r.rport) == local]
    return owners[0] if len(owners) == 1 else 0


class Ingress:
    def __init__(self, rec, members):
        self.rec = rec
        self.permit(members)
        self.stop = threading.Event()
        self.slots = threading.BoundedSemaphore(128)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            self.listener.bind((_LOOP, rec["ingress"]))
            self.listener.listen(64)
            self.listener.settimeout(.25)
            self.thread = threading.Thread(target=self._accept, daemon=True)
            self.thread.start()
        except BaseException:
            self.listener.close()
            raise

    def permit(self, members):
        self.members = dict(members)
        self.last = time.monotonic()

    def close(self):
        self.stop.set()
        self.listener.close()

    def _accept(self):
        while not self.stop.is_set():
            try:
                client, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            if self.slots.acquire(False):
                threading.Thread(target=self._serve, args=(client,), daemon=True).start()
            else:
                client.close()

    def _valid(self, member, stamp, identity):
        return (not self.stop.is_set() and self.members.get(member) == stamp
                and 0 <= time.monotonic() - self.last < _MAX_IDLE
                and (identity is _LOCAL_SERVICE or (identity is not None and _active(self.rec) == identity)))

    def _serve(self, client):
        try:
            with client:
                member = _peer_pid(client)
                if not member:
                    return
                # A newly created helper can connect before the next job census.
                # Wait without reading any application data until it is enrolled.
                for _ in range(10):
                    if member in self.members or self.stop.wait(.04):
                        break
                stamp = self.members.get(member)
                if not stamp or instance_guard.created(member) != stamp:
                    return
                identity = _active(self.rec)
                port, initial, tunnel = None, b"", False
                server = None
                if self.rec.get("kind") == "antigravity":
                    from . import antigravity_ipc
                    port, initial, tunnel = antigravity_ipc.route(client)
                    if port is not None:
                        server = antigravity_ipc.wait_listener(self.rec, port, lambda: self.members, self.stop)
                        # Loopback UI traffic belongs to this job, not to a lane
                        # generation. Revalidate the connected peer before sending.
                        identity = _LOCAL_SERVICE
                if not self._valid(member, stamp, identity):
                    return
                with socket.create_connection((_LOOP, port or self.rec["port"]), timeout=1) as upstream:
                    peer = _peer_pid(upstream)
                    if peer != (server[0] if server else identity[0].child.pid):
                        return
                    if server and (instance_guard.created(peer) != server[1] or
                                   not self._valid(*server, identity)):
                        return
                    if not self._valid(member, stamp, identity):
                        return
                    client.settimeout(2)
                    if initial:
                        upstream.sendall(initial)
                    if tunnel:
                        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    upstream.settimeout(2)
                    peers = {client: upstream, upstream: client}
                    while (peers and self._valid(member, stamp, identity)
                           and (not server or self._valid(*server, identity))):
                        readable, _, _ = select.select(list(peers), [], [], .15)
                        for src in readable:
                            block = src.recv(65536)
                            if (not self._valid(member, stamp, identity)
                                    or (server and not self._valid(*server, identity))):
                                return
                            if block:
                                peers[src].sendall(block)
                            else:
                                peers.pop(src).shutdown(socket.SHUT_WR)
        except (OSError, ValueError):
            pass
        finally:
            self.slots.release()


class Manager:
    """Run separately from lane workers; a missing job or expired lease denies traffic."""

    def __init__(self):
        self.listeners = {}
        self.checked = {}

    def _open(self, session):
        key = session["id"]
        row, = [row for row in apps.load() if row["id"] == key]
        rec = exclusive.read(row)
        if (not rec or rec["ingress"] != session["exclusivePort"] or rec["port"] != session["port"]
                or key in self.listeners or
                sorted(session["allowed"]) != sorted(map(os.path.normcase, exclusive.paths(rec)))):
            return False
        exclusive.verify(row, rec)
        if not _active(rec):
            return False
        self.listeners[key] = Ingress(rec, session["pids"])
        self.checked[key] = time.monotonic()
        return True

    def tick(self):
        valid = set()
        try:
            for session in instance_guard.poll(self._open):
                key = session["id"]
                listener = self.listeners.get(key)
                if session["state"] != "watching":
                    continue
                try:
                    if not listener or not listener.thread.is_alive():
                        raise ValueError("No active listener")
                    if time.monotonic() - self.checked[key] >= 2:
                        row, = [row for row in apps.load() if row["id"] == key]
                        if exclusive.read(row) != listener.rec:
                            raise ValueError("Changed binding")
                        exclusive.verify(row, listener.rec)
                        self.checked[key] = time.monotonic()
                    listener.permit(session["pids"])
                    valid.add(key)
                except Exception:
                    instance_guard.revoke(key)
        finally:
            for key in self.listeners.keys() - valid:
                self.listeners.pop(key).close()
                self.checked.pop(key, None)

    def serve(self, stopping):
        try:
            while not stopping():
                try:
                    self.tick()
                except Exception:
                    # Expiring membership leases also close any in-flight tunnels.
                    pass
                time.sleep(.15 if self.listeners else .25)
        finally:
            for item in self.listeners.values():
                item.close()
