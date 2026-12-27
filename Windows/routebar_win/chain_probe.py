"""Verify a fixed exit through exactly one chosen relay, without opening a user proxy."""
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import socket
import tempfile
import threading
import time

from . import compat, exclusive, fixed_exits, quickbind, service, win32
from .compat import lanes, subscriptions


def _spec(spec):
    if set(spec) - {"kind", "host", "port", "user", "password", "ip"}:
        raise lanes._Error("固定出口参数冲突，请重新选择。")
    return fixed_exits.validate(spec)


def _relay(node_id, updated):
    if node_id is None:
        return None
    node = subscriptions.node(node_id)
    if node.get("skip-cert-verify"):
        raise lanes._Error("请使用启用证书校验的中转节点。")
    if updated is not None and subscriptions._load(node_id.partition(".")[0])["updated"] != updated:
        raise lanes._Error("订阅已更新，请重新选择中转。")
    return node


def _config(spec, via):
    final = lanes._hop(spec)
    nodes = [final]
    if via is not None:
        if compat.relay._endpoint(final) == compat.relay._endpoint(via):
            raise lanes._Error("中转和出口不能使用相同地址和端口。")
        via = dict(via, name="Relay")
        via.pop("dialer-proxy", None)
        final["dialer-proxy"] = "Relay"
        nodes.append(via)
    # Keep only the authenticated verification listener. Every other connection
    # hits REJECT. Check the actual listener's PID before sending credentials.
    with socket.socket() as sock:
        sock.bind((lanes.LOOPBACK, 0))
        port = sock.getsockname()[1]
    cfg = lanes._settings(port - 1, nodes)
    del cfg["port"], cfg["proxy-groups"]
    cfg["rules"] = ["MATCH,REJECT"]
    return cfg


def _measure(cfg, stop):
    listener, = cfg["listeners"]
    with tempfile.TemporaryDirectory(prefix="routebar.chain.", ignore_cleanup_errors=True) as directory:
        child = compat._start(compat.CORE, directory, cfg)
        try:
            deadline = time.monotonic() + 6
            while child.poll() is None and time.monotonic() < deadline and not stop.is_set():
                ports = {(r.local, r.lport) for r in win32.tcp_table()
                         if r.pid == child.pid and r.state == win32.LISTEN}
                if ports == {(lanes.LOOPBACK, listener["port"])}:
                    start = time.monotonic()
                    address = compat._probe_address(listener)
                    elapsed = time.monotonic() - start
                    if address and child.poll() is None and not stop.is_set():
                        return address, max(1, round(elapsed * 1000))
                    break
                stop.wait(.06)
        finally:
            compat.stop_core(child)
    raise lanes._Error("未能核验完整线路。请检查固定代理、认证方式和中转节点。")


@lanes._safe("未能核验完整线路，请检查固定代理和中转节点。")
def probe(spec, node_id=None, stop=None, *, updated=None):
    """Measure an HTTPS IP trace, including the final hop. No state is persisted."""
    stop = stop or threading.Event()
    if stop.is_set():
        raise lanes._Error("已停止测试。")
    clean = _spec(spec)
    cfg = _config(clean, _relay(node_id, updated))
    address, ms = _measure(cfg, stop)
    if clean["ip"] and address != clean["ip"]:
        raise lanes._Error("出口与预期公网 IP 不符，已拒绝此线路。请核对固定代理。")
    return address, ms


def measure(spec, keys, receive, stop, versions):
    """A failed relay is never retried as a direct fixed exit. Limit simultaneous cores."""
    remaining = iter(dict.fromkeys(keys))
    with ThreadPoolExecutor(max_workers=3, thread_name_prefix="chain") as pool:
        pending = {}
        while not stop.is_set():
            while len(pending) < 3 and not stop.is_set():
                key = next(remaining, None)
                if key is None:
                    break
                pending[pool.submit(probe, spec, key, stop, updated=versions[key])] = key
            if not pending:
                return
            ready, _ = wait(pending, return_when=FIRST_COMPLETED)
            for future in ready:
                key = pending.pop(future)
                try:
                    _, ms = future.result()
                except ValueError:
                    ms = None
                if not stop.is_set():
                    receive(key, ms)


@lanes._safe("未能建立线路，请检查代理和中转设置。")
def create(spec, node_id=None, *, title="", updated=None):
    """Only persist a user-confirmed IP. The ordinary lane worker checks it again."""
    clean = _spec(spec)
    service.need(clean["ip"], "请先确认要锁定的公网 IP。")
    with compat.operation():
        relay = _relay(node_id, updated)
        label = subscriptions._display(title, "固定出口")
        if relay:
            label = relay["name"][:10] + " → " + label
            clean.update(relay="node", nodeID=node_id)
        clean["name"] = quickbind.unique_name(label, lanes.list_lanes())
        service._validate_spec(clean)
        port = lanes.create(clean)
        try:
            route = service._route(port)
            service.need(route["online"], "出口核验状态已失效，未保存该线路。")
            # Pass the sealed identity only to the invoking wizard, never to
            # the public route catalog. A port can be reused before binding.
            return dict(route, fingerprint=exclusive.lane_id(port))
        except Exception:
            # The operation lock is still held, so nothing can be bound yet.
            lanes.remove(port)
            raise
