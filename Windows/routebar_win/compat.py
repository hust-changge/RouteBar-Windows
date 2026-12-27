"""Bind the shared Backend modules to Windows. Import this before any of them.

The Backend stays the single source of truth for validation, route building and
guard logic. Only operating-system calls are replaced, and every replacement is
listed here. An unported system command raises, so it can never half-succeed.
"""
import base64
import contextlib
import http.client
import ipaddress
import json
import os
import random
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
import urllib.parse

import certifi
import yaml

from . import win32

FROZEN = getattr(sys, "frozen", False)
SOURCE = Path(__file__).resolve().parents[2]
DATA = Path(os.environ.get("ROUTEBAR_HOME") or
            Path(os.environ["LOCALAPPDATA"]) / "RouteBar").absolute()

if FROZEN:
    CORE = Path(sys.executable).with_name("engine") / "mihomo.exe"
else:
    CORE = SOURCE / "build/Engine-Windows/mihomo.exe"
    sys.path.insert(0, str(SOURCE / "Backend"))

if "fcntl" not in sys.modules:
    shim = types.ModuleType("fcntl")
    shim.flock = win32.flock
    shim.LOCK_SH, shim.LOCK_EX, shim.LOCK_NB, shim.LOCK_UN = 1, 2, 4, 8
    sys.modules["fcntl"] = shim
for _name, _value in (("getuid", lambda: 0), ("O_NOFOLLOW", 0), ("O_NONBLOCK", 0)):
    if not hasattr(os, _name):
        setattr(os, _name, _value)
if not hasattr(os, "fchmod"):
    os.fchmod = lambda fd, mode: None

import lanes          # noqa: E402
import relay          # noqa: E402
import subscriptions  # noqa: E402
import vault          # noqa: E402

lanes.HOME = DATA / "Legacy"      # never exists: Windows has no legacy install
lanes.ROOT = DATA / "Lanes"
lanes.AGENTS = DATA / "Agents"
lanes.CORE = CORE
subscriptions.ROOT = DATA / "Subscriptions"
NO_WINDOW = subprocess.CREATE_NO_WINDOW


def prepare():
    DATA.mkdir(parents=True, exist_ok=True)
    (DATA / "fresh-v1").touch()
    lanes.ROOT.mkdir(exist_ok=True)


# --- encryption ----------------------------------------------------------


def _transform(action, payload, purpose):
    if not isinstance(purpose, str) or not 1 <= len(purpose.encode()) <= 512:
        raise vault.VaultError()
    entropy = b"RouteBar.v1\0" + purpose.encode()
    return (win32.protect if action == "seal" else win32.unprotect)(payload, entropy)


vault._transform = _transform
vault.available = lambda: True
vault._MESSAGE = "无法用当前 Windows 账户加密或解密数据。请确认使用创建配置时的账户登录。"


# --- files: replacing or reading a file can collide with another reader ----


def _retry(fn):
    for attempt in range(40):
        try:
            return fn()
        except PermissionError:
            if attempt == 39:
                raise
            time.sleep(random.uniform(0.005, 0.05))  # jitter avoids lockstep


def _write(path, obj):
    data = obj if isinstance(obj, bytes) else json.dumps(obj, ensure_ascii=False).encode()
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        _retry(lambda: os.replace(name, path))
    finally:
        Path(name).unlink(missing_ok=True)


def _read(path, *, require_sealed=False):
    return lanes._decode(path, json.loads(_retry(path.read_bytes)), require_sealed)


def _command(args, timeout, data=b""):
    raise subprocess.CalledProcessError(1, "unavailable on Windows")


lanes._write, lanes._read, lanes._command = _write, _read, _command


# --- network -------------------------------------------------------------


def tls():
    context = ssl.create_default_context()
    # Windows installs roots lazily, so its store alone can miss a valid CA.
    context.load_verify_locations(certifi.where())
    return context


def fetch_via(port, url, credentials=None, connect=4, total=7, limit=16384):
    """One HTTPS GET through a loopback listener. Never a direct fallback.

    Returns (body, seconds to first byte).
    """
    target = urllib.parse.urlsplit(url)
    headers = {}
    if credentials:
        headers["Proxy-Authorization"] = "Basic " + base64.b64encode(credentials.encode()).decode()
    start = time.monotonic()
    link = http.client.HTTPSConnection(lanes.LOOPBACK, port, timeout=connect, context=tls())
    link.set_tunnel(target.hostname, 443, headers=headers)
    try:
        link.connect()
        link.sock.settimeout(max(0.1, total - (time.monotonic() - start)))
        link.request("GET", target.path or "/", headers={"User-Agent": "curl/8", "Connection": "close"})
        reply = link.getresponse()
        elapsed = time.monotonic() - start
        body = reply.read(limit + 1)
        if reply.status != 200 or len(body) > limit or time.monotonic() - start > total + 1:
            raise OSError("Unexpected reply")
        return body, elapsed
    except http.client.HTTPException as exc:
        raise OSError("Unexpected reply") from exc
    finally:
        link.close()


def trace_address(body):
    address, = [line[3:] for line in body.decode("ascii").splitlines() if line.startswith("ip=")]
    ip = ipaddress.ip_address(address)
    if not ip.is_global or ip.is_multicast or ip.is_reserved or "%" in address:
        raise ValueError(address)
    return str(ip)


_PROBE_SECONDS = 6


def _read_probe(listener, start):
    # A starting core accepts and drops connections for a moment. Retry quick
    # failures only, within the same six-second budget of a single probe.
    while (left := _PROBE_SECONDS - (time.monotonic() - start)) > 0:
        try:
            body, _ = fetch_via(listener["port"], lanes.PROBE, connect=min(3, left), total=left,
                                credentials="check:" + listener["users"][0]["password"])
            return trace_address(body)
        except ValueError:
            return None
        except OSError:
            if time.monotonic() - start > 2:
                return None
            time.sleep(0.4)


def _probe_address(listener):
    # Socket timeouts apply per read. A slow response must not stall the
    # supervisor with Gate open. Only the caller can change Gate or pin an IP.
    start = time.monotonic()
    result = {}

    def read():
        try:
            result["ip"] = _read_probe(listener, start)
        except Exception as exc:
            result["error"] = exc

    thread = threading.Thread(target=read, daemon=True)
    thread.start()
    thread.join(max(0, _PROBE_SECONDS - (time.monotonic() - start)))
    if thread.is_alive() or time.monotonic() - start > _PROBE_SECONDS:
        # The caller closes core connections on failure (or stops the
        # discovery core). A late reader writes only to its own result.
        return None
    if "error" in result:
        raise result["error"]
    return result.get("ip")


def _listening(pid, port):
    own = {(r.local, r.lport) for r in win32.tcp_table() if r.pid == pid and r.state == win32.LISTEN}
    return own == {(lanes.LOOPBACK, port), (lanes.LOOPBACK, port + 1)}


def _free(port):
    if any(r.lport == port and r.state == win32.LISTEN for r in win32.tcp_table()):
        return False
    try:
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            sock.bind((lanes.LOOPBACK, port))
        return True
    except OSError:
        return False


lanes._probe_address, lanes._listening, lanes._free = _probe_address, _listening, _free


# --- cores and their controller --------------------------------------------


def _environment():
    keep = ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "TEMP", "TMP")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    # Only this account may open the controller pipe.
    env["LISTEN_NAMEDPIPE_SDDL"] = f"D:P(A;;GA;;;{win32.user_sid()})"
    return env


def spawn_core(args, raw, *, admin_pipe=False):
    env = _environment()
    if admin_pipe:
        # An elevated controller must not accept requests from the ordinary GUI.
        env["LISTEN_NAMEDPIPE_SDDL"] = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
    child = subprocess.Popen([str(CORE), *args], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, env=env, creationflags=NO_WINDOW)
    try:
        win32.adopt(child)
        with child.stdin as stream:
            stream.write(raw)
        return child
    except BaseException:
        child.kill()
        child.wait()
        raise


def _start(core, directory, cfg, control=None, *, admin_pipe=False):
    raw = json.dumps(cfg, ensure_ascii=False, allow_nan=False).encode()
    args = ["-d", str(directory), "-f", "-"]
    if control is not None:
        args += ["-ext-ctl-pipe", control.name]
    child = spawn_core(args, raw, admin_pipe=admin_pipe)
    if control is not None:
        control.pid = child.pid
    return child


def _choose(control, group, name):
    path = "/proxies/" + group
    control.request("PUT", path, {"name": name})
    state = json.loads(control.request("GET", path))
    if state.get("type") != "Selector" or state.get("now") != name:
        raise ValueError("Could not confirm selector")


def _select(control, allow):
    notify = getattr(control, "notify_gate", None)
    if not allow and notify:
        notify(False)
    _choose(control, "Gate", "Exit" if allow else "REJECT")
    if allow and notify:
        notify(True)
    if not allow:
        control.request("DELETE", "/connections")


relay.start = _start
relay.select = lambda control, name: _choose(control, relay.POOL, name)
lanes._select = _select


def stop_core(child):
    if child.poll() is None:
        child.kill()
        child.wait(timeout=5)


@contextlib.contextmanager
def _lane_core(directory, cfg, control=None, meta=None):
    from . import physical
    key = physical.identity(cfg, meta)
    with contextlib.ExitStack() as stack:
        live = cfg
        if key:
            live, bridge = stack.enter_context(physical.runtime(key, cfg))
        child = relay.start(CORE, directory, live) if control is None else _start(CORE, directory, live, control)
        stack.callback(stop_core, child)
        if key:
            stack.enter_context(physical.watching(key, bridge, child))
        yield child


def _discover(cfg):
    """Pin once in an isolated REJECT-only core. The real worker must match again."""
    with tempfile.TemporaryDirectory(prefix="routebar.pin.", ignore_cleanup_errors=True) as directory:
        with _lane_core(directory, cfg) as worker:
            deadline = time.monotonic() + 8
            while worker.poll() is None and time.monotonic() < deadline:
                if _listening(worker.pid, cfg["port"]):
                    ip = _probe_address(cfg["listeners"][0])
                    if ip and worker.poll() is None:
                        from . import physical
                        physical.ensure_pin(cfg, ip)
                        return ip
                    break
                time.sleep(0.15)
            raise lanes._Error("未能确认公网出口，未创建线路。")


lanes._discover = _discover


# --- lane service: threads inside the agent instead of LaunchAgents ----------


def _worker(port, stopping):
    folder = lanes._folder(port)
    with (folder / "worker.lock").open("a") as lock:
        win32.flock(lock, win32.LOCK_EX | win32.LOCK_NB)
        lanes._status(folder, False, 0)
        cfg = _read(folder / "config.yaml", require_sealed=True)
        meta = _read(folder / "lane.json", require_sealed=True)
        if (cfg["port"] != port or cfg["listeners"][0]["proxy"] != "Exit"
                or cfg["proxy-groups"][0]["proxies"] != ["REJECT", "Exit"]
                or cfg["profile"]["store-selected"] or not meta["ip"]):
            raise ValueError("Unsafe worker configuration")
        with tempfile.TemporaryDirectory(prefix="routebar.", ignore_cleanup_errors=True) as tmp:
            control = win32.Pipe("routebar-" + secrets.token_hex(16))
            try:
                from . import exclusive_proxy
                with _lane_core(tmp, cfg, control, meta) as child:
                    # Exclusive bindings pin the sealed identity, never runtime credentials.
                    with exclusive_proxy.registering(child, cfg, meta, control):
                        lanes._supervise(folder, child, control, stopping, cfg, meta["ip"])
            finally:
                lanes._status(folder, False, 0)


lanes._worker = _worker


def _install(folder, port):
    from . import agent
    agent.ensure()
    (folder / "enabled").touch()


def _uninstall(folder, port):
    (folder / "enabled").unlink(missing_ok=True)
    until = time.monotonic() + 12
    while lanes._running(folder) and time.monotonic() < until:
        time.sleep(0.1)
    if lanes._running(folder):
        raise lanes._Error("线路尚未停止，请稍后重试删除。")
    for attempt in range(20):
        try:
            return shutil.rmtree(folder)
        except PermissionError:
            if attempt == 19:
                raise
            time.sleep(0.1)


lanes._install, lanes._uninstall = _install, _uninstall


# --- subscriptions ---------------------------------------------------------




def _fetch(url):
    target = urllib.parse.urlsplit(subscriptions._url(url))
    limit, start = subscriptions.MAX_BYTES, time.monotonic()
    link = http.client.HTTPSConnection(target.hostname, target.port or 443, timeout=6, context=tls())
    try:
        # A direct request: environment and system proxies are deliberately ignored.
        path = (target.path or "/") + ("?" + target.query if target.query else "")
        link.connect()
        link.sock.settimeout(15)
        link.request("GET", path, headers={"User-Agent": "mihomo/1.19.35", "Connection": "close"})
        reply = link.getresponse()
        if reply.status != 200:
            raise subscriptions._Error("订阅未直接返回成功响应，请使用最终 HTTPS 链接。")
        body = b""
        while part := reply.read(65536):
            body += part
            if len(body) > limit:
                raise subscriptions._Error("订阅内容超过 4 MiB。")
            if time.monotonic() - start > 20:
                raise TimeoutError
        return body
    except (OSError, http.client.HTTPException, UnicodeError):
        raise subscriptions._Error("下载订阅失败，请检查 HTTPS 链接、网络和 4 MiB 大小限制。") from None
    finally:
        link.close()


class _Loader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    pass


# Unquoted passwords such as 2024-01-01 or 12:30:45 must stay text.
_Loader.yaml_implicit_resolvers = {
    first: [(tag, rx) for tag, rx in items if tag != "tag:yaml.org,2002:timestamp"]
    for first, items in yaml.SafeLoader.yaml_implicit_resolvers.items()}


def _yaml_nodes(content):
    """Same limits as the macOS reader: no anchors, aliases or extra documents."""
    try:
        # JSON encodes flags as UTF-16 surrogate pairs. LibYAML rejects each
        # half in isolation. Normalize valid JSON before the usual YAML limits.
        if content.startswith("{") and r"\ud" in content.lower():
            try:
                content = json.dumps(json.loads(content), ensure_ascii=False)
            except json.JSONDecodeError:
                pass  # a YAML flow mapping can also start with "{"
        depth = events = documents = 0
        for event in yaml.parse(content, Loader=_Loader):
            if isinstance(event, yaml.DocumentStartEvent):
                documents += 1
            elif isinstance(event, yaml.CollectionStartEvent):
                depth, events = depth + 1, events + 1
            elif isinstance(event, yaml.CollectionEndEvent):
                depth -= 1
            elif isinstance(event, yaml.ScalarEvent):
                events += 1
                if len(event.value.encode()) > 65536:
                    raise ValueError
            if (documents > 1 or depth > 40 or events > 200000
                    or getattr(event, "anchor", None)):
                raise ValueError
        nodes = yaml.load(content, Loader=_Loader)["proxies"]
        if not isinstance(nodes, list) or len(nodes) > subscriptions.MAX_NODES:
            raise ValueError
        return json.loads(json.dumps(nodes))
    except (yaml.YAMLError, ValueError, TypeError, KeyError, RecursionError):
        raise subscriptions._Error(
            "无法读取订阅。请使用包含顶层 proxies 的 YAML 或 JSON，勿使用锚点或别名。") from None


subscriptions._fetch = _fetch
subscriptions._yaml_nodes = _yaml_nodes


@contextlib.contextmanager
def operation(timeout=0):
    """Serialize every change made by the window and the command line."""
    prepare()
    with (DATA / "operation.lock").open("a") as stream:
        until = time.monotonic() + timeout
        while True:
            try:
                win32.flock(stream, win32.LOCK_EX | win32.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= until:
                    raise lanes._Error("另一个操作仍在执行。") from None
                time.sleep(.1)
        yield
