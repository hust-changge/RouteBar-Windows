"""Local Windows process-rule acceptance, without administrator access or TUN.

The real mihomo policy is fed through a loopback mixed inbound instead of TUN.
This proves process path selection and failure behavior inside the core. It
does not demonstrate transparent capture, DNS handling or system-wide isolation.
"""
import argparse
from contextlib import contextmanager, ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "Windows"))
from routebar_win import win32
from routebar_win.force_policy import build_policy

LOOP = "127.0.0.1"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


class Responder(BaseHTTPRequestHandler):
    """An HTTP destination or HTTP proxy stub. Never connects anywhere."""

    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        if self.server.label == "DIRECT" or self.path != self.server.target:
            self.send_error(403)
            return
        self.send_response_only(200)
        self.end_headers()
        self.close_connection = False  # Serve the tunneled HTTP GET on this socket.

    def do_GET(self):
        if self.path not in ("/probe", f"http://{self.server.target}/probe"):
            self.send_error(403)
            return
        self.server.hits += 1
        self.server.ready.set()
        self.server.release.wait(5)  # Keep the connection open for the PID check.
        body = self.server.label.encode("ascii")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


class Endpoint(ThreadingHTTPServer):
    allow_reuse_address = False

    def server_bind(self):
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def start(self, label, target):
        self.label, self.target, self.hits = label, target, 0
        self.ready, self.release = threading.Event(), threading.Event()
        threading.Thread(target=self.serve_forever, args=(.05,), daemon=True).start()

    def stop(self):
        self.release.set()
        self.shutdown()
        self.server_close()


def lane():
    for port in range(17900, 18900, 2):
        if port not in (17952, 17954):
            try:
                return Endpoint((LOOP, port), Responder)
            except OSError:
                continue
    raise RuntimeError("No free test lane port")


@contextmanager
def process(args, cwd, output=subprocess.PIPE):
    with subprocess.Popen(args, cwd=cwd, stdout=output, stderr=subprocess.STDOUT,
                          creationflags=subprocess.CREATE_NO_WINDOW) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)


def mixed_port():
    # Both halves of the mixed listener must be free (and free of stale TCP connections).
    for _ in range(40):
        with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            udp.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            # Avoid the Windows ephemeral range: consecutive TCP selections can all
            # overlap a reserved block of UDP ports on hosts with VPNs or Hyper-V.
            port = 30000 + secrets.randbelow(15000)
            try:
                tcp.bind((LOOP, port))
                udp.bind((LOOP, port))
                tcp.listen()
            except OSError:
                continue
            return port
    raise RuntimeError("No free mixed listener port")


def launch(stack, core, folder, bindings, audit=None):
    config = build_policy(bindings)
    config.pop("tun")
    port = mixed_port()
    config.update({"mixed-port": port, "bind-address": LOOP, "allow-lan": False,
                   "log-level": "info" if audit else "error"})
    path = folder / "config.yaml"
    path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
    child = stack.enter_context(process([core, "-d", folder, "-f", path], folder, audit or subprocess.DEVNULL))
    deadline = time.monotonic() + 20  # A newly unpacked Windows executable can start slowly.
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise RuntimeError("Test core failed to start")
        if any(t.pid == child.pid and t.state == win32.LISTEN and t.local == LOOP and t.lport == port
               for t in win32.tcp_table()):
            return child, port
        time.sleep(.05)
    raise RuntimeError("Core did not start the loopback listener")


def probe(curl, folder, core, port, servers, expected):
    counts = [s.hits for s in servers]
    for s in servers:
        s.ready.clear()
        s.release.clear()
    args = [curl, "-q", "--silent", "--fail", "--max-time", "8", "--noproxy", "",
            "--proxy", f"http://{LOOP}:{port}", f"http://{LOOP}:{servers[0].server_port}/probe"]
    with process(args, folder) as client:
        try:
            for _ in range(230):
                if client.poll() is not None or any(s.ready.is_set() for s in servers):
                    break
                time.sleep(.02)
            if expected:
                rows = win32.tcp_table()
                require({(t.remote, t.rport) for t in rows if t.pid == client.pid and t.state == win32.ESTABLISHED}
                        == {(LOOP, port)}, "curl did not use the mixed inbound")
                require(any(t.pid == core.pid and t.state == win32.ESTABLISHED and
                            (t.remote, t.rport) == (LOOP, expected.server_port) for t in rows),
                        "Unexpected core destination for " + expected.label)
        finally:
            for s in servers:
                s.release.set()
        result = client.communicate(timeout=10)[0]
        require(core.poll() is None, "Test core exited")
        require([s.hits - n for s, n in zip(servers, counts)] == [int(s is expected) for s in servers],
                "Unexpected endpoint reached")
        if expected:
            require(client.returncode == 0 and result == expected.label.encode("ascii"), "Wrong response")
        else:
            require(client.returncode != 0, "Unexpected success after upstream failure")


def udp_probe(core, folder, bindings, selected):
    """Send SOCKS5 datagrams and require both delivery evidence and the core verdict."""
    folder.mkdir()
    with tempfile.TemporaryFile(dir=folder) as audit, ExitStack() as stack:
        child, port = launch(stack, core, folder, bindings, audit)
        dest = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        control = stack.enter_context(socket.create_connection((LOOP, port), timeout=3))
        client.bind((LOOP, 0))
        dest.bind((LOOP, 0))
        dest.settimeout(.6)
        reader = stack.enter_context(control.makefile("rb"))
        control.sendall(b"\x05\x01\x00")
        require(reader.read(2) == b"\x05\x00", "SOCKS greeting failed")
        ipv4 = b"\x01" + socket.inet_aton(LOOP)
        control.sendall(b"\x05\x03\x00" + ipv4 + client.getsockname()[1].to_bytes(2, "big"))
        require(reader.read(10) == b"\x05\x00\x00" + ipv4 + port.to_bytes(2, "big"), "UDP associate failed")
        data = b"RouteBar UDP probe"
        packet = b"\x00\x00\x00" + ipv4 + dest.getsockname()[1].to_bytes(2, "big") + data
        # SOCKS ASSOCIATE can succeed before the UDP listener processes its first packet.
        # Any delivery for a bound process fails the test, even during startup.
        observed = None
        for _ in range(4):
            client.sendto(packet, (LOOP, port))
            try:
                observed = dest.recv(128)
                break
            except socket.timeout:
                continue
        require(child.poll() is None, "UDP core exited unexpectedly")
        require(observed == (None if selected else data), "Unexpected UDP delivery")
        stack.close()
        audit.seek(0)
        verdict = b"using REJECT" if selected else b"using DIRECT"
        require(any(b"[UDP]" in line and verdict in line for line in audit), "Missing UDP rule verdict")


def run(core):
    with tempfile.TemporaryDirectory(prefix="RouteBar process QA ") as temp, ExitStack() as stack:
        folder = Path(temp)
        curl = Path(os.environ["SystemRoot"]) / "System32" / "curl.exe"
        clients = []
        for subdir in ("Route A (x86)", "线路 B"):
            (folder / subdir).mkdir()
            clients.append(Path(shutil.copy2(curl, folder / subdir)))
        origin = stack.enter_context(Endpoint((LOOP, 0), Responder))
        a, b = stack.enter_context(lane()), stack.enter_context(lane())
        servers = (origin, a, b)
        for s, label in zip(servers, ("DIRECT", "A", "B")):
            s.start(label, f"{LOOP}:{origin.server_port}")
            stack.callback(s.stop)
        bindings = [dict(path=str(exe), port=s.server_port) for exe, s in zip(clients, (a, b))]
        # The running interpreter can differ from the venv's python.exe launcher.
        exe = next(p.path for p in win32.processes() if p.pid == os.getpid())
        udp_probe(core, folder / "unbound", bindings, False)
        udp_probe(core, folder / "bound", [*bindings, dict(path=exe, port=b.server_port)], True)
        print("PASS UDP unbound DIRECT and selected REJECT")
        child, port = launch(stack, core, folder, bindings)
        for exe, target in zip([*clients, curl], (a, b, origin)):
            probe(exe, folder, child, port, servers, target)
            print("PASS curl.exe path ->", target.label)
        a.stop()
        probe(clients[0], folder, child, port, servers, None)
        probe(clients[1], folder, child, port, servers, b)
        print("PASS unavailable A fails without DIRECT fallback; B stays usable")
    print("PASS loopback process rules only; TUN capture was not tested")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, default=ROOT / "build" / "Engine-Windows" / "mihomo.exe")
    run(parser.parse_args().core.resolve(strict=True))
