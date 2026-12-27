"""Real Windows job, TCP owner checks, and exclusive ingress on isolated loopback.

The only upstream is a separate local echo fixture. Application binding and
WFP are mocked, so this suite cannot install filters or change user settings.
"""
import os
from pathlib import Path
from types import SimpleNamespace
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

HOME = tempfile.TemporaryDirectory()
os.environ["ROUTEBAR_HOME"] = HOME.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routebar_win import exclusive_proxy as proxy, instance_guard as guard, wfp


PYTHON = sys._base_executable
HELPER = str(Path(PYTHON).with_name("pythonw.exe"))
LOOPBACK = "127.0.0.1"

_COMMON = """
import os, socket, sys, time
from pathlib import Path
home = Path(os.environ["ROUTEBAR_HOME"])
end = time.monotonic() + 12
def running(stop="finish"):
    return not (home / stop).exists() and time.monotonic() < end
"""

_ECHO = _COMMON + """
import select
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    (home / "port.tmp").write_text(str(listener.getsockname()[1]))
    (home / "port.tmp").replace(home / "port")
    peers = [listener]
    while running("stop-echo"):
        for peer in select.select(peers, [], [], .05)[0]:
            if peer is listener:
                peers.append(listener.accept()[0])
                continue
            try:
                data = peer.recv(128)
                if data:
                    with (home / "observed").open("ab") as log:
                        log.write(data)
                    peer.sendall(data)
                    continue
            except OSError:
                pass
            peer.close()
            peers.remove(peer)
"""

_CLIENT = _COMMON + """
import subprocess
role, port = sys.argv[1:3]
payload = role.encode()
try:
    with socket.create_connection(("127.0.0.1", int(port)), timeout=3) as client:
        client.sendall(payload)
        with client.makefile("rb") as reader:
            if reader.read(len(payload)) != payload:
                raise ConnectionError()
        (home / role).touch()
        client.settimeout(.05)
        helper = None
        while running():
            if role == "main" and not helper and (home / "spawn").exists():
                helper = subprocess.Popen([sys.argv[3], "-IB", "-c", sys.argv[4], "helper", port],
                                          creationflags=subprocess.DETACHED_PROCESS)
            try:
                if not client.recv(1):
                    break
            except TimeoutError:
                pass
except OSError:
    pass
(home / (role + "-closed")).touch()
while running():
    time.sleep(.02)
"""


def eventually(check):
    deadline = time.monotonic() + 5
    while not check():
        if time.monotonic() > deadline:
            raise AssertionError("Local fixture did not reach expected state")
        time.sleep(.02)


class ExclusiveInstance(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(guard.compat, "DATA", self.home))
        self.enterContext(patch.object(guard.agent, "INFO", self.home / "agent.json"))
        self.env = dict(os.environ, ROUTEBAR_HOME=str(self.home))
        guard.compat._write(guard.agent.INFO, {"pid": os.getpid()})
        self.echo = subprocess.Popen([PYTHON, "-IB", "-c", _ECHO], env=self.env,
                                     creationflags=subprocess.DETACHED_PROCESS)
        self.addCleanup(self.finish_echo)
        eventually((self.home / "port").exists)
        port = int((self.home / "port").read_text())
        with socket.socket() as reservation:
            reservation.bind((LOOPBACK, 0))
            self.address = reservation.getsockname()
        cfg, meta = {"port": port}, {"name": "test-only"}
        self.row = dict(id="0178abef26781ade", port=port, exclusivePort=self.address[1], path=PYTHON, strict=True)
        self.rec = dict(main=PYTHON, host="RouteBar.exe", port=port, ingress=self.address[1],
                        pin=proxy.exclusive.fingerprint(cfg, meta), helpers=[])
        self.enterContext(patch.object(proxy.apps, "load", return_value=[self.row]))
        self.enterContext(patch.object(proxy.exclusive, "read", return_value=self.rec))
        self.enterContext(patch.object(proxy.exclusive, "_check_paths", return_value=[HELPER]))
        self.enterContext(patch.object(wfp, "verify", return_value=True))
        self.control = SimpleNamespace()
        self.enterContext(proxy.registering(self.echo, cfg, meta, self.control))
        self.control.notify_gate(True)
        self.manager = proxy.Manager()
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.manager.serve, args=(self.stop.is_set,), daemon=True)
        self.worker.start()
        self.child = None
        self.addCleanup(self.shutdown)

    def finish_echo(self):
        (self.home / "stop-echo").touch()
        self.assertEqual(self.echo.wait(5), 0)

    def shutdown(self):
        try:
            (self.home / "finish").touch()
            if self.child is not None:
                self.assertEqual(self.child.wait(5), 0)
            eventually(lambda: not self.manager.listeners and guard.status(self.row) is None)
        finally:
            self.stop.set()
            self.worker.join(2)
        self.assertFalse(self.worker.is_alive())
        self.assertNotIn(self.row["id"], guard._sessions)

    def start(self, helpers):
        self.rec["helpers"] = helpers
        args = ["-IB", "-c", _CLIENT, "main", str(self.address[1]), HELPER, _CLIENT]
        self.child = guard.launch(self.row, PYTHON, args, self.env, helpers)
        eventually((self.home / "main").exists)
        return self.manager.listeners[self.row["id"]]

    def test_authorized_app_and_helper_only_then_release(self):
        listener = self.start([HELPER])
        self.assertNotIn(os.getpid(), listener.members)
        self.assertEqual(listener.members, {self.child.pid: self.child.created})
        # This test process knows the address but is outside the controlled job.
        try:
            with socket.create_connection(self.address, timeout=3) as outsider:
                outsider.sendall(b"outsider")
                self.assertEqual(outsider.recv(32), b"")
        except ConnectionResetError:
            pass
        self.assertEqual((self.home / "observed").read_bytes(), b"main")
        (self.home / "spawn").touch()
        eventually((self.home / "helper").exists)
        self.assertEqual((self.home / "observed").read_bytes(), b"mainhelper")
        self.assertEqual(len(listener.members), 2)
        for pid, stamp in listener.members.items():
            self.assertEqual(guard.created(pid), stamp)
        (self.home / "finish").touch()
        eventually(listener.stop.is_set)
        eventually(lambda: not listener.thread.is_alive())
        self.assertEqual(listener.listener.fileno(), -1)
        self.assertIsNone(self.echo.poll())

    def test_unknown_helper_revokes_running_tunnel_but_keeps_app_alive(self):
        listener = self.start([])
        (self.home / "spawn").touch()
        eventually(listener.stop.is_set)
        eventually((self.home / "main-closed").exists)
        eventually((self.home / "helper-closed").exists)
        fault = guard.status(self.row)
        self.assertEqual(fault["state"], "fault")
        self.assertIn("未受保护", fault["reason"])
        self.assertEqual(fault["pids"], {})
        self.assertEqual(guard.created(self.child.pid), self.child.created)
        self.assertFalse(self.manager.listeners)
        self.assertFalse((self.home / "helper").exists())
        self.assertEqual((self.home / "observed").read_bytes(), b"main")


if __name__ == "__main__":
    unittest.main()
