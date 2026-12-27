"""Ordinary user processes for the opt-in, time-limited Windows TUN test.

The caller owns the routes and supplies the already verified public exits.
Neither the address nor the response is logged or written to disk.
"""
from contextlib import ExitStack
import ipaddress
import os
from pathlib import Path
import subprocess
import time

from provider_live import Failure, require


def _public(address):
    ip = ipaddress.ip_address(address)
    require(ip.is_global and not ip.is_multicast and not ip.is_reserved and "%" not in str(ip),
            "expected a public probe address")
    return ip


def _reap(child):
    try:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=2)
    finally:
        child.stdout.close()


def _observe(children, win32, destination):
    ids = {child.pid for child in children}
    require(len(ids) == 2, "expected two curl processes")
    end = time.monotonic() + 22
    overlap = False
    while running := {child.pid for child in children if child.poll() is None}:
        require(time.monotonic() < end, "TUN curl timeout")
        connected = set()
        for row in win32.tcp_table():
            if row.pid in running and row.state == win32.ESTABLISHED:
                require((row.remote, row.rport) == (destination, 443), "unexpected curl TCP destination")
                connected.add(row.pid)
        overlap |= connected == ids
        time.sleep(.025)
    require(all(c.returncode == 0 for c in children), "TUN curl HTTPS request failed")
    require(overlap, "did not observe both direct curl sockets simultaneously")


def probe_pair(clients, expected, destination, folder):
    """Check the two paths concurrently. Raise only fixed, non-sensitive errors."""
    try:
        from routebar_win import compat, force, win32

        require(not force.elevated(), "run the TUN clients without elevation")
        require(len(clients) == len(expected) == 2, "two clients and exits required")
        paths = tuple(Path(p).resolve(strict=True) for p in clients)
        require(paths[0].parent != paths[1].parent and all(
            p.name.lower() == "curl.exe" and p.is_file() for p in paths), "two distinct curl paths required")
        exits = tuple(str(_public(addr)) for addr in expected)
        require(exits[0] != exits[1], "two distinct public exits required")
        require(_public(destination).version == 4, "the TUN probe requires an IPv4 destination")

        # Do not inherit proxy variables, CURL_HOME, TLS tracing or caller configuration.
        env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "TEMP", "TMP")
               if k in os.environ}
        options = ["-q", "--noproxy", "*", "--ipv4", "--resolve", f"www.cloudflare.com:443:{destination}",
                   "--silent", "--fail", "--http1.1", "--connect-timeout", "8", "--max-time", "18",
                   "--max-filesize", "1024", "--limit-rate", "80", compat.lanes.PROBE]
        with ExitStack() as stack:
            children = []
            for path in paths:
                child = subprocess.Popen([path, *options], cwd=folder, env=env, stdin=subprocess.DEVNULL,
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                         creationflags=subprocess.CREATE_NO_WINDOW)
                stack.callback(_reap, child)
                children.append(child)
            _observe(children, win32, destination)
            for child, wanted in zip(children, exits):
                body = child.communicate(timeout=2)[0]
                try:
                    actual = compat.trace_address(body)
                except Exception:
                    raise Failure("invalid TUN probe response") from None
                require(actual == wanted, "TUN public exit mismatch")
    except Failure:
        raise
    except Exception:
        # Windows exceptions and curl output may contain the complete command or path.
        raise Failure("TUN client setup or execution failed") from None
