"""Opt-in Windows test of two provider exits and simultaneous process-path rules.

Use the same --profile, --package and --limit as provider_live.py. Requires an
authorized local Clash profile and two different verified public exits. This
test supplies an explicit loopback proxy. It never enables TUN or auto-routing.
"""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from provider_live import Failure, ROOT, require, run

LOOP = "127.0.0.1"


def observe(core, clients, mixed, ports, win32):
    """Correlate the two simultaneous connections with this test's process IDs."""
    pids = {client.pid for client in clients}
    routes = {(LOOP, port) for port in ports}
    concurrent = False
    upstream = set()
    deadline = time.monotonic() + 22
    while any(client.poll() is None for client in clients):
        require(time.monotonic() < deadline, "concurrent curl timeout")
        require(core.poll() is None, "policy core exited")
        connected = set()
        for row in win32.tcp_table():
            if row.state != win32.ESTABLISHED:
                continue
            target = (row.remote, row.rport)
            if row.pid in pids:
                require(target == (LOOP, mixed), "curl bypassed the common listener")
                connected.add(row.pid)
            if row.pid == core.pid and row.lport != mixed:
                require(target in routes, "unexpected policy core destination")
                upstream.add(target)
        concurrent |= connected == pids
        time.sleep(.025)
    require(concurrent, "did not observe overlapping curl connections")
    require(upstream == routes, "did not observe both upstream connections")


def probe(core_path, folder, clients, ports, expected):
    from routebar_win import compat, win32
    from force_live import launch, process

    bindings = [dict(path=str(path), port=port) for path, port in zip(clients, ports)]
    with ExitStack() as stack:
        # launch builds the product policy, drops tun and adds a random loopback mixed-port.
        core, mixed = launch(stack, core_path, folder, bindings)
        children = []
        for path in clients:
            # -q must come first to ignore the private .curlrc from provider_live.
            args = [path, "-q", "--silent", "--fail", "--connect-timeout", "8",
                    "--max-time", "18", "--limit-rate", "80", "--noproxy", "",
                    "--proxy", f"http://{LOOP}:{mixed}", compat.lanes.PROBE]
            children.append(stack.enter_context(process(args, folder)))
        observe(core, children, mixed, ports, win32)
        for index, (child, port) in enumerate(zip(children, ports), 1):
            body = child.communicate(timeout=3)[0]
            require(child.returncode == 0, f"curl {index} HTTPS request failed")
            try:
                actual = compat.trace_address(body)
            except Exception:
                raise Failure(f"curl {index} probe response invalid") from None
            require(actual == expected[port], f"curl {index} public exit mismatch")
        require(core.poll() is None, "policy core exited during probe")


def on_pair(api, expected):
    require(len(expected) == len(set(expected.values())) == 2, "two distinct exits required")
    core = api.cli.parent / "engine/mihomo.exe"
    require(core.is_file(), "packaged core missing")
    source = Path(os.environ["SystemRoot"]) / "System32/curl.exe"
    require(source.is_file(), "Windows curl missing")
    with tempfile.TemporaryDirectory(prefix="policy-", dir=api.home) as temp:
        folder = Path(temp)
        clients = (Path(shutil.copy2(source, folder)), api.curl)
        require(clients[0] != clients[1] and all(c.name.lower() == "curl.exe" for c in clients),
                "two distinct curl paths required")
        ports = tuple(expected)
        for name, order in (("initial", ports), ("swapped", ports[::-1])):
            working = folder / name
            working.mkdir()
            probe(core, working, clients, order, expected)
            print("PASS", name, "simultaneous curl process paths and distinct provider exits", flush=True)
    print("PASS loopback process policy only; no TUN capture tested", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--package", type=Path, default=ROOT / "dist/RouteBar")
    parser.add_argument("--limit", type=int, choices=range(1, 13), default=6)
    parser.add_argument("--preflight", action="store_true",
                        help="Also run the packaged, non-elevated force check. Requires system proxy off.")
    args = parser.parse_args()
    def validate(api, expected):
        if args.preflight:
            api.command("force", "check")
            require(api.status()["force"]["state"] == "off", "preflight changed TUN state")
            print("PASS packaged force check without activation", flush=True)
        on_pair(api, expected)
    try:
        with tempfile.TemporaryDirectory(prefix="routebar-policy-live-") as folder:
            return run(Path(folder).absolute(), args.profile, args.package.absolute(), args.limit, validate)
    except Failure as exc:
        print("FAIL", exc)
    except (Exception, KeyboardInterrupt) as exc:
        print("FAIL", type(exc).__name__)
    return 1


if __name__ == "__main__":
    sys.exit(main())
