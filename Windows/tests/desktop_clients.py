"""Opt-in Windows desktop TUN clients. Never launch a browser in its normal profile.

The GUI checks the exit in the same window as the observed connection.
The separate command-line probe is only an optional diagnostic.
"""
from contextlib import contextmanager, ExitStack, nullcontext
import ctypes
from html.parser import HTMLParser
import ipaddress
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from provider_live import Failure, require

_STAGED = set()
_RESOURCES = {".dll", ".pak", ".sig", ".bin", ".manifest", ".dat", ".json"}
_TARGET = "www.cloudflare.com"


def _version(exe):
    api = ctypes.WinDLL("version")
    name = ctypes.c_wchar_p(str(exe))
    size = api.GetFileVersionInfoSizeW(name, None)
    require(0 < size < 16 << 20, "browser version resource missing")
    data = ctypes.create_string_buffer(size)
    pointer, length = ctypes.c_void_p(), ctypes.c_uint()
    require(api.GetFileVersionInfoW(name, 0, size, data)
            and api.VerQueryValueW(data, ctypes.c_wchar_p("\\"), ctypes.byref(pointer), ctypes.byref(length))
            and length.value >= 16, "browser version unreadable")
    words = ctypes.cast(pointer, ctypes.POINTER(ctypes.c_uint32))
    require(words[0] == 0xFEEF04BD, "invalid browser version")
    return ".".join(str(n) for n in (words[2] >> 16, words[2] & 65535, words[3] >> 16, words[3] & 65535))


def _install(relative):
    for key in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"):
        if os.getenv(key):
            path = Path(os.environ[key]) / relative
            if path.is_file() and path.resolve() == path:
                return path
    raise Failure("Chrome and Edge program files required")


def _copy(exe, dest):
    source = exe.parent / _version(exe)
    require(source.resolve() == source and (source / exe.with_suffix(".dll").name).is_file(),
            "no matching browser resource directory")
    # No user data, installers, extensions or links to the original executable.
    dest.mkdir()
    out = Path(shutil.copyfile(exe, dest / exe.name))
    for folder in (source, source / "Locales"):
        require(folder.resolve() == folder, "unexpected browser resource link")
        target = dest / folder.relative_to(exe.parent)
        target.mkdir()
        for file in folder.iterdir():
            if (file.suffix.lower() in _RESOURCES and file.is_file()
                    and not file.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                shutil.copyfile(file, target / file.name)
    return out


@contextmanager
def stage(home):
    """Keep the copied programs available for assignment and both test phases."""
    stack = ExitStack()
    try:
        try:
            from routebar_win import force
            require(not force.elevated(), "desktop test requires standard user")
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="desktop-", dir=home))).resolve()
            clients = (_copy(_install("Google/Chrome/Application/chrome.exe"), root / "Chrome"),
                       _copy(_install("Microsoft/Edge/Application/msedge.exe"), root / "Edge"))
        except Exception:
            raise Failure("unable to stage isolated Chrome and Edge program files") from None
        _STAGED.add(clients)
        try:
            yield clients
        finally:
            _STAGED.discard(clients)
    finally:
        try:
            stack.close()
        except OSError:
            raise Failure("isolated program cleanup incomplete") from None


def _args(exe, profile, destination, headed):
    from routebar_win import compat
    ip = ipaddress.IPv4Address(destination)
    require(ip.is_global and not ip.is_multicast and not ip.is_reserved, "expected a public IPv4 target")
    args = [str(exe), f"--user-data-dir={profile}", "--no-first-run", "--no-default-browser-check",
            "--no-proxy-server", f"--host-resolver-rules=MAP {_TARGET} {ip}",
            "--disable-sync", "--disable-background-networking", "--disable-quic"]
    if headed:
        return args + ["--start-minimized", "--app=" + compat.lanes.PROBE]
    # Limit page loading before capture. A blank page or incomplete trace
    # still fails validation, even if the browser returns a zero exit code.
    return args + ["--headless=new", "--disable-gpu", "--timeout=9000", "--dump-dom", compat.lanes.PROBE]


# The launcher cannot create descendants until it has been assigned to this
# test's kill-on-close job. No shell, process-name termination or sandbox bypass.
_LAUNCHER = """
import subprocess, sys
if sys.stdin.buffer.read(1) != b'1':
    sys.exit(2)
headed = '--dump-dom' not in sys.argv
si = subprocess.STARTUPINFO()
if headed:
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 7
child = subprocess.Popen(sys.argv[1:], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL if headed else subprocess.PIPE, startupinfo=si)
if headed:
    sys.exit(child.wait())
# Edge can retain background processes and the stdout pipe after dumping
# the entire page. Stop at the completed document, not at process exit.
page = b''
while len(page) < 2048 and b'</html>' not in page.lower():
    chunk = child.stdout.read1(2048 - len(page))
    if not chunk:
        break
    page += chunk
if b'</html>' not in page.lower():
    sys.exit(2)
sys.stdout.buffer.write(page)
"""


@contextmanager
def _pair(clients, destination, folder, headed, pages=None):
    from routebar_win import force, win32
    require(not force.elevated() and tuple(clients) in _STAGED, "expected two staged ordinary-user clients")
    env = {k: v for k, v in os.environ.items()
           if not k.upper().endswith("_PROXY") and not k.upper().startswith(("CHROME_", "EDGE_", "SSLKEYLOGFILE"))}
    with tempfile.TemporaryDirectory(dir=folder, prefix="profiles-") as session:
        job = win32._check(win32.CreateJob(None, None))
        helpers = []
        try:
            limits = win32._Limits(flags=0x2000)
            win32._check(win32.SetJob(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)))
            for index, exe in enumerate(clients):
                profile = Path(session) / exe.stem
                profile.mkdir()
                args = _args(exe, profile, destination, headed)
                if pages:
                    args[-1] = "--app=" + pages[index]
                helper = subprocess.Popen([sys.executable, "-IB", "-c", _LAUNCHER, *args],
                                          env=env, cwd=session, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                          stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
                helpers.append(helper)
                win32._check(win32.AssignJob(job, int(helper._handle)))
            for helper in helpers:
                helper.stdin.write(b"1")
                helper.stdin.close()
            yield helpers
        finally:
            win32.CloseHandle(job)
            for helper in helpers:
                if not helper.stdin.closed:
                    helper.stdin.close()
                try:
                    helper.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    helper.kill()
                    helper.wait(timeout=2)
                finally:
                    helper.stdout.close()
            # Allow descendant file handles to close before removing fresh profiles.
            until = time.monotonic() + 3
            while any(p.path and Path(p.path) in clients for p in win32.processes()):
                require(time.monotonic() < until, "desktop process cleanup incomplete")
                time.sleep(.1)


def gui_pair(clients, destination, folder, expected=None):
    """Observe live GUI browser processes. TUN controller evidence is required separately."""
    try:
        from routebar_win import win32
        from desktop_trace import callbacks
        results = callbacks(expected) if expected else nullcontext((None, None))
        with results as (pages, verdicts), _pair(clients, destination, folder, True, pages) as helpers:
            observed, seen = set(), set()
            start = time.monotonic()
            end = start + (19 if expected else 8)
            while time.monotonic() < end:
                for index, proc in enumerate(helpers):
                    if proc.poll() is not None and (not verdicts or not verdicts[index]):
                        raise Failure(f"browser {index + 1} exited before a GUI result")
                owners = {p.pid: Path(p.path) for p in win32.processes() if p.path and Path(p.path) in clients}
                seen.update(owners.values())
                observed.update(owners[t.pid] for t in win32.tcp_table()
                                if t.pid in owners and t.state == win32.ESTABLISHED
                                and t.remote == destination and t.rport == 443)
                if verdicts and all(verdicts) and time.monotonic() - start >= 3:
                    break
                time.sleep(.06)
            require(seen == set(clients), "did not observe both isolated GUI browser paths")
            print(f"GUI Chrome and Edge running; target TCP sampled for {len(observed)}/2 paths", flush=True)
            if verdicts:
                for name, verdict in zip(("Chrome", "Edge"), verdicts):
                    require(verdict == "match", f"{name} GUI exit {verdict or 'not received'}")
                    print(f"PASS {name} GUI HTTPS exit matched", flush=True)
    except Failure:
        raise
    except Exception:
        raise Failure("isolated GUI browser test failed") from None


class _Trace(HTMLParser):
    def __init__(self):
        super().__init__()
        self.blocks = []

    def handle_data(self, data):
        self.blocks.extend(line for line in data.splitlines() if line.startswith("ip="))


def _address(body):
    from routebar_win import compat
    page = _Trace()
    page.feed(body.decode("utf-8"))
    page.close()
    return compat.trace_address("\n".join(page.blocks).encode("ascii"))


def exit_pair(clients, expected, destination, folder):
    """Verify the HTTPS trace for each path separately from the headed observation."""
    try:
        require(len(expected) == len(set(expected)) == 2, "expected two different browser exits")
        with _pair(clients, destination, folder, False) as helpers:
            end = time.monotonic() + 20
            for index, (helper, address) in enumerate(zip(helpers, expected), 1):
                require(helper.wait(timeout=max(0, end - time.monotonic())) == 0,
                        f"browser {index} trace command failed")
                require(_address(helper.stdout.read(2048)) == address, f"browser {index} exit mismatch")
    except Failure:
        raise
    except Exception:
        raise Failure("isolated headless trace unavailable or invalid") from None
