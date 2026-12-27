"""Keep network membership separate from local helpers and denied starts.

A receipt can satisfy job accounting only. It cannot grant proxy access.
Only the exact WFP-covered images are eligible for the proxy's live PID set.
"""
from collections import deque
import hashlib
import json
from pathlib import Path
import re
import time

from . import antigravity_console, antigravity_listing, compat, instance_guard as guard, win32

# Bound the sealed file and per-create work regardless of the number of
# browser tabs or extension retries. The agent retains its own seen set.
# Missing identities are never inferred from the aggregate display counters.
_LIMIT = 256
_SOURCES = ("", "native", "chatgpt")


class Decisions:
    def __init__(self, record):
        self.record = record
        self.items = deque(maxlen=_LIMIT)
        self.blocked = 0
        self.last = self.source = ""
        self.key = hashlib.sha256(record["job"].encode("utf-8")).hexdigest()
        self.path = compat.DATA / f"admission-{self.key}.bin"

    def remember(self, pid, birth, *, denied=False, image="", source=""):
        self.items.append((pid, birth))
        if denied:
            self.blocked += 1
            self.last = guard.safe_name(image)
            self.source = source if source in _SOURCES else ""
        payload = json.dumps([list(self.items), self.blocked, self.last, self.source]).encode()
        compat._write(self.path, win32.protect(payload, self.key.encode()))

    def _read(self):
        try:
            raw = compat._retry(self.path.read_bytes)
        except FileNotFoundError:
            return set(), 0, "", ""
        data = json.loads(win32.unprotect(raw, self.key.encode()))
        if not isinstance(data, list) or len(data) != 4:
            raise ValueError("Invalid launch decisions")
        values, blocked, name, source = data
        if (not isinstance(values, list) or len(values) > _LIMIT or type(blocked) is not int
                or blocked < self.record.get("blocked", 0) or not isinstance(name, str)
                or source not in _SOURCES):
            raise ValueError("Invalid launch decisions")
        verified = set()
        for pair in values:
            if (not isinstance(pair, list) or len(pair) != 2
                    or not all(type(n) is int and n > 0 for n in pair)):
                raise ValueError("Invalid launch identity")
            verified.add(tuple(pair))
        return verified, blocked, guard.safe_name(name), source

    def reconcile(self, history, total):
        if guard.created(self.record["launcher"]) != self.record["launcherCreated"]:
            raise OSError("Launch supervision lost")
        # Job and creation events have independent queues. Wait for proof, never
        # turn a transient PID or an unverified short-lived process into a grant.
        deadline = time.monotonic() + .45
        while len(history.seen) < total:
            verified, blocked, last, source = self._read()
            with history.changed:
                history.seen.update(verified)
                if blocked:
                    self.record.update(blocked=blocked, lastBlocked=last, blockedSource=source)
                if len(history.seen) >= total or time.monotonic() >= deadline:
                    return
                history.changed.wait(.02)

    def close(self):
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass


class Policy:
    """One policy per launch. Local roles are never added to allowed."""
    def __init__(self, record):
        self.record = record
        self.network = {win32.native_path(p) for p in record["allowed"]}
        self.chrome = Path(record["allowed"][0]).name.lower() == "chrome.exe"
        self.console = antigravity_console.expected(record["allowed"])
        self.listing = antigravity_listing.expected(record["allowed"][0], self.console)
        self.bridge = None
        self.bridges = None
        if self.console:
            from .antigravity_bridge import Bridge
            self.bridge = Bridge(record["allowed"][0])
        self.receipts = Decisions(record)
        self.job = win32._check(guard._OpenJob(4, False, record["job"]))

    def local(self, handle, pid, stamp, image):
        if not self.console:
            return False
        if image == self.console[0]:
            # The console association only exists AFTER the OS host starts.
            # The startup form contains one numeric console handle and can
            # neither select a shell nor carry an arbitrary command.
            owner = antigravity_listing._owner(self.job, handle, pid, stamp)
            if not owner or not (owner[2] == self.console[1] or
                                 self.listing and owner in self.listing.verified):
                return False
            host = Path(guard._image(handle))
            command = win32.command_line(pid) or ""
            return (win32.native_path(host) == image and
                    re.fullmatch(re.escape("\\??\\" + str(host)) + r" 0x[0-9a-f]{1,16}",
                                 command, re.IGNORECASE) is not None)
        if self.listing and self.listing.check(self.job, handle, pid, stamp, image):
            return True
        if not self.bridge.accept(self.job, handle, pid, stamp, image):
            return False
        # Antigravity normally asks a separate taskkill.exe to clean up
        # background Node helpers. Own just this verified subtree instead.
        if self.bridges is None:
            group = win32._check(win32.CreateJob(None, None))
            try:
                import ctypes
                limits = win32._Limits(flags=guard._KILL_ON_CLOSE)
                win32._check(win32.SetJob(group, 9, ctypes.byref(limits), ctypes.sizeof(limits)))
                self.bridges = group
            except BaseException:
                win32.CloseHandle(group)
                raise
        child = win32._check(win32.OpenProcess(0x1101, False, pid))
        try:
            return (guard._birth(child) == stamp and antigravity_console._in_job(self.job, child)
                    and bool(win32.AssignJob(self.bridges, child)))
        finally:
            win32.CloseHandle(child)

    def admit(self, pid, handle):
        """Only called during a CREATE_PROCESS event in the newly launched tree."""
        stamp = guard._birth(handle)
        image = guard._image(handle, native=True)
        if not stamp or not antigravity_console._in_job(self.job, handle):
            raise OSError("Unverified launch")
        if image in self.network:
            if self.chrome and pid != self.record["pid"]:
                # A short-lived renderer can exit before its job notification
                # is processed. This receipt proves creation, not live access.
                self.receipts.remember(pid, stamp)
            return
        try:
            local = self.local(handle, pid, stamp, image)
        except (OSError, ValueError, AttributeError):
            local = False
        source = ""
        if not local:
            if self.chrome:
                # Diagnostic attribution is optional. Its failure must never
                # release a stopped child or authorize a command interpreter.
                try:
                    from . import chrome_native
                    source = chrome_native.classify(self.record, self.job, handle, pid, stamp, image)
                except Exception:
                    source = ""
            # Never look up a process by name or terminate an existing instance.
            # Reopen only this still-paused child, reconfirm lifetime and job.
            child = win32._check(win32.OpenProcess(0x1001, False, pid))
            try:
                if (guard._birth(child) != stamp or not antigravity_console._in_job(self.job, child)
                        or guard._image(child, native=True) != image):
                    raise OSError("Changed child identity")
                import _winapi
                _winapi.TerminateProcess(child, 5)
            finally:
                win32.CloseHandle(child)
        self.receipts.remember(pid, stamp, denied=not local, image=image, source=source)

    def close_bridges(self):
        if self.bridges is not None:
            win32.CloseHandle(self.bridges)
            self.bridges = None

    def close(self):
        self.close_bridges()
        if self.bridge:
            self.bridge.close()
        win32.CloseHandle(self.job)
