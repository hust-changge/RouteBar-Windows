"""On-demand node latency using a disposable, listener-free Mihomo core."""

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
import json
import re
import secrets
import tempfile
import time
from urllib.parse import urlencode

from . import compat, win32

subscriptions = compat.subscriptions
_CONCURRENCY = 3
_START_INTERVAL = 0.05
_BATCH = 256
_TIMEOUT_MS = 10000
# Match Clash Verge's default node probe. A 204 is just a timing sample,
# never evidence of a trusted exit. Routes keep their own HTTPS IP check.
DELAY_URL = "http://cp.cloudflare.com/generate_204"


@dataclass(frozen=True)
class UnexpectedResponse:
    """The HTTP exchange was timed, but it did not return the requested 204."""
    ms: int


def _batches(node_ids, on_result, cancelled):
    """Decrypt each feed once. Apply the same positive projection as subscriptions.node."""
    feeds = {}
    for key in dict.fromkeys(node_ids):
        if cancelled.is_set():
            return
        if re.fullmatch(subscriptions.ID + r"\." + subscriptions.ID, key):
            feeds.setdefault(key.split(".")[0], []).append(key)
        else:
            on_result(key, None)

    batch = {}
    for sid, keys in feeds.items():
        if cancelled.is_set():
            return
        try:
            nodes = subscriptions._load(sid)["nodes"]
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            nodes = {}
        for key in keys:
            if cancelled.is_set():
                return
            try:
                src = nodes[key]
                if src["type"] not in subscriptions.KINDS:
                    raise ValueError()
                # Names used in controller paths are synthetic and never reserved.
                proxy = subscriptions._proxy(src, src["type"], f"Probe{len(batch)}")
                # Always verify TLS when probing, even if the feed opts out.
                # Only this disposable copy changes, never the stored route.
                if "skip-cert-verify" in proxy:
                    proxy["skip-cert-verify"] = False
                batch[key] = proxy
            except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                on_result(key, None)
            if len(batch) == _BATCH:
                yield batch
                batch = {}
    if batch:
        yield batch


def _delay(pipe, name):
    query = urlencode(dict(url=DELAY_URL, timeout=_TIMEOUT_MS, expected=204))
    try:
        raw = pipe.request("GET", f"/proxies/{name}/delay?{query}", timeout=_TIMEOUT_MS / 1000 + 2)
        delay = json.loads(raw)["delay"]
        if type(delay) is int and 0 < delay < _TIMEOUT_MS:
            # The delay endpoint can return a positive number even for a 503.
            # Keep anomalous timings separate from successful samples.
            status = json.loads(pipe.request("GET", f"/proxies/{name}"))
            alive = status["extra"][DELAY_URL]["alive"]
            if alive is True:
                return delay
            if alive is False:
                return UnexpectedResponse(delay)
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def _run(batch, on_result, cancelled):
    config = {
        "allow-lan": False, "external-controller": "", "mode": "rule",
        "log-level": "silent", "find-process-mode": "off", "ipv6": True,
        "dns": {"enable": False}, "tun": {"enable": False},
        "unified-delay": True,
        "profile": {"store-selected": False},
        "proxies": list(batch.values()), "rules": ["MATCH,REJECT"],
    }
    pipe = win32.Pipe("routebar.probe." + secrets.token_hex(16))
    with tempfile.TemporaryDirectory(prefix="routebar.probe.", ignore_cleanup_errors=True) as directory, \
            ThreadPoolExecutor(max_workers=_CONCURRENCY) as pool:
        child = compat.relay.start(compat.CORE, directory, config, pipe)
        try:
            deadline = time.monotonic() + 5
            # The controller can start serving HTTP before its proxy table is
            # installed. Don't turn transient startup 404s into failed probes.
            first = next(iter(batch.values()))["name"]
            while not cancelled.is_set():
                if child.poll() is not None:
                    return False
                if time.monotonic() >= deadline:
                    raise TimeoutError()
                if pipe.exists():
                    try:
                        pipe.request("GET", f"/proxies/{first}", timeout=1)
                        break
                    except TimeoutError:
                        raise
                    except OSError:
                        pass
                cancelled.wait(0.05)

            pending = {}
            remaining = iter(batch.items())
            while not cancelled.is_set():
                while len(pending) < _CONCURRENCY and not cancelled.is_set():
                    entry = next(remaining, None)
                    if entry is None:
                        break
                    # Space out overlapping handshakes on shared relays. The
                    # wait is cancellable and outside the core's timed request.
                    if pending and cancelled.wait(_START_INTERVAL):
                        break
                    key, proxy = entry
                    pending[pool.submit(_delay, pipe, proxy["name"])] = key
                if not pending:
                    break
                done, _ = wait(pending, timeout=0.05, return_when=FIRST_COMPLETED)
                for future in done:
                    if cancelled.is_set():
                        break
                    on_result(pending.pop(future), future.result())
            return True
        finally:
            # Close the core before joining workers to interrupt in-flight pipe I/O.
            compat.stop_core(child)


def _test_batch(batch, on_result, cancelled):
    if cancelled.is_set():
        return
    try:
        if _run(batch, on_result, cancelled):
            return
    except OSError:
        pass
    else:
        # Mihomo can reject a protocol setting (e.g. a cipher) accepted by the
        # parser. Isolate it so one malformed entry cannot break a whole feed.
        if len(batch) > 1:
            items = list(batch.items())
            cut = len(items) // 2
            _test_batch(dict(items[:cut]), on_result, cancelled)
            _test_batch(dict(items[cut:]), on_result, cancelled)
            return
    for key in batch:
        if not cancelled.is_set():
            on_result(key, None)


def measure(node_ids, on_result, cancelled):
    """Report each ID with milliseconds, UnexpectedResponse or None until cancelled."""
    for batch in _batches(node_ids, on_result, cancelled):
        _test_batch(batch, on_result, cancelled)
