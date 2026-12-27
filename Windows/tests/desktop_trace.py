"""Receive only exit comparisons from two fresh GUI windows over loopback."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import secrets
import threading

from provider_live import require

_PAGE = """<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<title>RouteBar · 网络检查</title>
<body><h2>RouteBar</h2><p id="message">正在检查此浏览器的出口，请稍候。</p>
<script nonce="__NONCE__">
async function verify() {
  const result = document.getElementById("message");
  let address = "";
  for (let n = 0; n < 2; ++n) {
    try {
      const response = await fetch("https://www.cloudflare.com/cdn-cgi/trace", {
        credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer",
        redirect: "error", signal: AbortSignal.timeout(7500)
      });
      if (!response.ok) continue;
      const match = (await response.text()).match(/^ip=([a-fA-F0-9.:]+)$/m);
      if (match) {address = match[1]; break;}
    } catch (_) {}
  }
  const reply = await fetch(location.pathname, {
    method:"POST", credentials:"omit", cache:"no-store", body: address
  });
  result.textContent = reply.ok && address ? "检测完成，窗口将自动关闭。" : "未能完成检测。";
}
verify();
</script></body></html>"""


class _Server(ThreadingHTTPServer):
    allow_reuse_address = False

    def handle_error(self, request, client_address):
        pass  # No user data, paths or exception text in test logs.


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _valid(self):
        return self.headers.get("Host") == self.server.host and self.path in self.server.slots

    def do_GET(self):
        if not self._valid():
            return self.send_error(404)
        nonce = secrets.token_hex(16)
        body = _PAGE.replace("__NONCE__", nonce).encode()
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; "
                         f"script-src 'nonce-{nonce}'; connect-src 'self' https://www.cloudflare.com")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        from routebar_win import compat
        allowed = self._valid() and self.headers.get("Origin") == self.server.origin
        self.connection.settimeout(2)
        try:
            size = int(self.headers["Content-Length"])
            if size < 0 or size > 4096 or self.headers.get("Transfer-Encoding"):
                return self.send_error(400 if allowed else 403)
            # With an unread body Windows can reset the connection before the
            # browser receives the error. Drain only small, length-bound requests.
            raw = self.rfile.read(size)
            if not allowed:
                return self.send_error(403)
            if size > 64 or len(raw) != size:
                return self.send_error(400)
            if b"\n" in raw or b"\r" in raw:
                return self.send_error(400)
            result = compat.trace_address(b"ip=" + raw) if raw else None
        except (TypeError, ValueError, OSError):
            return self.send_error(400)
        slot = self.server.slots[self.path]
        verdict = "unavailable" if not result else "match" if result == self.server.expected[slot] else "mismatch"
        with self.server.lock:
            if self.server.verdicts[slot] is not None:
                return self.send_error(409)
            self.server.verdicts[slot] = verdict
        self.send_response(204)
        self.end_headers()


@contextmanager
def callbacks(expected):
    """One unguessable, single-use path per browser. No endpoint accepts a proxy URL."""
    require(len(expected) == 2, "two expected exits required")
    with _Server(("127.0.0.1", 0), _Handler) as server:
        server.host = f"127.0.0.1:{server.server_port}"
        server.origin = "http://" + server.host
        server.slots = {"/" + secrets.token_hex(24): i for i in range(2)}
        server.verdicts = [None, None]
        server.expected = expected
        server.lock = threading.Lock()
        thread = threading.Thread(target=server.serve_forever, args=(.05,), daemon=True)
        thread.start()
        try:
            yield tuple(server.origin + k for k in server.slots), server.verdicts
        finally:
            server.shutdown()
            thread.join(timeout=2)
