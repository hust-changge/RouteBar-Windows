"""Limit Chromium's own resolver for an explicit RouteBar HTTP proxy.

Chromium passes destination names to the proxy. Unrelated browser lookups
(including prefetch) should fail locally, with loopback left usable. This
doesn't change system DNS or cover a normal icon launch, native helpers,
the proxy's upstream resolver, or system forwarding. A matching command
line is evidence of the requested settings, not proof of network behavior.
"""

_PROTECTION = (
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-quic",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost, EXCLUDE [::1]",
)
_PROXY_KEYS = {"proxy-server", "no-proxy-server", "proxy-pac-url", "proxy-auto-detect", "proxy-bypass-list"}
_PROTECTION_KEYS = {s[2:].partition("=")[0] for s in _PROTECTION} | {"host-rules", "enable-quic"}
# Chromium ordinarily bypasses proxies for loopback. The Antigravity UI
# must request its local language server through the verified ingress too.
_LOCAL_PROXY = "--proxy-bypass-list=<-loopback>"


def environment(port):
    """A per-child environment overlay, not process-wide DNS configuration.

    With HTTP CONNECT, cooperating clients send the destination hostname to
    the loopback proxy. Native code may resolve independently or ignore proxy
    variables; neither these variables nor Chromium flags control system DNS.
    """
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("本机代理端口无效。")
    url = f"http://127.0.0.1:{port}"
    return dict(HTTP_PROXY=url, HTTPS_PROXY=url, ALL_PROXY=url, NO_PROXY="localhost,127.0.0.1,::1",
                NODE_USE_ENV_PROXY="1", WS_PROXY=url, WSS_PROXY=url, GRPC_PROXY=url)


def proxy_flag(port):
    return f"--proxy-server=http://127.0.0.1:{port}"


def flags(port, *, proxy_local=False):
    """Pass as argv entries. Windows quotes the whole resolver argument."""
    return [proxy_flag(port), *_PROTECTION] + ([_LOCAL_PROXY] if proxy_local else [])


def check_args(args, port, *, proxy_local=False):
    """Return (proxy matches, all protections present) for one root process."""
    proxy, protection = [], []
    for raw in args:
        arg = raw.strip()
        if arg == "--":
            break
        # Chromium on Windows also accepts -switch and /switch. Count these
        # as possible overrides, but only accept the exact RouteBar settings.
        if not arg.startswith(("-", "/")):
            continue
        key = arg[2:] if arg.startswith("--") else arg[1:]
        key = key.partition("=")[0].lower()
        if key == "single-argument":
            break  # Chromium treats the rest of the Windows command as data.
        if key in _PROXY_KEYS:
            proxy.append(raw)
        elif key in _PROTECTION_KEYS:
            protection.append(raw)
    matched = proxy == [proxy_flag(port)] + ([_LOCAL_PROXY] if proxy_local else [])
    return matched, matched and sorted(protection) == sorted(_PROTECTION)
