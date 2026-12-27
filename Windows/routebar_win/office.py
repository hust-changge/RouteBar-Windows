"""RouteBar's local evidence of a CorpLink tunnel, not a test of enterprise access."""
import ipaddress

from . import office_native, route_guard


def _read(query):
    try:
        return query()
    except (OSError, ValueError, OverflowError):
        return None


def _covers(prefixes, target):
    # Match a default, both halves, or their equivalent quarters. One half is
    # only a split route, even though it is already a full-TUN conflict.
    for network in ipaddress.collapse_addresses(n for n in prefixes if n.prefixlen <= 3):
        if target.subnet_of(network):
            return True
    return False


def _scope(adapter, entries):
    families = {4: [], 6: []}
    for net, index in entries:
        if not index or index != (adapter.v4 if net.version == 4 else adapter.v6):
            continue
        if net.is_multicast or net.is_link_local or net.is_loopback:
            continue
        families[net.version].append(net)
    wide4 = _covers(families[4], ipaddress.ip_network("0.0.0.0/0"))
    wide6 = _covers(families[6], ipaddress.ip_network("2000::/3"))
    if wide4 or wide6:
        return "dual" if wide4 and wide6 else ("ipv4" if wide4 else "ipv6")
    return "split" if any(families.values()) else "none"


def evaluate(client, service, adapters, entries):
    """Use evidence from the same interface and IP family. Missing data stays unknown."""
    active = [adapter for adapter in adapters or () if adapter.up]
    up = bool(active) if adapters is not None else None
    blocked = entries is None or bool(route_guard.full_tun_conflict(entries, adapters))
    scope, dns, connected = "unknown", None, None
    if adapters is not None and entries is not None and len(active) <= 1:
        scope = _scope(active[0], entries) if active else "none"
    if len(active) == 1:
        dns = active[0].dns

    if adapters is None or entries is None:
        state = "unknown"
    elif active:
        if service is True and scope not in ("none", "unknown"):
            state, connected = "connected", True
        else:
            # Multiple active adapters, missing service or no usable tunnel route.
            state = "degraded"
    elif client is None or service is None:
        state = "unknown"
    elif not client and not service:
        state, connected = "not_running", False
    elif adapters:
        state, connected = "disconnected", False
    else:
        # A process alone cannot prove which routing implementation is in use.
        state = "running"
    return dict(state=state, corplink_running=client, service_running=service,
                adapter_up=up, vpn_connected=connected, route_scope=scope,
                dns_configured=dns, full_tun_guard_blocked=blocked, intranet_tested=False)


def status():
    """Fresh read on every call. No settings, persistent cache, DNS or HTTP probes."""
    try:
        return evaluate(_read(office_native.client_running), _read(office_native.service_running),
                        _read(office_native.adapters), _read(lambda: route_guard.routes(exclude_local=True)))
    except Exception:
        # Keep the rest of the desktop snapshot usable on an unsupported platform.
        return evaluate(None, None, None, None)
