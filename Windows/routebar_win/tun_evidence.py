"""Classify a single Mihomo connections snapshot without retaining private metadata."""
import re


class RouteMismatch(RuntimeError):
    """A target application reached a test destination through a different route."""


def collect(data: dict, paths: dict[str, int], destinations: set[str], seen: set[str]) -> None:
    """Add verified executable paths to seen. Reject contradictory observations.

    The caller supplies validated, case-folded full Windows paths and the IPv4
    destinations pinned by the test. Only add results after inspecting the
    whole sample, so a second flow cannot mask a routing failure in this sample.
    """
    rows = data.get("connections") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return
    matches = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        meta = row.get("metadata")
        if not isinstance(meta, dict):
            continue
        raw = meta.get("processPath")
        if not isinstance(raw, str):
            continue
        path = raw.casefold()
        if path not in paths:
            continue
        destination = meta.get("destinationIP")
        port = meta.get("destinationPort")
        if not (isinstance(destination, str) and destination in destinations
                and (port == "443" or (type(port) is int and port == 443))
                and isinstance(meta.get("type"), str) and meta["type"].lower() == "tun"
                and isinstance(meta.get("network"), str) and meta["network"].lower() == "tcp"):
            continue

        chains = row.get("chains")
        if not isinstance(chains, list) or not chains or not all(isinstance(c, str) and c for c in chains):
            continue
        expected = f"Lane{paths[path]}"
        for hop in chains:
            if hop.upper() == "DIRECT" or (re.fullmatch(r"Lane[0-9]+", hop) and hop != expected):
                raise RouteMismatch("TUN probe observed a direct or misrouted connection")
        if expected in chains and "REJECT" not in chains:
            matches.add(path)
    seen.update(matches)
