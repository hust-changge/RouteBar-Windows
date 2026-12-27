"""Read-only Windows network snapshots for a single opt-in TUN test process.

Only compare snapshots in the same process. No raw addresses, proxy strings,
device names or network configuration are written to files or sent to stdout.
"""
import hmac
import ipaddress
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from routebar_win import sysproxy
from routebar_win.force_policy import DEVICE

_KEY = secrets.token_bytes(32)
_FIELDS = ("ipv4_routes", "ipv6_routes", "adapters", "interfaces", "dns", "proxy", "tun_present")
# No interpolated paths, destination, profile, credentials or user-supplied text.
_QUERY = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$state = @{
    routes = @(Get-NetRoute -PolicyStore ActiveStore |
        Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric,InterfaceMetric)
    adapters = @(Get-NetAdapter |
        Select-Object InterfaceIndex,InterfaceGuid,InterfaceAlias,InterfaceDescription,Status)
    interfaces = @(Get-NetIPInterface |
        Select-Object InterfaceIndex,InterfaceAlias,AddressFamily,InterfaceMetric,ConnectionState)
    dns = @(Get-DnsClientServerAddress |
        Select-Object InterfaceIndex,InterfaceAlias,AddressFamily,ServerAddresses)
}
ConvertTo-Json -Depth 5 -Compress -InputObject $state
"""


def _read():
    shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    result = subprocess.run([shell, "-NoLogo", "-NonInteractive", "-NoProfile", "-Command", _QUERY],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            creationflags=subprocess.CREATE_NO_WINDOW, timeout=15, check=True)
    return json.loads(result.stdout)


def _digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hmac.digest(_KEY, encoded, "sha256").hex()


def _rows(records):
    # Windows returns CIM rows in arbitrary order. DNS preference order inside
    # ServerAddresses matters and must not be changed.
    return _digest(sorted(_digest(row) for row in records))


def snapshot(destination: str) -> dict:
    """Read active route and interface state without resolving names or sending packets."""
    try:
        target = ipaddress.ip_address(destination)
        data = _read()
        if not all(isinstance(data[k], list) and data[k] for k in ("adapters", "interfaces", "dns", "routes")):
            raise ValueError
        routes = {4: [], 6: []}
        for row in data["routes"]:
            prefix = ipaddress.ip_network(row["DestinationPrefix"])
            # Include both split halves even if the target is in just one.
            # Also cover the IPv6 global-unicast block, and all routes to the
            # actual test destination including temporary /32 or /128 entries.
            if prefix.prefixlen <= (1 if prefix.version == 4 else 3) or target in prefix:
                routes[prefix.version].append(row)
        return {
            "ipv4_routes": _rows(routes[4]),
            "ipv6_routes": _rows(routes[6]),
            "adapters": _rows(data["adapters"]),
            "interfaces": _rows(data["interfaces"]),
            "dns": _rows(data["dns"]),
            "proxy": _digest(sysproxy.read()),
            "tun_present": any(row["InterfaceAlias"].casefold() == DEVICE.casefold()
                               for group in ("adapters", "interfaces", "dns") for row in data[group]),
        }
    except Exception:
        # Exceptions from CIM, WinINet and parsers can contain private values.
        raise RuntimeError("Windows network snapshot unavailable") from None


def compare(before: dict, after: dict) -> list[str]:
    """Return only stable category names. Incomplete snapshots cannot pass."""
    return [key for key in _FIELDS if key not in before or key not in after or before[key] != after[key]]
