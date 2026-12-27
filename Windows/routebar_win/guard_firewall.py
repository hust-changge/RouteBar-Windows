"""A read-only Windows firewall inventory and a single, narrowly scoped UAC action."""
import base64
import ctypes
from ctypes import wintypes as w
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess

from . import guard_family, win32

# Use the same network boundaries when creating and verifying a rule. The
# IPv4 loopback network and the IPv6 unspecified/loopback addresses stay out.
_LOOP = ipaddress.IPv4Network("127.0.0.0/8")
_REMOTE = [(ipaddress.IPv4Address(0), _LOOP.network_address - 1),
           (_LOOP.broadcast_address + 1, ipaddress.IPv4Address((1 << 32) - 1)),
           (ipaddress.IPv6Address(2), ipaddress.IPv6Address((1 << 128) - 1))]

# Use only system PowerShell modules. No profile, generated file, helper
# executable, user-controlled script path or evaluated user expression.
_SETUP = r"""
$ErrorActionPreference = 'Stop'
$env:PSModulePath = "$PSHOME\Modules"
Import-Module "$PSHOME\Modules\NetSecurity\NetSecurity.psd1"
$group = 'RouteBar.AppGuard.v1'
$addr = @(""" + ",".join(f"'{lo}-{hi}'" for lo, hi in _REMOTE) + r""")
function Test-Unrestricted($value) {
    return (($value -join ',') -in @('Any',''))
}
function Test-Owner($r) {
    return ($r.Group -ceq $group -and $r.Description -ceq $r.Name -and
        $r.DisplayName -ceq ("RouteBar App Guard " + $r.Name) -and
        $r.Direction -eq 'Outbound' -and $r.Action -eq 'Block' -and
        $r.PolicyStoreSourceType -eq 'Local')
}
"""

_SCAN = r"""
function Test-Enforced($rule) {
    # MSFT_NetFirewallRule reports uint16[] per profile. A formatted
    # EnforcementStatus may instead be one comma-separated localized string.
    # 1 = Full, 5 = InactiveProfile. Never ignore a failed active profile.
    if ($rule -is [Microsoft.Management.Infrastructure.CimInstance]) {
        $raw = $rule.PSBase.CimInstanceProperties['EnforcementStatus']
        if ($null -eq $raw -or $null -eq $raw.Value) { return $false }
        $codes = @($raw.Value)
        return (($codes -contains 1) -and @($codes | Where-Object { $_ -notin 1,5 }).Count -eq 0)
    }
    # Some projections expose only the formatted property.
    $active = $false
    foreach ($part in (($rule.EnforcementStatus -join ',') -split ',')) {
        $part = $part.Trim()
        if ($part -in 'Full','Enforced','1') { $active = $true }
        elseif ($part -notin 'InactiveProfile','ProfileInactive','5') { return $false }
    }
    return $active
}
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
$ready = $profiles.Count -eq 3
foreach ($p in $profiles) {
    if ($p.Enabled -ne 'True' -or $p.AllowLocalFirewallRules -eq 'False' -or
        $p.DisabledInterfaceAliases) { $ready = $false }
}
$rows = @(foreach ($store in 'PersistentStore','ActiveStore') {
    foreach ($r in Get-NetFirewallRule -Name ($prefix + '*') -PolicyStore $store) {
        $app = $r | Get-NetFirewallApplicationFilter
        $net = $r | Get-NetFirewallAddressFilter
        $port = $r | Get-NetFirewallPortFilter
        $auth = $r | Get-NetFirewallSecurityFilter
        $full = ($r.Enabled -eq 'True' -and $r.Profile -eq 'Any' -and
            ($store -eq 'PersistentStore' -or (Test-Enforced $r)) -and
            (Test-Unrestricted $app.Package) -and !$r.Platform -and
            ($net.LocalAddress -join ',') -eq 'Any' -and
            $port.Protocol -eq 'Any' -and ($port.LocalPort -join ',') -eq 'Any' -and
            ($port.RemotePort -join ',') -eq 'Any' -and
            ($r | Get-NetFirewallServiceFilter).Service -eq 'Any' -and
            (($r | Get-NetFirewallInterfaceFilter).InterfaceAlias -join ',') -eq 'Any' -and
            ($r | Get-NetFirewallInterfaceTypeFilter).InterfaceType -eq 'Any' -and
            (Test-Unrestricted $auth.LocalUser) -and (Test-Unrestricted $auth.RemoteUser) -and
            (Test-Unrestricted $auth.RemoteMachine) -and $auth.Authentication -eq 'NotRequired')
        @{store=$store; name=$r.Name; path=$app.Program; own=(Test-Owner $r); full=$full;
          addresses=($net.RemoteAddress -join ',')}
    }
})
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
@{ready=$ready; rows=$rows} | ConvertTo-Json -Depth 4 -Compress
"""

# Recheck the entire batch before editing anything. Delete only the exact
# objects checked here. A failed write is recoverable via the saved marker.
_WRITE = r"""
foreach ($item in $items) {
    $key = $item.key
    $item.target = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($item.data))
    $rows = @(Get-NetFirewallRule -Name ($key + '*') -PolicyStore PersistentStore)
    if ($enable) {
        if ($rows.Count -ne 0) { throw 'conflict' }
    } else {
        if ($rows.Count -ne 1 -or $rows[0].Name -cne $key -or !(Test-Owner $rows[0])) { throw 'owner' }
        $path = ($rows[0] | Get-NetFirewallApplicationFilter).Program
        if (![string]::Equals($path, $item.target, [StringComparison]::OrdinalIgnoreCase)) { throw 'path' }
        $item.rule = $rows[0]
    }
}
foreach ($item in $items) {
    if ($enable) {
        $key = $item.key
        $opts = @{Name=$key; DisplayName="RouteBar App Guard $key"; Group=$group;
            Description=$key; Direction='Outbound'; Action='Block'; Profile='Any';
            Enabled='True'; Program=$item.target; RemoteAddress=$addr; PolicyStore='PersistentStore'}
        New-NetFirewallRule @opts | Out-Null
    } else {
        Remove-NetFirewallRule -InputObject $item.rule -Confirm:$false
    }
}
"""


def _powershell():
    folder = ctypes.create_unicode_buffer(32768)
    size = win32._api(win32.k32, "GetSystemDirectoryW", w.UINT, w.LPWSTR, w.UINT)(folder, len(folder))
    if not 0 < size < len(folder):
        raise OSError("system directory")
    return Path(folder.value) / "WindowsPowerShell/v1.0/powershell.exe"


def _encoded(text):
    return base64.b64encode(text.encode("utf-16le")).decode("ascii")


def _args(script):
    return ["-NoLogo", "-NonInteractive", "-NoProfile", "-EncodedCommand", _encoded(_SETUP + script)]


def prefix():
    owner = hashlib.sha256(win32.user_sid().encode()).hexdigest()[:16]
    return f"RouteBar.Guard.{owner}."


def _coverage(addresses):
    """Match the exact union, regardless of IPv6 compression, order or CIDR normalization."""
    ranges = []
    try:
        for value in addresses.split(","):
            if "-" in value:
                low, high = (ipaddress.ip_address(p.strip()) for p in value.split("-"))
            else:
                subnet = ipaddress.ip_network(value.strip())
                low, high = subnet.network_address, subnet.broadcast_address
            if low.version != high.version or low > high:
                return False
            ranges.append((low.version, int(low), int(high)))
    except (AttributeError, ValueError):
        return False
    merged = []
    for version, lo, hi in sorted(ranges):
        if merged and merged[-1][0] == version and lo <= merged[-1][2] + 1:
            merged[-1] = (version, merged[-1][1], max(hi, merged[-1][2]))
        else:
            merged.append((version, lo, hi))
    return merged == [(lo.version, int(lo), int(hi)) for lo, hi in _REMOTE]


def scan():
    exe = _powershell()
    args = _args(f"$prefix = '{prefix()}'\n" + _SCAN)
    run = subprocess.run([exe, *args], cwd=exe.parent, timeout=15, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
    if run.returncode:
        raise OSError("firewall read failed")
    state = json.loads(run.stdout.decode("utf-8-sig"))
    if not isinstance(state, dict) or not isinstance(state.get("rows"), list) or type(state.get("ready")) is not bool:
        raise ValueError("invalid firewall response")
    for row in state["rows"]:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str):
            raise ValueError("invalid rule")
        row["full"] = row.get("full") is True and _coverage(row.get("addresses"))
    return state


def _batch_script(pairs, enable):
    if type(enable) is not bool or not 1 <= len(pairs) <= guard_family.MAX_HELPERS + 1:
        raise ValueError("invalid operation")
    pattern = re.compile(re.escape(prefix()) + r"[0-9a-f]{16}\.[0-9a-f]{32}")
    keys, paths, items = set(), set(), []
    for key, path in pairs:
        if (not pattern.fullmatch(key) or key in keys or not guard_family.valid(path)
                or Path(path) in paths or key[:-32] != pairs[0][0][:-32]):
            raise ValueError("invalid rule")
        keys.add(key)
        paths.add(Path(path))
        items.append(f"@{{key='{key}';data='{_encoded(path)}'}}")
    flag = "$true" if enable else "$false"
    return f"$enable = {flag}\n$items = @(\n" + "\n".join(items) + "\n)\n" + _WRITE


def _edit_args(key, path, enable):
    return _args(_batch_script([(key, path)], enable))


class _Execute(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("mask", w.ULONG), ("hwnd", w.HWND),
                ("verb", w.LPCWSTR), ("file", w.LPCWSTR), ("params", w.LPCWSTR),
                ("cwd", w.LPCWSTR), ("show", ctypes.c_int), ("instance", w.HINSTANCE),
                ("items", w.LPVOID), ("cls", w.LPCWSTR), ("key", w.HKEY),
                ("hotkey", w.DWORD), ("icon", w.HANDLE), ("process", w.HANDLE)]


class Cancelled(Exception):
    """The elevation prompt was cancelled before the child started."""


def edit(key, path, enable):
    edit_many([(key, path)], enable)


def edit_many(pairs, enable):
    exe = _powershell()
    params = " ".join(_args(_batch_script(pairs, enable)))
    if len(params) + len(str(exe)) > 32760:
        raise ValueError("too many paths")
    run_elevated(exe, params)


def run_elevated(exe, params):
    # SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI
    info = _Execute(ctypes.sizeof(_Execute), 0x540, None, "runas", str(exe), params, str(exe.parent), 0)
    shell = win32._api(ctypes.WinDLL("shell32", use_last_error=True), "ShellExecuteExW",
                       w.BOOL, ctypes.POINTER(_Execute))
    wait = win32._api(win32.k32, "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
    code = win32._api(win32.k32, "GetExitCodeProcess", w.BOOL, w.HANDLE, ctypes.POINTER(w.DWORD))
    ole = ctypes.WinDLL("ole32")
    initialized = ole.CoInitializeEx(None, 2) in (0, 1)
    try:
        if not shell(ctypes.byref(info)):
            if ctypes.get_last_error() == 1223:
                raise Cancelled()
            raise ctypes.WinError(ctypes.get_last_error())
        result = w.DWORD()
        if not info.process or wait(info.process, 90000) or not code(info.process, ctypes.byref(result)) or result.value:
            raise OSError("firewall edit not confirmed")
    finally:
        if info.process:
            win32.CloseHandle(info.process)
        if initialized:
            ole.CoUninitialize()
