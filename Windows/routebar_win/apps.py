"""Per-application exits by launching the application with a fixed proxy.

No driver and no administrator rights. Chromium and Electron programs receive
--proxy-server, which has no direct fallback. Other programs only receive proxy
environment variables, which they may ignore. The live check below reports any
direct connection instead of assuming success.
"""
import ctypes
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import uuid
import winreg

from . import agent, codex, compat, dns_guard, office_names, win32
from .compat import DATA, lanes

FILE = DATA / "apps.json"
_split_args = win32._api(ctypes.WinDLL("shell32"), "CommandLineToArgvW", ctypes.POINTER(ctypes.c_wchar_p),
                          ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_int))
BLOCKED = {"routebar.exe", "routebarcli.exe", "mihomo.exe", "verge-mihomo.exe", "clash-verge.exe",
           "clash verge.exe", "tailscale.exe", "tailscaled.exe", "explorer.exe",
           "svchost.exe", "cmd.exe", "powershell.exe", "pwsh.exe"} | office_names.BLOCKED


def load():
    try:
        return compat._read(FILE)
    except FileNotFoundError:
        return []


def save(rows):
    compat._write(FILE, rows)


def chromium(folder):
    """Chromium and Electron ship these resources beside the program or one level below."""
    folder = Path(folder)
    marks = ("chrome_100_percent.pak", "chrome.dll", "msedge.dll")
    try:
        places = [folder, *[p for p in folder.iterdir()
                            if p.is_dir() and re.fullmatch(r"\d+(\.\d+)+|app", p.name)]]
        return any((p / m).is_file() for p in places for m in marks)
    except OSError:
        return False


def _latest(path):
    """Squirrel installs each update in a new app-x.y.z folder."""
    path = Path(path)
    if not re.fullmatch(r"app-[\d.]+", path.parent.name):
        return path
    number = lambda p: tuple(int(n) for n in re.findall(r"\d+", p.parent.name))
    found = [p for p in path.parent.parent.glob("app-*/" + path.name)
             if re.fullmatch(r"app-[\d.]+", p.parent.name)]
    return max(found, key=number, default=path)


def describe(target):
    """Turn a chosen .exe or packaged application into a stored record."""
    if target.get("aumid"):
        folder = Path(target["folder"])
        aumid = target["aumid"]
        if not re.fullmatch(r"[\w.-]+!([\w.-]+)", aumid):
            raise lanes._Error("应用标识无效。")
        if not (chromium(folder) or any(chromium(p) for p in folder.glob("*") if p.is_dir())):
            raise lanes._Error("这款商店应用不支持指定代理，暂时无法单独分流。")
        package, _, publisher = aumid.partition("!")[0].rpartition("_")
        return dict(id=hashlib.sha256(aumid.lower().encode()).hexdigest()[:16], name=target["name"],
                    aumid=aumid, package=package, publisher=publisher, forced=True)
    path = Path(target["path"])
    if path.suffix.lower() != ".exe" or not path.is_absolute() or not path.is_file():
        raise lanes._Error("请选择应用的 .exe 程序文件。")
    path = path.resolve()
    if path.name.lower() in BLOCKED or path.is_relative_to(Path(os.environ["SYSTEMROOT"])):
        raise lanes._Error("系统组件、代理软件和 RouteBar 不能加入分流。")
    if "\\windowsapps\\" in str(path).lower():
        raise lanes._Error("请从「商店应用」列表中选择这款应用。")
    record = dict(id=hashlib.sha256(str(path).lower().encode()).hexdigest()[:16],
                  name=(target.get("name") or path.stem)[:40], path=str(path), forced=chromium(path.parent))
    if codex.kind(path) == "codex-cli":
        record.update(codexCLI=True, forced=False)
    return record


def _matcher(row):
    """(path prefix, exact) used both for process checks and global rules."""
    if row.get("aumid"):
        return re.compile(r"(?i)^.*\\WindowsApps\\" + re.escape(row["package"]) + r"_[^\\]*_"
                          + re.escape(row["publisher"]) + r"\\")
    path = _latest(row["path"])
    if row["forced"]:
        root = path.parent.parent if path.parent.name.startswith("app-") else path.parent
        return re.compile("(?i)^" + re.escape(str(root)) + r"\\")
    return re.compile("(?i)^" + re.escape(str(path)) + "$")


def gateway_routes():
    """Bound applications keep their own exit while the global proxy is on."""
    result = []
    for row in load():
        if row.get("aumid"):
            for package in _packages():
                if package["aumid"] == row["aumid"]:
                    result.append((package["folder"] + "\\", False, row["port"]))
        else:
            path = _latest(row["path"])
            result.append((str(path.parent) + "\\", False, row["port"]) if row["forced"]
                          else (str(path), True, row["port"]))
    return result


def flag(port):
    return dns_guard.proxy_flag(port)


def _remote(address):
    try:
        ip = ipaddress.ip_address(address)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return ip.is_global
    except ValueError:
        return False


def _launch_state(row, found):
    return _launch_evidence(row, found)[0]


def _supervised_match(row, found, binding, active):
    """Trust a single root only when every matching process belongs to its live job."""
    from . import instance_guard
    pid, stamps = active.get("pid"), active.get("pids")
    if (active.get("state") != "watching" or active.get("id") != row["id"]
            or active.get("port") != row["port"] or active.get("exclusivePort") != binding["ingress"]
            or type(pid) is not int or pid not in found or Path(found[pid].path) != Path(row["path"])
            or not isinstance(stamps, dict) or stamps.keys() != found.keys()
            or active.get("count") != len(found) or stamps[pid] != active.get("created")):
        return False
    return all(type(stamp) is int and stamp > 0 and instance_guard.created(member) == stamp
               for member, stamp in stamps.items())


def _launch_evidence(row, found, *, binding=None):
    """Check actual Windows arguments, not flag-shaped text inside another argument."""
    if not found:
        return "idle", "idle"
    if not row["forced"]:
        return "environment", "unsupported"
    roots = [p.pid for p in found.values() if p.parent not in found]
    port = binding["ingress"] if binding else row["port"]
    local = binding.get("kind") == "antigravity" if binding else row.get("proxyLocal", False)
    if binding:
        from . import instance_guard
        active = instance_guard.status(row)
        if active and active.get("mode") == "supervised":
            # A launcher outside the app directory can be an intermediate
            # parent of an embedded Node process with no Chromium flags.
            if not _supervised_match(row, found, binding, active):
                return "mismatch", "missing"
            roots = [active["pid"]]
    unknown = not roots
    missing = False
    for pid in roots:
        line = win32.command_line(pid)
        argc = ctypes.c_int()
        argv = _split_args(line, ctypes.byref(argc)) if line else None
        if not argv:
            unknown = True
            continue
        try:
            matched, protected = dns_guard.check_args(argv[1:argc.value], port, proxy_local=local)
            if not matched:
                return "mismatch", "missing"
            if not protected:
                missing = True
        finally:
            win32.LocalFree(argv)
    state = "unknown" if unknown else "matched"
    return state, "missing" if missing else ("unknown" if unknown else "applied")


def status(*, tun=False):
    from . import exclusive
    rows = load()
    if not rows:
        return []
    processes, tcp = win32.processes(), win32.tcp_table()
    bound = {_latest(r["path"]) for r in rows if r.get("path")}
    result = []
    for row in rows:
        rule = _matcher(row)
        try:
            rec = exclusive.read(row)
        except (OSError, ValueError, KeyError, TypeError):
            rec = None  # guard.status reports invalid records and denies launch.
        endpoint = rec["ingress"] if rec else row["port"]
        targets = set(map(Path, rec["helpers"])) if rec else set()
        found = {p.pid: p for p in processes if p.path and (rule.match(p.path) or Path(p.path) in targets)}
        links = [t for t in tcp if t.pid in found and t.state == win32.ESTABLISHED]
        outside = sum(_remote(t.remote) and Path(found[t.pid].path) not in bound for t in links) \
            if row.get("path") else 0
        if tun:
            exact = _latest(row["path"]) if row.get("path") else None
            links = [t for t in links if Path(found[t.pid].path) == exact]
            # A TUN socket retains its public destination in the process TCP table.
            warning = f"其他未绑定程序有 {outside} 条公网连接，不在此规则内。" if outside else ""
            result.append(dict(row, running=bool(found), warning=warning, direct=None,
                               launchState="tun" if found else "idle", outsidePublic=outside,
                               dnsState="tun" if found else "idle",
                               publicSockets=sum(_remote(t.remote) for t in links),
                               proxied=sum(t.remote in ("127.0.0.1", "::ffff:127.0.0.1")
                                           and t.rport == row["port"] for t in links)))
            continue
        proxied = sum(t.remote in ("127.0.0.1", "::ffff:127.0.0.1") and t.rport == endpoint for t in links)
        direct = sum(_remote(t.remote) for t in links)
        state, dns_state = _launch_evidence(row, found, binding=rec)
        warning = ""
        if state == "mismatch":
            warning = "检测到未经 RouteBar 启动或代理参数不匹配的进程。请完全退出后从这里打开。"
        elif state == "unknown":
            warning = "无法确认代理启动参数。"
        elif dns_state == "missing":
            warning = "未检测到完整的 DNS 和网络保护参数。请完全退出后从 RouteBar 重新打开。"
        if direct:
            warning += f"检测到 {direct} 条公网直连。"
        result.append(dict(row, running=bool(found), proxied=proxied, direct=direct, warning=warning,
                           launchState=state, dnsState=dns_state, outsidePublic=outside))
    return result


def _check_stopped(row):
    rule = _matcher(row)
    if any(p.path and rule.match(p.path) for p in win32.processes()):
        raise lanes._Error("请先完全退出这款应用（包括托盘和后台进程），再调整分流。")


def _check_unique_path(row, path, rows):
    # Two Squirrel installations recorded at different times may now
    # resolve to the same EXE, including through an old ordinary shortcut.
    target = path.resolve()
    for other in rows:
        if other["id"] != row["id"] and other.get("path") and _latest(other["path"]).resolve() == target:
            raise lanes._Error("多个绑定指向同一程序。请先解除旧绑定，再重新添加。")


def _check_mode(row, strict):
    if type(strict) is not bool:
        raise lanes._Error("保护模式无效，请重新选择。")
    if row.get("codexCLI") and not strict:
        raise lanes._Error("Codex CLI 需要启用严格保护和独占线路。")
    if strict and (not (row.get("forced") is True or row.get("codexCLI") is True)
                   or row.get("aumid") or not row.get("path")):
        raise lanes._Error("此应用不支持严格保护。若接受直连风险，请明确选择普通模式（命令行 --standard）。")


def set_protection(row, strict):
    """Called under the same operation lock as assign and launch."""
    from . import guard
    _check_mode(row, strict)
    rows = load()
    if row not in rows or row.get("strict", False) is strict:
        raise lanes._Error("保护设置已改变，请刷新。")
    _check_stopped(row)
    if not strict:
        guard.require_unmanaged(row)
    rows[rows.index(row)] = dict(row, strict=strict)
    save(rows)


def assign(target, port, *, strict=None):
    """target: a stored id, or a description of a new application."""
    rows = load()
    if not isinstance(target, dict):
        raise lanes._Error("请选择有效的应用。")
    if "id" in target:
        row = next((r for r in rows if r["id"] == target["id"]), None)
        if not row or target.get("expectedPort", row["port"]) != row["port"]:
            raise lanes._Error("应用分配已改变，请刷新。")
    else:
        if not (target.get("path") or (target.get("aumid") and target.get("folder") and target.get("name"))):
            raise lanes._Error("请选择有效的应用。")
        row = describe(target)
        existing = next((r for r in rows if r["id"] == row["id"]), None)
        if not port and not existing:
            raise lanes._Error("这款应用还未加入分流。")
        if target.get("newOnly") and existing:
            raise lanes._Error("应用已分配，请在应用卡片中更改线路。")
        if existing:
            row = existing
        else:
            strict = True if strict is None else strict
            _check_mode(row, strict)
            row["strict"] = strict
    if port and strict is not None and row.get("strict", False) is not strict:
        raise lanes._Error("切换线路不会改变保护模式，请在应用卡片中单独设置。")
    if not port:
        from . import guard
        guard.require_unmanaged(row)
    elif row.get("port") not in (None, port):
        from . import exclusive
        try:
            locked = exclusive.read(row)
        except (OSError, ValueError, KeyError, TypeError):
            raise lanes._Error("无法核对防直连记录，请先检查原有保护设置。") from None
        if locked:
            raise lanes._Error("请先解除独占线路保护，再更换线路。")
    if port and row.get("path"):
        _check_unique_path(row, _latest(row["path"]), rows)
    _check_stopped(row)
    rows = [r for r in rows if r["id"] != row["id"]]
    if port:
        row = dict(row, port=port)
        rows.append(row)
    save(sorted(rows, key=lambda r: r["name"].lower()))
    return row


def launch(key, *, cli_args=None, supervisor=None, restore_session=False):
    row = next((r for r in status() if r["id"] == key), None)
    if not row:
        raise lanes._Error("应用分配已改变，请刷新。")
    if row["running"]:
        if row["warning"]:
            raise lanes._Error("应用已在运行，但没有完全走指定线路。请先完全退出（包括后台进程）。")
        raise lanes._Error("应用已经在运行，请先完全退出。")
    from . import guard
    guarded_path = guard.require_ready(row)
    if row.get("strict", False) is not False:
        _check_mode(row, row["strict"])
        if guarded_path is None:
            raise lanes._Error("严格保护尚未启用防直连，未启动应用。请在 RouteBar 应用卡片中完成设置。")
    from . import exclusive
    rec = exclusive.read(row) if guarded_path else None
    port = rec["ingress"] if rec else row["port"]
    if cli_args is not None and not (rec and row.get("codexCLI")):
        raise lanes._Error("交互启动仅限已启用独占线路保护的 Codex CLI。")
    if row.get("codexCLI") and cli_args is None:
        raise lanes._Error("请在终端使用 RouteBarCLI.exe codex 加应用 ID 启动，保留交互输入。")
    # require_ready checked the sealed record, Google signature, Chrome policy
    # and the exact WFP filters. A file named chrome.exe alone is insufficient.
    local = bool(rec and rec.get("kind") == "antigravity")
    chrome = bool(rec and rec.get("chromePolicy") is True and row["forced"]
                  and guarded_path.name.lower() == "chrome.exe" and not local)
    if restore_session and not chrome:
        raise lanes._Error("仅支持从独占线路恢复 Chrome 普通窗口。")
    if supervisor is not None and not (local or chrome):
        raise lanes._Error("未确认应用的独占保护，未启动。")
    if local:
        from . import antigravity
        antigravity.require_safe_start(supervised=True)
    if supervisor is None and (local or chrome):
        from .supervisor import start
        if chrome:
            return start(key, restore_session=restore_session)
        return start(key, binding=rec)
    args = dns_guard.flags(port, proxy_local=local) if row["forced"] else []
    if restore_session:
        args.append("--restore-last-session")
    if row.get("aumid"):
        return _activate(row["aumid"], subprocess.list2cmdline(args))
    path = guarded_path or _latest(row["path"])
    _check_unique_path(row, path, load())
    if not path.is_file():
        raise lanes._Error("找不到应用程序，可能已移动或更新。请重新添加。")
    env = agent.clean_environment()
    if local:
        # The desktop bootstraps its session through a native Node request
        # outside Chromium's proxy. WFP reserves this port for its signed LS.
        service_port = exclusive.service_port(rec)
        if any(t.state == win32.LISTEN and t.lport == service_port for t in win32.tcp_table()):
            raise lanes._Error("语言服务端口已被占用，请完全退出 Antigravity 后重试。")
        env["JETSKI_LS_PORT"] = str(service_port)
        for name in ("ELECTRON_RUN_AS_NODE", "NODE_OPTIONS", "NODE_PATH"):
            env.pop(name, None)
    env.update(dns_guard.environment(port))
    if cli_args is not None:
        args = codex.cli_argv(path, port, cli_args)[1:]
    if compat.FROZEN:
        win32.k32.SetDllDirectoryW(None)
    try:
        if rec:
            from . import instance_guard
            controlled = dict(row, exclusivePort=rec["ingress"])
            return instance_guard.launch(controlled, path, args, env, rec["helpers"],
                                         interactive=cli_args is not None, supervisor=supervisor)
        child = subprocess.Popen([str(path), *args], cwd=str(path.parent), env=env, close_fds=True,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        threading.Thread(target=child.wait, daemon=True).start()
    except OSError as exc:
        if getattr(exc, "winerror", 0) == 740:
            raise lanes._Error("这款应用要求管理员权限，RouteBar 无法代为启动。") from None
        raise lanes._Error("无法启动这款应用。") from None
    finally:
        if compat.FROZEN:
            # A shortcut loads the bundled Qt tray only after launching the target.
            win32.k32.SetDllDirectoryW(getattr(sys, "_MEIPASS", None))


def _activate(aumid, arguments):
    """IApplicationActivationManager passes arguments to packaged desktop programs."""
    ole = ctypes.WinDLL("ole32")

    def guid(text):
        return ctypes.create_string_buffer(uuid.UUID(text).bytes_le, 16)
    started = ole.CoInitializeEx(None, 2)
    pointer = ctypes.c_void_p()
    try:
        code = ole.CoCreateInstance(guid("45BA127D-10A8-46EA-8AB7-56EA9078943C"), None, 1 | 4,
                                    guid("2e941141-7f97-4756-ba1d-9decde894a3d"), ctypes.byref(pointer))
        if code:
            raise lanes._Error("Windows 无法启动这款商店应用。")
        table = ctypes.cast(pointer, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))[0]
        activate = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
                                      ctypes.c_int, ctypes.POINTER(ctypes.c_uint32))(table[3])
        pid = ctypes.c_uint32()
        code = activate(pointer, aumid, arguments, 0, ctypes.byref(pid))
        ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(table[2])(pointer)
        if code < 0:
            raise lanes._Error("Windows 无法启动这款商店应用。")
        return pid.value
    finally:
        if started >= 0:
            ole.CoUninitialize()


_SCRIPT = r"""
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$names=@{}; Get-StartApps | ForEach-Object { $names[$_.AppID]=$_.Name }
$r=foreach($p in Get-AppxPackage){ if($p.IsFramework -or $p.SignatureKind -eq 'System'){continue}
 foreach($id in $names.Keys){ if($id.StartsWith($p.PackageFamilyName+'!')){
  [pscustomobject]@{name=$names[$id];aumid=$id;folder=$p.InstallLocation} } } }
ConvertTo-Json -Compress @($r)
"""


def _packages():
    try:
        shell = Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        out = subprocess.run([str(shell), "-NoProfile", "-NonInteractive", "-Command", _SCRIPT],
                             capture_output=True, timeout=30, stdin=subprocess.DEVNULL,
                             creationflags=compat.NO_WINDOW, check=True).stdout
        rows = json.loads(out.decode("utf-8-sig") or "[]")
        return [r for r in rows if r and r.get("folder")]
    except (OSError, ValueError, subprocess.SubprocessError):
        return []


def candidates():
    """Installed programs and supported packages, for the picker."""
    result = {}
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(hive, r"Software\Microsoft\Windows\CurrentVersion\App Paths") as key:
                names = [winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0])]
                for name in names:
                    try:
                        path = Path(os.path.expandvars(winreg.QueryValue(key, name)).strip('"'))
                        if path.is_file():
                            row = describe(dict(path=str(path)))
                            result[row["id"]] = dict(name=row["name"], path=row["path"], forced=row["forced"])
                    except (OSError, ValueError):
                        continue
        except OSError:
            continue
    local = Path(os.environ["LOCALAPPDATA"])
    for folder in (*local.glob("*/app-*"), *local.glob("Programs/*")):
        if folder.is_dir() and chromium(folder):
            for path in folder.glob("*.exe"):
                stem = path.stem.lower()
                owner = (folder.parent if folder.name.startswith("app-") else folder).name.lower()
                plain = lambda s: re.sub(r"[^\w]", "", s)
                if plain(stem) == plain(owner) or plain(owner).startswith(plain(stem)):
                    try:
                        row = describe(dict(path=str(_latest(path))))
                        result[row["id"]] = dict(name=row["name"], path=row["path"])
                    except (OSError, ValueError):
                        continue
    for executable in codex.cli_candidates():
        try:
            row = describe(dict(path=str(executable)))
            if row.get("codexCLI"):
                result[row["id"]] = dict(name="Codex CLI", path=row["path"], codexCLI=True, forced=False)
        except (ValueError, OSError):
            continue
    for package in _packages():
        try:
            row = describe(package)
            result[row["id"]] = package
        except (OSError, ValueError):
            continue
    return sorted(result.values(), key=lambda r: r["name"].lower())
