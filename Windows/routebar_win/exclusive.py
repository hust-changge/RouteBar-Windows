"""A sealed binding for one app group, one local ingress and one immutable lane."""
import hashlib
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sys

from . import apps, chrome_policy, codex, compat, guard_family, guard_firewall, win32
from .compat import lanes

PORTS = range(19000, 20000)
MAX_FILES = 16
INVALID = "独占线路记录不匹配，已暂停启动。请解除原有保护后重新设置。"


def require(ok, text=INVALID):
    if not ok:
        raise lanes._Error(text)


def host_path():
    return str(Path(sys.executable).with_name("RouteBar.exe"))


def fingerprint(cfg, meta):
    # The sealed lane includes a fresh private check-listener credential on every
    # creation. Even recreating the same route on the same port changes this pin.
    raw = json.dumps([cfg, meta], sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def lane_id(port):
    require(type(port) is int and port in lanes.PORTS)
    folder = lanes._folder(port)
    cfg = compat._read(folder / "config.yaml", require_sealed=True)
    meta = compat._read(folder / "lane.json", require_sealed=True)
    require(cfg["port"] == port and meta["ip"] and cfg["rules"] == lanes._rules()
            and cfg["proxy-groups"] == [{"name": "Gate", "type": "select", "proxies": ["REJECT", "Exit"]}]
            and meta.get("relayCount", 0) in (0, 1),
            "独占保护仅支持固定链路。请选择没有备用中转的线路。")
    return fingerprint(cfg, meta)


def _check_binding(row, record):
    from . import guard
    require(record.get("version") == 3 and record["main"] == row["path"]
            and record["port"] == row["port"] and type(record["ingress"]) is int
            and record["ingress"] in PORTS and re.fullmatch("[0-9a-f]{64}", record["pin"])
            and guard_family.valid(record["host"]) and Path(record["host"]).name.lower() == "routebar.exe")
    guard._validate(row, record["helpers"], record["reviewed"], limit=MAX_FILES)
    require(isinstance(record["nonce"], str) and re.fullmatch("[a-f0-9]{32}", record["nonce"]))
    if "chromePolicy" in record:
        require(record["chromePolicy"] is True and chrome_policy.applies(record["main"]))
    return record


def read(row):
    """Return None only for unconfigured apps or old per-path firewall rules."""
    from . import guard
    if not guard._managed(row):
        return None
    raw = win32.unprotect(guard._marker(row).read_bytes(), guard._entropy(row))
    if len(raw) == 16:
        return None
    record = json.loads(raw)
    require(isinstance(record, dict))
    if record.get("version") == 2:
        return None
    # An interrupted switch may leave a sealed two-phase marker. The binding
    # file is the commit point. Neither port is usable with the other's pin.
    if "switching" in record:
        pending = record.pop("switching")
        require(isinstance(pending, dict) and pending.keys() == {"port", "pin"}
                and type(pending["port"]) is int and pending["port"] in lanes.PORTS
                and pending["port"] != record["port"])
        if row["port"] == pending["port"]:
            record.update(pending)
    return _check_binding(row, record)


def paths(record):
    return [record["main"], *record["helpers"]]


def _service(record):
    """Only an attested Antigravity binding can have a second local endpoint."""
    if record.get("kind") != "antigravity":
        return {}
    main = Path(record["main"])
    expected = main.parent / "resources" / "bin" / "language_server.exe"
    matches = [p for p in record["helpers"] if Path(p) == expected]
    require(main.name.lower() == "antigravity.exe" and len(matches) == 1,
            "未确认本机语言服务，请核对 Antigravity 的运行组件。")
    return {"service": (record["main"], matches[0])}


def service_port(record):
    require(_service(record) and record["ingress"] in PORTS)
    return record["ingress"] + 1


def recognized(path):
    return codex.kind(Path(path))


def _check_paths(row, record, bindings):
    from . import guard
    main = guard._path(row)
    require(row.get("strict") is True and Path(record["host"]) == Path(host_path()))
    require(recognized(main) == record["kind"], "应用身份已变化，请重新设置独占保护。")
    available = guard_family.discover(main, bindings)
    require(set(record["helpers"]) <= set(available) <= set(record["reviewed"]),
            "辅助程序版本或路径已变化，请解除后重新选择。")
    require(set(codex.required(main, available)) <= set(record["helpers"]),
            "请同时保护此应用必需的运行组件。")
    require(record["pin"] == lane_id(row["port"]))
    return available


def verify(row, record, details=None):
    from . import wfp
    if details is not None and record.get("chromePolicy"):
        details["chromePolicy"] = True
    available = _check_paths(row, record, apps.load())
    if details is not None:
        details.update(exclusive=True, helpers=record["helpers"],
                       uncovered=[p for p in available if p not in record["helpers"]])
    if chrome_policy.applies(record["main"]):
        chrome_policy.verify(record)
    options = _service(record)
    args = paths(record), record["ingress"], record["host"]
    if not wfp.verify(*args, **options):
        if options and wfp.verify(*args):
            if details is not None:
                details["serviceUpgrade"] = True
            raise lanes._Error("旧规则阻止了 Antigravity 的本机启动认证。请完全退出应用，点击「修复本机连接」。")
        raise lanes._Error("独占过滤规则不完整，已暂停启动。请检查 Windows 筛选平台或解除后重新设置。")
    return Path(row["path"])


def _free_port(*, paired=False):
    from . import guard, wfp
    used = set()
    for row in apps.load():
        if guard._managed(row):
            rec = read(row)
            if rec:
                used.add(rec["ingress"])
                if rec.get("kind") == "antigravity":
                    used.add(rec["ingress"] + 1)
    for ingress in secrets.SystemRandom().sample(PORTS, 80):
        candidates = (ingress, ingress + 1) if paired else (ingress,)
        if any(p in used or not compat._free(p) for p in candidates):
            continue
        try:
            if not any(wfp.present([], p) for p in candidates if p in PORTS):
                return ingress
        except wfp.WfpError:
            continue  # no read access to another account's entry
    raise lanes._Error("找不到可用的独占入口，请稍后重试。")


def _request(row, rec, enable, *, upgrade=False):
    # Neither file names nor command strings are accepted by the elevated entry.
    # The digest binds the UAC request to the exact record reviewed in the GUI.
    verb = "upgrade" if upgrade else ("install" if enable else "remove")
    data = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf8")
    digest = hashlib.sha256(data).hexdigest()
    return f"--wfp-change {verb} {row['id']} {digest}"


def repair_service(row):
    """One explicit repair request under the operation lock. Keep the sealed binding."""
    from . import force, instance_guard, wfp
    require(compat.FROZEN and not force.elevated() and not os.environ.get("ROUTEBAR_HOME"),
            "请从正式安装目录以普通权限修复本机连接。")
    require(not force.status()["locked"], "请先关闭强制分流。")
    rec = read(row)
    require(rec and rec.get("kind") == "antigravity")
    _check_paths(row, rec, apps.load())
    args = paths(rec), rec["ingress"], rec["host"]
    if wfp.verify(*args, **_service(rec)):
        return "Antigravity 本机连接规则已经就绪。"
    require(wfp.verify(*args), "无法核对原有规则，未进行修复。")
    require(not instance_guard.status(row) and
            not any(p.path and Path(p.path) in set(map(Path, paths(rec))) for p in win32.processes()),
            "请先完全退出 Antigravity 和后台组件。")
    require(compat._free(service_port(rec)), "本机语言服务端口正被占用，原有规则已保留。")
    try:
        guard_firewall.run_elevated(Path(host_path()), _request(row, rec, True, upgrade=True))
    except guard_firewall.Cancelled:
        raise lanes._Error("未授权修复，原有规则已保留。") from None
    except OSError:
        raise lanes._Error("无法确认本机连接规则的更新结果，请刷新后核对。") from None
    verify(row, rec)
    return "已修复 Antigravity 本机连接，防直连保护仍然开启。"


def elevated_change(argv):
    from . import force, guard, wfp
    require(compat.FROZEN and force.elevated() and not os.environ.get("ROUTEBAR_HOME")
            and Path(sys.executable) == Path(host_path()) and len(argv) == 4)
    _, verb, key, digest = argv
    require(verb in ("install", "remove", "upgrade") and re.fullmatch("[a-f0-9]{16}", key)
            and re.fullmatch("[a-f0-9]{64}", digest))
    bindings = apps.load()
    row, = [r for r in bindings if r["id"] == key]
    guard._path(row, existing=False)
    rec = read(row)
    require(rec and " ".join(argv) == _request(row, rec, verb != "remove", upgrade=verb == "upgrade"))
    targets, ingress = paths(rec), rec["ingress"]
    def stopped():
        apps._check_stopped(row)
        files = set(map(Path, targets))
        require(not any(p.path and Path(p.path) in files for p in win32.processes()))

    if verb in ("install", "upgrade"):
        _check_paths(row, rec, bindings)
        options = _service(rec)
        upgrade = verb == "upgrade"
        require(not upgrade or options)
        chrome = chrome_policy.applies(rec["main"])
        with ExitStack() as stack:
            reserve = [] if upgrade else [ingress]
            if options:
                reserve.append(service_port(rec))
            for port in reserve:
                reservation = stack.enter_context(socket.socket())
                reservation.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                reservation.bind((lanes.LOOPBACK, port))
            if not upgrade:
                require(not wfp.present(targets, ingress))
            stopped()
            if chrome:
                chrome_policy.install(rec)
            try:
                stopped()
                write = wfp.upgrade if upgrade else wfp.install
                write(targets, ingress, rec["host"], **options)
                require(wfp.verify(targets, ingress, rec["host"], **options))
            except Exception:
                # Keep both protections if the transaction committed but its
                # acknowledgement was lost. The sealed marker permits recovery.
                if chrome and not wfp.present(targets, ingress):
                    chrome_policy.remove(rec)
                raise
    else:
        stopped()
        options = _service(rec)
        try:
            wfp.remove(targets, ingress, rec["host"], **options)
        except wfp.WfpError:
            if not options:
                raise
            # An unupgraded binding can outlive its executable. Deletion
            # still requires an exact match for every remaining v1 object.
            wfp.remove(targets, ingress, rec["host"])
        require(not wfp.present(targets, ingress))
        if rec.get("chromePolicy"):
            chrome_policy.remove(rec)


def change(row, enable, helpers, reviewed, bindings, *, chrome_consent=False):
    from . import guard, wfp
    marker = guard._marker(row)
    if enable:
        available = guard.candidates(row)
        require(set(available) == set(reviewed), "辅助程序列表已变化，请重新确认。")
        rec = dict(version=3, main=row["path"], kind=recognized(row["path"]), helpers=list(helpers), reviewed=list(reviewed),
                   nonce=secrets.token_hex(16), port=row["port"], pin=lane_id(row["port"]),
                   ingress=_free_port(paired=Path(row["path"]).name.lower() == "antigravity.exe"),
                   host=host_path())
        if chrome_policy.applies(row["path"]):
            require(chrome_consent is True, "请先确认当前账户所有 Google Chrome 窗口的固定代理策略。")
            rec["chromePolicy"] = True
            chrome_policy.preflight(rec)
        _check_binding(row, rec)
        _check_paths(row, rec, bindings)
        require(not any(p.path and Path(p.path) in set(map(Path, paths(rec))) for p in win32.processes()),
                "请先退出应用以及所有受保护的辅助程序。")
        require(not wfp.present(paths(rec), rec["ingress"]), "程序已有独占规则，请先核对原配置。")
        compat._write(marker, win32.protect(json.dumps(rec).encode(), guard._entropy(row)))
    else:
        rec = read(row)
        require(rec and list(helpers) == rec["helpers"])
        from . import instance_guard
        targets = set(map(Path, paths(rec)))
        require(not any(p.path and Path(p.path) in targets for p in win32.processes()),
                "请先退出应用以及所有受保护的辅助程序。")
        instance_guard.clear_stopped(row["id"])
        if not wfp.present(paths(rec), rec["ingress"]) and not (
                rec.get("chromePolicy") and chrome_policy.owned(rec)):
            marker.unlink()
            return "已确认独占规则不存在，已清理待处理记录。"
    try:
        guard_firewall.run_elevated(Path(host_path()), _request(row, rec, enable))
    except guard_firewall.Cancelled:
        if enable:
            marker.unlink()
        raise lanes._Error("未授权，独占规则没有变更。") from None
    if enable:
        verify(row, rec)
        return f"已启用独占线路，限制 {len(paths(rec))} 个程序。"
    require(not wfp.present(paths(rec), rec["ingress"]), "无法确认规则已解除，已保留恢复记录。")
    if rec.get("chromePolicy"):
        require(not chrome_policy.owned(rec), "无法确认 Chrome 代理策略已解除，已保留恢复记录。")
    marker.unlink()
    return "已解除独占线路保护。"
