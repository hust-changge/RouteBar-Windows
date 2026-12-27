"""The only entry point for the window and the command line."""
import ipaddress
import time

from . import VERSION, agent, apps, compat, force, globalgate, office, physical, sysproxy
from .compat import lanes, subscriptions, vault

ERRORS = (lanes._Error, subscriptions._Error, vault.VaultError)
STARTUP = "RouteBar"


def need(value, message):
    if not value:
        raise lanes._Error(message)


def _validate_spec(spec):
    """Never silently drop a requested hop or pick one of two possible exits."""
    need(isinstance(spec, dict), "请提供一条线路的 JSON 对象。")
    if "adapterID" in spec:
        return physical.validate(spec)
    allowed = {"name", "listenPort", "relay"}
    if "exitNodeID" in spec:
        allowed.add("exitNodeID")
    elif "exitPort" in spec:
        allowed.add("exitPort")
    else:
        allowed.update(("kind", "host", "port", "user", "password", "ip"))
    relay = spec.get("relay", "none")
    if relay == "node":
        allowed.update(("nodeID", "backupNodeIDs"))
    elif relay in ("http", "socks5"):
        allowed.update(("relayHost", "relayPort", "relayUser", "relayPassword", "backupNodeIDs"))
    else:
        need(relay == "none", "中转方式无效。")
    need(not set(spec) - allowed, "线路参数冲突。请只选一种出口，并确认中转方式与参数一致。")


def snapshot(*, refresh_guard_id=None):
    compat.prepare()
    issue = ""
    parts = {}
    enforcement = force.status()
    read_apps = (lambda: apps.status(tun=True)) if enforcement["enabled"] else apps.status
    for name, fn, text in (("routes", lanes.list_lanes, "线路读取失败，请检查本机配置。"),
                           ("feeds", subscriptions.catalog, "订阅读取失败，请检查本机配置。"),
                           ("apps", read_apps, "应用状态读取失败。")):
        try:
            parts[name] = fn()
        except (OSError, ValueError, KeyError):
            parts[name], issue = [], issue or text
    from . import guard
    for app in parts["apps"]:
        app["guard"] = guard.status(app, fresh=app.get("id") == refresh_guard_id)
    if enforcement.get("unavailable"):
        issue = issue or "部分入口归属无法确认，对应应用暂停启动。请检查线路。"
        for app in parts["apps"]:
            if app["port"] in enforcement["unavailable"]:
                app["warning"] = "入口归属异常，禁止启动。" + app["warning"]
    elif enforcement["locked"] and not enforcement["enabled"]:
        issue = issue or "强制分流未就绪。请等待启动，若持续异常请关闭后重新开启。"
    return dict(parts, version=VERSION, engine=compat.CORE.is_file(), agent=agent.running(), force=enforcement,
                adapters=physical.adapters(),
                globalProxy=globalgate.status(), office=office.status(), issue=issue, time=int(time.time()))


def _route(port):
    row = next((r for r in lanes.list_lanes() if r["port"] == port), None)
    need(row, "找不到指定线路，请刷新。")
    return row


def _verified(port):
    route = _route(port)
    if route.get("physicalExit"):
        physical.require(route["adapterID"])
    agent.ensure()
    until = time.monotonic() + 10
    while not lanes._running(lanes._folder(port)) and time.monotonic() < until:
        time.sleep(0.2)
    need(lanes.verify(port), "线路未通过固定 IP 核验，已阻断连接。")


def _bound(req):
    app = next((a for a in apps.load() if a["id"] == req["id"]), None)
    need(app and app["port"] == req.get("expectedPort", app["port"]), "应用分配已改变，请刷新。")
    return app


def _inspect(req):
    from .app_health import dns_detail, inspect
    row = _bound(req)
    port = row["port"]
    try:
        _verified(port)
        verified = True
    except ERRORS:
        verified = False
    data = snapshot(refresh_guard_id=row["id"])
    app = next((a for a in data["apps"] if a["id"] == row["id"] and a["port"] == port), None)
    need(app, "无法读取该应用的状态，请刷新后重试。")
    route = next((r for r in data["routes"] if r["port"] == port), None)
    if not verified and route:
        route = dict(route, online=False)
    status = inspect(app, route, data["force"])
    if verified and route and route["online"]:
        message = f"已核验，符合锁定的 IP（{route['ip']}）"
        if route.get("relayCount", 0) > 1:
            message += f" · 中转 {route['activeRelay'] + 1}/{route['relayCount']}"
    else:
        message = "本次未通过核验，请检查线路后重试"
    connections = f"当前连接到指定入口 {app['proxied']} 条"
    if data["force"]["enabled"]:
        connections += "，强制分流下无法从连接表判定直连"
    else:
        connections += f"，公网连接 {app['direct']} 条"
    return dict(title=status.title, detail=status.detail, exit=message, connections=connections,
                dns=dns_detail(app),
                guard=app.get("guard", {}).get("message", "未启用额外的应用防直连规则。"), alert=status.alert)


def _sync_global():
    rec = globalgate.record()
    if rec:
        globalgate.enable(rec["port"], apps.gateway_routes())


def latency(port):
    need(_route(port)["online"], "线路未就绪，请先核验。")
    expected = lanes._read(lanes._folder(port) / "lane.json")["ip"]
    samples = []
    for _ in range(3):
        try:
            body, seconds = compat.fetch_via(port, lanes.PROBE)
            matched = str(ipaddress.ip_address(compat.trace_address(body))) == expected
        except (OSError, ValueError):
            raise lanes._Error("测延迟失败，请稍后重试。") from None
        need(matched, "测速时出口不匹配，请先核验线路。")
        samples.append(max(1, round(seconds * 1000)))
    return sorted(samples)[1]


def perform(action, **req):
    """Run one action and return a message for the user."""
    if action == "latency":
        return f"{latency(req['port'])} ms"
    if action == "candidates":
        return apps.candidates()
    with compat.operation():
        return _change(action, req)


def _change(action, req):
    if action == "repair-antigravity":
        from . import exclusive
        return exclusive.repair_service(_bound(req))
    if action == "force":
        if req["mode"] == "off":
            return force.stop()
        need(req["mode"] in ("on", "check"), "未知的强制分流操作。")
        return force.start() if req["mode"] == "on" else force.check()
    if action in ("assign", "protection") or (action == "global" and req.get("enabled")):
        need(not force.status()["locked"], "请先关闭强制分流，再更新应用或启用全局代理。")
    if action == "subscribe":
        need(bool(req.get("url")) != bool(req.get("text")), "请提供 HTTPS 订阅链接或本地订阅内容。")
        subscriptions.add(req["name"], url=req.get("url") or "", text=req.get("text") or "")
        return "已导入订阅。可选择节点直出，也可作为固定出口的中转。"
    if action == "refresh":
        subscriptions.refresh(req["id"])
        return "节点已更新。现有线路保留创建时的参数。"
    if action == "unsubscribe":
        subscriptions.remove(req["id"])
        return "订阅已移除。已创建的线路继续独立运行。"
    if action == "create":
        spec = req["spec"]
        _validate_spec(spec)
        name = spec.get("name")
        need(isinstance(name, str) and 0 < len(name.strip()) <= 24, "请输入 1 至 24 个字符的线路名称。")
        need(name.strip() not in [r["name"] for r in lanes.list_lanes()], "线路名称重复。")
        if "adapterID" in spec:
            need(not force.status()["locked"], "请先关闭全网 TUN，再设置物理网卡出口。")
            port = lanes.create(spec, configure=physical.configure)
        else:
            port = lanes.create(spec)
        return f"已核对出口 IP，线路已启用。本机端口 {port}。"
    if action == "inspect":
        return _inspect(req)
    if action == "verify":
        _verified(req["port"])
        return "已核对实际出口，固定 IP 匹配。"
    if action == "remove":
        port = req["port"]
        _route(port)
        need(not any(a["port"] == port for a in apps.load()), "请先将关联应用移至其他线路。")
        rec = globalgate.record()
        need(not rec or rec["port"] != port, "请先切换全局出口或关闭全局代理。")
        lanes.remove(port)
        return "已移除线路及本机保存的配置。"
    if action == "protection":
        need(type(req.get("strict")) is bool and type(req.get("expectedPort")) is int, "保护设置无效，请刷新。")
        row = _bound(req)
        apps.set_protection(row, req["strict"])
        return ("已切换到严格保护。打开前请确认防直连已启用。" if req["strict"] else
                "已切换到普通模式，应用可能自行直连。")
    if action == "assign":
        port = req["port"]
        need(type(port) is int, "线路无效。")
        if port:
            _verified(port)
        previous = apps.load()
        existed = apps.FILE.exists()
        row = apps.assign(req.get("target"), port, strict=req.get("strict"))
        try:
            _sync_global()
        except BaseException:
            # The operation lock covers both the update and restoration.
            try:
                if existed:
                    apps.save(previous)
                else:
                    apps.FILE.unlink(missing_ok=True)
            except OSError:
                raise lanes._Error("同步失败且无法恢复应用分配，请检查磁盘并刷新。") from None
            raise
        if not port:
            return "已解除分流。"
        if row.get("strict"):
            return "已分配线路。严格保护要求先在应用卡片中启用防直连，才能从 RouteBar 打开。"
        return "已分配线路，请从 RouteBar 打开应用。" if row["forced"] else \
            "已分配线路。该应用只能通过环境变量接收代理，可能忽略设置，请留意直连提示。"
    if action in ("launch", "codex"):
        protection = force.status()
        need(not protection["locked"] or protection["enabled"], "强制分流尚未就绪，未启动应用。")
        row = _bound(req)
        if "strict" in req:
            need(req["strict"] is row.get("strict", False), "保护模式已改变，请刷新。")
        need(not (row.get("strict") and protection["enabled"]), "请先关闭强制分流再使用严格保护。")
        if row.get("strict", False) is not False or req.get("verify"):
            _verified(row["port"])
        else:
            need(_route(row["port"])["online"], "线路尚未通过核验，未启动应用。")
            agent.ensure()
        need(_route(row["port"])["online"], "线路已离线，未启动应用。")
        current = force.status()
        need(current["enabled"] == protection["enabled"] and current["locked"] == protection["locked"],
             "强制分流状态已变化，请重新打开。")
        if protection["enabled"]:
            need(row["port"] not in current["unavailable"],
                 "强制分流状态或入口已变化，未启动应用。")
        if action == "codex":
            need(row.get("strict") and row.get("codexCLI"), "请先添加 Codex CLI 并启用独占线路保护。")
            return apps.launch(req["id"], cli_args=req["args"])
        if req.get("restoreSession") is True:
            apps.launch(req["id"], restore_session=True)
        else:
            apps.launch(req["id"])
        return "已启动 " + row["name"] + "。"
    if action == "global":
        if not req["enabled"]:
            conflict = globalgate.disable()
            return "已关闭全局代理，保留了其他程序的代理设置。" if conflict else "已关闭全局代理，恢复原系统设置。"
        need(not _route(req["port"]).get("physicalExit"), "物理网卡出口仅用于应用分流。")
        _verified(req["port"])
        globalgate.enable(req["port"], apps.gateway_routes())
        return "全局代理已开启，出口 IP 已核对。"
    if action == "startup":
        import subprocess
        sysproxy.set_startup(STARTUP, subprocess.list2cmdline(agent.command("--tray")) if req["enabled"] else None)
        return "已开启登录时启动。" if req["enabled"] else "已关闭登录时启动。"
    if action == "shutdown":
        force.stop()
        globalgate.disable()
        agent.stop()
        return "已停止全部线路。"
    raise lanes._Error("未知操作。")


def recover():
    """At sign-in after a crash: return the system proxy to its previous state.

    With automatic start enabled the tray resumes the lanes and the gateway itself.
    """
    if not sysproxy.startup(STARTUP) and not agent.running():
        globalgate.disable()
