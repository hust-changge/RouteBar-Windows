import argparse
import json
from pathlib import Path
import sys


def _stdin():
    from .compat import subscriptions
    limit = subscriptions.MAX_BYTES
    data = sys.stdin.buffer.read(limit + 1)
    if len(data) > limit:
        raise ValueError
    return data.decode("utf-8-sig").strip()


def _port(value):
    number = int(value)
    if number < 1 or number > 65535:
        raise argparse.ArgumentTypeError("请输入有效的线路入口端口。")
    return number


def _cli(argv):
    from . import service
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(prog="RouteBarCLI", description="RouteBar 命令行")
    sub = parser.add_subparsers(dest="action", required=True)
    mcp = sub.add_parser("mcp", help="为 Codex 启动本机 MCP 标准输入输出服务，默认只读")
    mcp.add_argument("--control", action="store_true", help="允许请求在本机确认后配置线路和应用")
    cli = sub.add_parser("codex", help="从当前终端通过独占线路运行已绑定的 Codex CLI")
    cli.add_argument("id", help="应用 ID，见 status")
    cli.add_argument("args", nargs=argparse.REMAINDER)
    sub.add_parser("status", help="以 JSON 显示状态")
    sub.add_parser("office", help="只读检查飞连、网卡、路由和 DNS，不探测内网")
    sub.add_parser("adapters", help="只读列出物理出口网卡和可用性")
    sub.add_parser("start", help="启动后台线路")
    sub.add_parser("repair-antigravity", help="授权修复 Antigravity 的本机认证端口").add_argument("id")
    sub.add_parser("stop", help="恢复系统代理并停止全部线路")
    force = sub.add_parser("force", help="检查、限时验收或停止 Windows TUN 强制分流")
    force.add_argument("mode", choices=("check", "run", "off"))
    force.add_argument("--seconds", type=int, default=60, help="限时验收秒数，10 至 300")
    for name in ("verify", "latency", "remove"):
        sub.add_parser(name).add_argument("port", type=_port)
    item = sub.add_parser("create", help="从标准输入读取 JSON 线路参数")
    item = sub.add_parser("subscribe", help="从标准输入读取订阅内容或 HTTPS 链接")
    item.add_argument("name")
    item = sub.add_parser("subscribe-qr", help="从本机二维码图片导入订阅或节点")
    item.add_argument("name")
    item.add_argument("image", type=Path)
    item.add_argument("--fetch", action="store_true", help="允许访问图片中的 HTTPS 订阅地址")
    item = sub.add_parser("assign", help="按程序路径分配线路")
    item.add_argument("exe", type=Path)
    item.add_argument("port", type=_port)
    item.add_argument("--standard", action="store_true", help="显式使用普通模式，可能直连。默认严格模式需在窗口中启用防直连")
    item = sub.add_parser("switch", help="更换应用线路，应用 ID 见 status")
    item.add_argument("id")
    item.add_argument("port", type=_port)
    sub.add_parser("unassign", help="解除应用分流").add_argument("id")
    item = sub.add_parser("launch", help="启动已分配的应用")
    item.add_argument("id")
    item.add_argument("--restore-session", action="store_true", help="仅本次请求独占 Chrome 恢复上次普通窗口")
    item = sub.add_parser("global", help="开启（端口）或关闭（off）全局代理")
    item.add_argument("port")
    args = parser.parse_args(argv)
    try:
        if args.action == "adapters":
            print(json.dumps(service.physical.adapters(), ensure_ascii=False, indent=2))
            return 0
        if args.action == "office":
            from . import office
            print(json.dumps(office.status(), ensure_ascii=False, indent=2))
            return 0
        if args.action == "mcp":
            from . import mcp_server
            mcp_server.serve(control=args.control)
            return 0
        if args.action == "codex":
            child = service.perform("codex", id=args.id, args=args.args)
            # The operation lock is released before entering the interactive session.
            return child.wait()
        if args.action == "status":
            print(json.dumps(service.snapshot(), ensure_ascii=False, indent=2))
            return 0
        if args.action == "force":
            if args.mode == "run":
                message = service.force.timed(args.seconds)
            else:
                message = service.perform("force", mode=args.mode)
        elif args.action == "start":
            service.agent.ensure()
            message = "后台线路已启动。"
        elif args.action == "stop":
            message = service.perform("shutdown")
        elif args.action == "create":
            spec = json.loads(_stdin())
            if not isinstance(spec, dict):
                raise ValueError
            message = service.perform("create", spec=spec)
        elif args.action in ("subscribe", "subscribe-qr"):
            from .import_source import classify, read_qr_file, subscription_host
            qr = args.action == "subscribe-qr"
            payload = classify(read_qr_file(args.image) if qr else _stdin())
            if qr and "url" in payload and not args.fetch:
                print(f"二维码指向 {subscription_host(payload['url'])}。确认来源后请加 --fetch 再导入。",
                      file=sys.stderr)
                return 1
            message = service.perform("subscribe", name=args.name, **payload)
        elif args.action == "assign":
            message = service.perform("assign", target={"path": str(args.exe.resolve()), "newOnly": True},
                                      port=args.port, strict=not args.standard)
        elif args.action in ("switch", "unassign"):
            message = service.perform("assign", target={"id": args.id},
                                      port=0 if args.action == "unassign" else args.port)
        elif args.action == "launch" and args.restore_session:
            message = service.perform("launch", id=args.id, restoreSession=True)
        elif args.action in ("launch", "repair-antigravity"):
            message = service.perform(args.action, id=args.id)
        elif args.action == "global":
            off = args.port == "off"
            message = service.perform("global", enabled=not off, port=0 if off else int(args.port))
        else:
            message = service.perform(args.action, port=args.port)
        print(message)
        return 0
    except service.ERRORS as exc:
        print(exc, file=sys.stderr)
        return 1
    except (ValueError, TypeError, KeyError, OSError, RecursionError, OverflowError):
        print("无法处理输入，请核对文件、编码、链接格式和线路参数。", file=sys.stderr)
        return 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--review-protection"]:
        import re
        if len(argv) != 2 or not re.fullmatch("[0-9a-f]{16}", argv[1]):
            return 2
        from . import ui
        return ui.main(show=True, review=argv[1])
    if argv[:1] == ["--wfp-change"]:
        try:
            from . import exclusive
            exclusive.elevated_change(argv)
            return 0
        except Exception:
            return 1
    if argv[:1] == ["--open-app"]:
        from . import shortcut
        return shortcut.open_app(argv[1:])
    if argv == ["--mcp-confirm"]:
        from . import mcp_confirm
        return mcp_confirm.main()
    if argv == ["--mcp-import"]:
        from . import mcp_import
        return mcp_import.main()
    if argv[:1] == ["--probe-session"]:
        # The elevated test host has no user-supplied home, script or core path.
        # Set up its fixed isolated directory before importing platform adapters.
        import os
        import re
        if len(argv) != 3 or any(not re.fullmatch("[0-9a-f]{32}", s) for s in argv[1:]):
            return 2
        try:
            home = Path(os.environ["LOCALAPPDATA"]) / ("RouteBar-QA-" + argv[1])
            if not home.is_dir() or home.resolve() != home:
                return 3
            os.environ["ROUTEBAR_HOME"] = str(home)
            from . import force
            if force.DATA != home or not force.elevated():
                return 4
            return force.host(argv[2], seconds=60, probe_only=True)
        except Exception as error:
            # Only a fixed stage code crosses the privilege boundary. Never
            # print an exception, policy, path or raw controller response.
            stages = {"_preflight": 6, "_scope_probe": 7, "_serve": 8, "_wait_for_controller": 9,
                      "_guard": 10, "_drain": 11, "spawn_core": 12, "_routed": 13, "_evidence": 14,
                      "collect": 15, "_check_full_network": 16}
            stage, frame = 5, error.__traceback__
            while frame:
                stage = stages.get(frame.tb_frame.f_code.co_name, stage)
                frame = frame.tb_next
            return stage
    if argv[:1] == ["--force-session"]:
        from . import force
        if len(argv) != 2:
            return 1
        try:
            force.host(argv[1])
        except Exception:
            # No private path, policy or profile content in a GUI traceback.
            return 1
        return 0
    if argv[:1] == ["--agent"]:
        from . import agent
        return agent.main()
    if argv[:1] == ["--supervise"]:
        from . import supervisor
        return supervisor.host(argv[1:])
    if argv[:1] == ["--recover"]:
        from . import service
        service.recover()
        return 0
    if argv and argv[0] not in ("--tray", "--show"):
        return _cli(argv)
    from . import ui
    return ui.main(show="--tray" not in argv)


if __name__ == "__main__":
    sys.exit(main())
