"""Offline black-box checks of the portable Windows directory after PyInstaller."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

import zxingcpp
from PySide6.QtGui import QImage


def render(text, path):
    code = zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode)
    image = memoryview(code.to_image(scale=5))
    height, width = image.shape
    if not QImage(image, width, height, width, QImage.Format.Format_Grayscale8).save(str(path)):
        raise RuntimeError("Could not create the synthetic barcode")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check(package, home):
    env = dict(os.environ, ROUTEBAR_HOME=str(home), PATH=os.environ["SYSTEMROOT"] + r"\System32")
    for key in ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV", "QT_PLUGIN_PATH"):
        env.pop(key, None)

    def cli(*args, data=b"", ok=True):
        result = subprocess.run([str(package / "RouteBarCLI.exe"), *args], env=env, cwd=home,
                                input=data, capture_output=True, timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
        require(result.returncode == (0 if ok else 1), f"Unexpected exit code for {args[0]}: {result.returncode}")
        require(b"Traceback" not in result.stderr and b"demo-pass" not in result.stderr + result.stdout,
                "CLI exposed input or an internal error")
        return result.stdout

    for resource in ("RouteBar.exe", "RouteBarCLI.exe", "engine/mihomo.exe", "LICENSE",
                     "engine/LICENSE-mihomo.txt", "LICENSE-zxing-cpp.txt", "THIRD_PARTY_WINDOWS.md",
                     "README.md", "windows-app-guard.md",
                     "_internal/routebar_win/routebar.ico", "_internal/routebar_win/node_flags.png",
                     "_internal/routebar_win/glass-light.jpg", "_internal/routebar_win/glass-dark.jpg",
                     "_internal/LICENSE-remixicon.txt", "_internal/routebar_win/icons/apps-2-fill.svg",
                     "_internal/LICENSE-country-flag-icons.txt"):
        require((package / resource).is_file(), f"Missing {resource}")
    initial = json.loads(cli("status"))
    cli("codex", "--help")
    cli("codex", "0000000000000000", "--version", ok=False)
    require(initial["engine"] and not initial["issue"] and not initial["feeds"], "Unclean initial state")
    require(initial["force"]["state"] == "off", "TUN must be off by default")
    require(not initial["force"]["locked"], "Unexpected pending TUN session")
    cli("force", "check", ok=False)
    cli("force", "run", "--seconds", "0", ok=False)
    cli("force", "off")
    image = home / "节点 示例.png"
    node = "trojan://demo-pass@edge.example.invalid:443#Demo"
    render(node, image)
    cli("subscribe-qr", "示例节点", str(image))
    render("https://feed.example.invalid/subscribe/demo-pass", image)
    cli("subscribe-qr", "未确认", str(image), ok=False)
    cli("subscribe", "节点文本", data=node.encode())
    cli("create", data=b"{invalid", ok=False)
    cli("create", data=json.dumps({"name": "blocked", "listenPort": 17901}).encode(), ok=False)
    final = json.loads(cli("status"))
    require(len(final["feeds"]) == 2 and all(len(f["nodes"]) == 1 for f in final["feeds"]),
            "Static import or HTTPS confirmation failed")
    require(not final["routes"] and not final["agent"] and not final["apps"], "Unexpected activation")
    records = list((home / "Subscriptions").glob("*.json"))
    require(len(records) == 2 and all(b"demo-pass" not in f.read_bytes() for f in records), "Unsealed import")

    def rpc(tool, *, control=True, **args):
        frames = [dict(id=0, method="initialize", params=dict(protocolVersion="2025-11-25")),
                  dict(method="notifications/initialized"), dict(id=1, method="tools/list"),
                  dict(id=2, method="tools/call", params=dict(name=tool, arguments=args))]
        wire = "".join(json.dumps(dict(jsonrpc="2.0", **item)) + "\n" for item in frames)
        mode = ["--control"] if control else []
        raw = cli("mcp", *mode, data=wire.encode())
        require(b"edge.example.invalid" not in raw, "Server address exposed in MCP response")
        results = {r["id"]: r["result"] for r in map(json.loads, raw.splitlines())}
        tools = results[1]["tools"]
        require(len(tools) == (11 if control else 6) and any(t["name"] == "routebar_check_office" for t in tools),
                "Missing MCP tools in package")
        result = results[2]
        require(not result["isError"], "MCP tool failed")
        require(json.loads(result["content"][0]["text"]) == result["structuredContent"], "MCP responses differ")
        return result["structuredContent"]

    office = rpc("routebar_check_office", control=False)
    available = json.loads(cli("adapters"))
    picks = rpc("routebar_list_adapters", control=False)["adapters"]
    require(all(set(p) == {"adapter_id", "name", "available", "reason"} for p in picks) and
            {p["adapter_id"] for p in picks} == {r["id"] for r in available}, "Physical adapter list mismatch")
    missing = next("nic_" + format(n, "016x") for n in range(len(picks) + 1)
                   if all("nic_" + format(n, "016x") != p["adapter_id"] for p in picks))
    cli("create", data=json.dumps(dict(name="Removed", adapterID=missing)).encode(), ok=False)
    require(not rpc("routebar_list_routes")["routes"], "Missing adapter created a route")
    flags = {"corplink_running", "service_running", "adapter_up", "vpn_connected", "dns_configured",
             "full_tun_guard_blocked"}
    require(set(office) == flags | {"state", "route_scope", "intranet_tested"}
            and office["state"] in ("not_running", "running", "disconnected", "connected", "degraded", "unknown")
            and office["route_scope"] in ("none", "split", "ipv4", "ipv6", "dual", "unknown")
            and all(office[key] is None or type(office[key]) is bool for key in flags)
            and office["intranet_tested"] is False, "Unexpected office status in package")
    nodes = rpc("routebar_list_nodes")["nodes"]
    require(len(nodes) == 2, "Could not list imported nodes")
    plan = rpc("routebar_create_route", name="Demo", listen_port=17900, exit_node_id=nodes[0]["node_id"])
    require(plan["preview"] and not plan["applied"], "MCP must default to preview")
    require(not rpc("routebar_list_routes")["routes"], "Preview created a route")
    print("Portable package checks passed for", final["version"])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="routebar-package-") as folder:
        check(Path(__file__).resolve().parents[2] / "dist" / "RouteBar", Path(folder))
