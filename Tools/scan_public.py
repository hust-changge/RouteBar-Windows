#!/usr/bin/env python3
"""Offline preflight for the Git index and working tree. Never print paths or matches."""
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
LIMIT = 4 * 1024 * 1024
# Replace a hash only after reviewing the displayed image and metadata for personal data.
DEMO_IMAGES = {
    "windows-apps-dark.png": "8845f660f045bcadd0447b6a257eb251926340b988e85f5fe9fd5133a89af69c",
    "windows-apps.png": "e12f1b6beeeb5b1586e772c1f5b25e038a163a14992e778fc6442eb447f67a3c",
    "windows-choose.png": "c18e0da2b1888063db7a431ab2209c61c4d88d35f701ff1a9a9dbb84fb560e47",
    "windows-guard.png": "c0b2ebbe3fcdce749cfbc000235ddfb49ac0806b98d4e99c6f23cf739e0f40a5",
    "windows-import.png": "892e3ea43cfb5597d4a05518135cf1216e677ab869b56a18e69e9a041d9d22a4",
    "windows-nodes.png": "8666e3c9ad6ed7ed3b8dec90ed3f3b90fa617d534bacfd625a78d37eb2316eae",
    "windows-relay.png": "07fbd08e8a720122b2cec3305f88706be00fa7379a5e8b224299caec2a71378c",
    "protection.png": "c856d3d68c10e779a83ae4e4244bd0cec084ba75d3d60274a266e1582dca06c2",
    "standby.png": "0e165d38c4268aba5a95de631379ffcfa683601b5165ea55063c913e966325a2",
    "apps-dark.png": "e45434a1fee6845456f582562e0a27e448d889f54a3a93103dd0c3d7aaf21273",
    "apps.png": "250f8d59ca5ef245555fe603ec0f838b298dac026421478f64adda27833d770b",
    "chain.png": "4017385b06fc951aa72c6b532c7df9c0b0f43465fd5f0ba297e3a0630edbd153",
    "global.png": "45b6692621ccbcd1b6f6bdcf5e946dc6fc2a65cd74652395a8fd23a5c6789694",
    "health.png": "a83ef7f4e13974d56d37586a4d3760030fbd73d31e172ef2e105f71e00434db9",
    "import.png": "671162f82a0d44584900d8dadce9f36d3a6b997f6ec0a97631b035f3cd0728e8",
    "install.png": "405f8383e78f8bdceecb1fff177883e7cb0a7eb958af9fce08017be65256ef6a",
    "mcp.png": "e1d871734f75f0e7a1802ccc994d27e66187867bfd2b63143c41beb21edc40a2",
    "menu.png": "35e9d84beab28ed28cc67adf54c280b5a34c369ead8c0437d95a79ea62cf13a2",
    "permission.png": "a08d0cc2ac5a363e7cd00f679456a06d4a1dce497e4223bfa591320d1f4e0c09",
    "routebar.png": "14bde28c4fd827b654452bb90fd61077336301af5db65acf83d7c740f25113ea",
    "routes.png": "6ed97e16c33a0c03673f1f645de2c9bbc430eba3a7538576d65df08b804dd50f",
    "subscriptions.png": "7afe016234be118d133b0ce26f87f6c7ba1e296ae29cd66ab04763e8535f1bc7",
    "welcome.png": "887030340c001850dd149c45a1869afa063b47083523d347fd7cec1ed0542bd6",
}
# Pin the reviewed desktop art, UI and country icons and their original license notices.
WINDOWS_ASSETS = {
    "Windows/Setup.manifest": "2a6463620b42b6e1f1907e5a667cd821d04cb21ce2203578456d6f6362730b26",
    "Windows/LICENSE-LGPL-3.0.txt": "e3a994d82e644b03a792a930f574002658412f62407f5fee083f2555c5f23118",
    "Windows/routebar_win/glass-light.jpg": "ca460385a8e333536539752098b92a439bd155c1561bbfab84f7eeda044f5a69",
    "Windows/routebar_win/glass-dark.jpg": "54dce19c216e9162c7d2dff9862b553e71601cc396752610506645b70e3271f1",
    "Windows/LICENSE-country-flag-icons.txt": "49beb67bb906ea07f8ec63243df2197bbdd597dd075d736d852596359f69cee6",
    "Windows/routebar_win/node_flags.png": "8ff542078b61b1637fb7a05c5c63266220ddb781ea947a33b074c1fc43eb0da7",
    "Windows/routebar_win/routebar.ico": "8c26d3fc729af25cb7807c60288399d7134cdcef4e24cab596db2d9598c63b50",
    "Windows/LICENSE-remixicon.txt": "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4",
    "Windows/routebar_win/icons/apps-2-fill.svg": "48d2bc2c1491d903b3efcf2560f0c7d81a5da36ac9961a2ef4ab9b5370ced116",
    "Windows/routebar_win/icons/apps-2-line.svg": "d6bd780c59c7d0fe8c235a803fef476f019d1a4ed25928cef0077d2895fd4250",
    "Windows/routebar_win/icons/building-2-line.svg": "e24ac1562132ba5d67809fc5429e50eefbb9ae4fa0e15b7bc302c2bf907e84b8",
    "Windows/routebar_win/icons/cpu-line.svg": "c3f9d4128b86b8bb8028f33f125f45e7f3abc643729fd70fc63b46ced91b8629",
    "Windows/routebar_win/icons/download-cloud-2-line.svg": "7d99e64528346ba552e51648d371e7e2c76df4de4d07f8d8d4930d5d92b70ae9",
    "Windows/routebar_win/icons/external-link-line.svg": "b1fc63ac9ade56c6ecdbad85d712e39cdf1957be1a097a15471ab8dc319e0d63",
    "Windows/routebar_win/icons/git-branch-line.svg": "e00bec2c25155d610d2766ee9d9124488542ca0d4cf23a04b9dc30d276201ccf",
    "Windows/routebar_win/icons/global-line.svg": "942d9b0e37ffea615e2c740185fd2efa09dea21de34f3203c9fd8d6f80cb6cb2",
    "Windows/routebar_win/icons/lock-2-line.svg": "4902ba080ca63e0f37edd2849f2fee558856e9f7e5bc583f6402557f03f90ee2",
    "Windows/routebar_win/icons/route-fill.svg": "b63f521aa2cc63ba304820f48189803116c4fdf91a1140cdfa8856c20e6957bd",
    "Windows/routebar_win/icons/route-line.svg": "a33f8d98cae26d49299d0759c228a825a23454d248a252c0fb7edbf755bcaa8a",
    "Windows/routebar_win/icons/server-line.svg": "203eb12d2729880f5e847db3c247765934d50a63ff17b270009af97d4dcb7ac8",
    "Windows/routebar_win/icons/settings-3-fill.svg": "ef89294f37d4e199f263a6e32f12e1f57f525fde04e7a6d0ac78505239af0779",
    "Windows/routebar_win/icons/settings-3-line.svg": "f2e1fd30e6eadb8d5636f5037cf477f38ef81b235757d3ed290b92b2c002fec1",
    "Windows/routebar_win/icons/shield-check-line.svg": "d357acefbd5eb7e7b3f0af35e2b468caee6d6d6dbaaeb03d0a9cb59035ee9e8f",
}
WINDOWS_FILES = {
    "Windows/Setup.cs", "Windows/setup_exe.py",
    "Windows/installer.py", "Windows/package_files.py",
    "Windows/README.md", "Windows/windows-app-guard.md", "Windows/THIRD_PARTY_WINDOWS.md", "Windows/requirements.txt",
    "Windows/build.ps1", "Windows/RouteBar.spec", "Windows/fetch_engine.py", "Windows/run.py",
}
LOCAL = re.compile(r"[\\/](?:Users|home)[\\/]+(?!YOUR_NAME(?:[\\/]|$))[\w.-]+", re.I)
EMAIL = re.compile(r"[\w.%+-]+@([\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,})")
ADDRESS = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
URL = re.compile(r"""\b(?:https?|socks5h?|anytls|ssr?|vmess|vless|trojan|hysteria2|hy2)://(?!{)[^\s<>'"()]+""", re.I)
FEED = re.compile(r"(?:[?&](?:token|access_token|auth|key|password|secret)=|/subscribe/|/client/subscribe\b)", re.I)
SERVER = re.compile(r"""(?:^|[\s{,'"])server['"]?\s*(?::\s*['"]?|=\s*['"])([\w-]+(?:\.[\w-]+)+)""", re.I)
CREDENTIAL = re.compile(
    r"""(?:^|[\s,{])['"]?(?:password|passwd|secret|token|uuid|username|obfs-password)['"]?\s*[:=]\s*['"](?!,\s*['"])([^'"]+)['"]"""
    r"""|^\s*(?:password|username|passwd|secret|token|uuid):\s*([^'"\s]+)""", re.I)
SAMPLE_VALUES = {"legacy", "test-only", "unused", "demo", "fake", "fake-secret", "demo-secret", "hidden",
                 "demo-password", "another-test-password", "demo-pass", "demo-user", "demo-obfs",
                 "00000000-0000-4000-8000-000000000001"}
# DNS resolver IPs and parser test values in the existing offline test suite.
TEST_IPS = {"1.1.1.1", "1.1.1.2", "1.2.3.4", "8.8.8.8", "8.8.4.4"}


def fixture(host):
    return host.lower().rstrip(".").endswith((".example", ".invalid", ".test", ".example.com"))


def check_line(line, test=False):
    line = unquote(line.replace(r"\/", "/"))
    if LOCAL.search(line):
        return "personal path"
    if any(not fixture(host) for host in EMAIL.findall(line)):
        return "email address"
    for raw in ADDRESS.findall(line):
        try:
            ip = ipaddress.IPv4Address(raw)
        except ValueError:
            continue
        if ip.is_global and not ip.is_multicast and not (test and raw in TEST_IPS):
            return "public IPv4"
    for raw in URL.findall(line):
        try:
            u = urlsplit(raw)
            if fixture(u.hostname or ""):
                continue
            if u.scheme not in ("http", "https") or u.username is not None or FEED.search(raw):
                return "proxy or subscription URL"
        except ValueError:
            return "malformed URL"
    for host in SERVER.findall(line):
        if not fixture(host) and not ADDRESS.fullmatch(host):
            return "proxy server"
    for quoted, bare in CREDENTIAL.findall(line):
        value = quoted or bare
        if value != "check" and not (test and value in SAMPLE_VALUES):
            return "literal credential"
    return None


def allowed(path):
    name = path.as_posix()
    if check_line(name):
        return False
    if name in {".gitignore", ".gitattributes", "LICENSE", ".github/workflows/security.yml"}:
        return True
    if name.startswith("Windows/"):
        return name in WINDOWS_FILES or name in WINDOWS_ASSETS or (
            path.parent.as_posix() in {"Windows/routebar_win", "Windows/tests"} and path.suffix == ".py"
        )
    if path.parent == Path("docs/images") and path.name in DEMO_IMAGES:
        return True
    if path.parent != Path(".") and path.parts[0] not in {"Backend", "Installer", "Sources", "Tests", "Tools", "docs"}:
        return False
    return path.suffix in {".md", ".py", ".sh", ".swift", ".txt"}


def inspect(path, data):
    if path.as_posix() in WINDOWS_ASSETS:
        raw = data.replace(b"\r\n", b"\n") if path.suffix in {".txt", ".svg", ".manifest"} else data
        if hashlib.sha256(raw).hexdigest() != WINDOWS_ASSETS[path.as_posix()]:
            return "unreviewed Windows asset"
        return None
    if path.suffix == ".png":
        if hashlib.sha256(data).hexdigest() != DEMO_IMAGES.get(path.name):
            return "unreviewed image"
        return None
    if b"\0" in data:
        return "binary"
    test = (path.parts[0] == "Tests" or path.as_posix() == "Tools/scan_public.py"
            or (path.parent.as_posix() == "Windows/tests" and path.suffix == ".py"))
    for number, line in enumerate(data.decode("utf-8").splitlines(), 1):
        rule = check_line(line, test=test)
        if rule:
            return f"{rule}, line {number}"
    return None


def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.DEVNULL)


def entries(root):
    for row in git(root, "ls-files", "--stage", "-z").split(b"\0")[:-1]:
        meta, name = row.split(b"\t", 1)
        mode, oid, stage = meta.split()
        if mode not in (b"100644", b"100755") or stage != b"0":
            raise ValueError("invalid index")
        yield "index", Path(os.fsdecode(name)), oid.decode("ascii")
    for name in git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").split(b"\0")[:-1]:
        yield "worktree", Path(os.fsdecode(name)), None


def scan(root=ROOT):
    failed = False
    count = 0
    try:
        for count, (area, path, oid) in enumerate(entries(root), 1):
            if not allowed(path):
                rule = "forbidden file"
            elif oid:
                if int(git(root, "cat-file", "-s", oid)) > LIMIT:
                    raise ValueError("oversize")
                rule = inspect(path, git(root, "cat-file", "blob", oid))
            else:
                target = root / path
                if any((root / part).is_symlink() for part in (*path.parents, path)):
                    raise ValueError("symlink")
                if not target.exists():  # An unstaged deletion. Index was checked above.
                    continue
                if not target.is_file() or target.stat().st_size > LIMIT:
                    raise ValueError("invalid file")
                rule = inspect(path, target.read_bytes())
            if rule:
                print(f"Blocked {area} entry #{count} ({rule})", file=sys.stderr)
                failed = True
    except (OSError, ValueError, subprocess.CalledProcessError):
        print(f"Scan incomplete near entry #{count}. Check Git, file type, size and encoding.", file=sys.stderr)
        return 2
    if not count or failed:
        return 1
    print(f"Public file checks passed ({count} entries across index and worktree).")
    return 0


if __name__ == "__main__":
    sys.exit(scan())
