"""Build-time only: fetch the pinned official Mihomo build and its license."""
import hashlib
import io
from pathlib import Path
import sys
import urllib.request
import zipfile

VERSION = "v1.19.35"
BASE = "https://github.com/MetaCubeX/mihomo/releases/download/" + VERSION
# The "compatible" build runs on every x64 CPU. Digests as published by the release.
ARCHIVE = f"mihomo-windows-amd64-compatible-{VERSION}.zip"
ARCHIVE_SHA = "ef7dd4dfd66a3c0f89325b6a69a946ca0962f5419c2e35df70d64647cde5dc6a"
LICENSE_SHA = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"
OUT = Path(__file__).resolve().parents[1] / "build/Engine-Windows"


def fetch(url, digest):
    with urllib.request.urlopen(url, timeout=120) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != digest:
        sys.exit("SHA-256 校验失败：" + url)
    return data


def main():
    exe = OUT / "mihomo.exe"
    if exe.is_file() and (OUT / "archive.sha256").is_file() \
            and (OUT / "archive.sha256").read_text() == ARCHIVE_SHA:
        return print("内核已就绪：", exe)
    OUT.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(fetch(f"{BASE}/{ARCHIVE}", ARCHIVE_SHA))) as z:
        name, = [n for n in z.namelist() if n.endswith(".exe")]
        exe.write_bytes(z.read(name))
    text = fetch(f"https://raw.githubusercontent.com/MetaCubeX/mihomo/{VERSION}/LICENSE", LICENSE_SHA)
    head = f"Mihomo {VERSION} (GPL-3.0) - https://github.com/MetaCubeX/mihomo/tree/{VERSION}\n"
    (OUT / "LICENSE-mihomo.txt").write_bytes(head.encode() + text)
    (OUT / "archive.sha256").write_text(ARCHIVE_SHA)
    print("已下载并校验：", exe)


if __name__ == "__main__":
    main()
