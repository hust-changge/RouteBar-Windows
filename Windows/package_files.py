"""Collect only redistributable resources in the Windows build directory."""
from importlib import metadata
from pathlib import Path
import hashlib
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist" / "RouteBar"


def collect():
    engine = ROOT / "build" / "Engine-Windows"
    if not (OUT / "RouteBar.exe").is_file():
        raise SystemExit("Compile RouteBar.spec first")
    if hashlib.sha256((engine / "mihomo.exe").read_bytes()).hexdigest() != (
            "c9fd94ddd922bbf0151d046f3b3db4f4be02da9f8bfc32cf288acde0cd507f27"):
        raise SystemExit("Unexpected engine build")
    (OUT / "engine").mkdir(exist_ok=True)
    for name in ("mihomo.exe", "LICENSE-mihomo.txt"):
        shutil.copyfile(engine / name, OUT / "engine" / name)
    for name in ("LICENSE", "Windows/README.md", "Windows/windows-app-guard.md",
                 "Windows/THIRD_PARTY_WINDOWS.md", "Windows/LICENSE-LGPL-3.0.txt"):
        shutil.copyfile(ROOT / name, OUT / Path(name).name)
    notice = (ROOT / "THIRD_PARTY.md").read_text("utf8")
    (OUT / "THIRD_PARTY.md").write_text(notice.replace("](Windows/", "]("), "utf8")
    gpl = (engine / "LICENSE-mihomo.txt").read_bytes().split(b"\n", 1)[1]
    if hashlib.sha256(gpl).hexdigest() != "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986":
        raise SystemExit("Unexpected GPL license")
    (OUT / "LICENSE-GPL-3.0.txt").write_bytes(gpl)
    shutil.copyfile(Path(sys.base_prefix) / "LICENSE.txt", OUT / "LICENSE-Python.txt")
    for name in ("zxing-cpp", "PyYAML", "certifi", "PyInstaller"):
        dist = metadata.distribution(name)
        files = [f for f in dist.files if ".dist-info/" in str(f)
                 and f.name.lower() in {"license", "license.txt", "copying.txt"}]
        if len(files) != 1:
            raise RuntimeError(f"Cannot identify the license for {name}")
        shutil.copyfile(dist.locate_file(files[0]), OUT / f"LICENSE-{name}.txt")


if __name__ == "__main__":
    collect()
