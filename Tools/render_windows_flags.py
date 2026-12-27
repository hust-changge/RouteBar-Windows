"""Rebuild the offline Windows flag sheet using the pinned PySide6-Essentials.

Pass a local copy of the tarball from
https://registry.npmjs.org/country-flag-icons/-/country-flag-icons-1.6.20.tgz
and review the resulting sheet and license before updating scan_public.py.
"""
import base64
import hashlib
from io import BytesIO
from pathlib import Path
import re
import sys
import tarfile

from PySide6.QtCore import QRectF
from PySide6.QtGui import QImage, QPainter
from PySide6.QtSvg import QSvgRenderer

INTEGRITY = "py8JiEKzjhYw6HPJ0L7SxLgCYim36UPRTZX43/kqGueUCZLSvnrqAiwW8HtQibur7mdkFQUkjOgdK+o/9FBtaw=="
WINDOWS = Path(__file__).resolve().parents[1] / "Windows"


def render(path):
    raw = path.read_bytes()
    if hashlib.sha512(raw).digest() != base64.b64decode(INTEGRITY):
        raise ValueError("Expected the reviewed country-flag-icons 1.6.20 archive")
    with tarfile.open(fileobj=BytesIO(raw), mode="r:gz") as archive:
        icons = sorted(name for name in archive.getnames() if re.fullmatch(r"package/3x2/[A-Z]{2}\.svg", name)
                       and Path(name).stem not in {"XA", "XC", "XO"})
        codes = [Path(name).stem for name in icons]
        image = QImage(16 * 96, 16 * 64, QImage.Format.Format_ARGB32)
        image.fill(0)
        image.setText("codes", " ".join(codes))
        with QPainter(image) as painter:
            for index, name in enumerate(icons):
                svg = QSvgRenderer(archive.extractfile(name).read())
                if not svg.isValid():
                    raise ValueError(name)
                row, col = divmod(index, 16)
                tile = QRectF(col * 96, row * 64, 96, 64)
                painter.save()
                painter.setClipRect(tile)
                svg.render(painter, tile)
                painter.restore()
        if not image.save(str(WINDOWS / "routebar_win/node_flags.png")):
            raise OSError("Could not write flag sheet")
        (WINDOWS / "LICENSE-country-flag-icons.txt").write_bytes(archive.extractfile("package/LICENSE").read())


if __name__ == "__main__":
    render(Path(sys.argv[1]))
