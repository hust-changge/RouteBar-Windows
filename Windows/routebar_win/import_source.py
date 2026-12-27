"""Offline input validation shared by the Windows CLI and import dialog."""
from pathlib import Path
from urllib.parse import urlsplit

from PySide6.QtGui import QImage, QImageReader
import zxingcpp

from .compat import subscriptions

MAX_IMAGE_BYTES = 16 * 1024 * 1024
MAX_SIDE = 8192
MAX_PIXELS = 12_000_000


def inspect_source(text: str) -> tuple[dict, str]:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("请提供订阅地址或节点内容。")
    try:
        if len(text) > subscriptions.MAX_BYTES or len(text.encode()) > subscriptions.MAX_BYTES:
            raise ValueError
    except ValueError:
        raise ValueError("请使用不超过 4 MiB 的 UTF-8 内容。") from None
    text = text.removeprefix("\ufeff").strip()
    if text.lower().startswith("https://"):
        try:
            url = subscriptions._url(text)
        except Exception:
            raise ValueError("HTTPS 订阅地址无效，请检查地址、端口及是否含有用户信息。") from None
        return {"url": url}, f"HTTPS 订阅 · {subscription_host(url)}\n确认后访问，可刷新"
    if text.lower().startswith("http://"):
        raise ValueError("订阅地址必须使用 HTTPS。")
    try:
        nodes = subscriptions._parse(text, "preview")
        kinds = sorted({node["type"].upper() for node in nodes.values()})
    except Exception:
        raise ValueError("未能读取支持的节点。请检查分享链接、Base64 或含 proxies 的 Clash / JSON 配置。") from None
    return {"text": text}, f"静态导入 · {len(nodes)} 个节点 · {', '.join(kinds)}"


def classify(text: str) -> dict:
    return inspect_source(text)[0]


def subscription_host(url):
    """Only show the validated destination, never the token-bearing path or query."""
    parts = urlsplit(url)
    host = parts.hostname.encode("idna").decode("ascii")
    return f"{host}:{parts.port}" if parts.port else host


def _check_size(size):
    if not size.isValid() or size.isEmpty():
        raise ValueError("无法读取图片，请检查格式和文件是否完整。")
    if (max(size.width(), size.height()) > MAX_SIDE
            or size.width() * size.height() > MAX_PIXELS):
        raise ValueError("图片过大，请裁剪至单边不超过 8192 像素且总计不超过 1200 万像素。")


def read_qr_file(path) -> str:
    try:
        path = Path(path)
        if not path.is_file() or path.stat().st_size > MAX_IMAGE_BYTES:
            raise OSError
        reader = QImageReader(str(path))
        reader.setAutoTransform(True)
        fmt = bytes(reader.format())
    except Exception:
        raise ValueError("请选择不超过 16 MiB 的本地图片。") from None
    if fmt not in (b"png", b"jpeg", b"bmp", b"webp"):
        raise ValueError("请选择有效的 PNG、JPEG、BMP 或 WebP 图片。")
    _check_size(reader.size())
    return read_qr_image(reader.read())


def read_qr_image(image) -> str:
    if not isinstance(image, QImage) or image.isNull():
        raise ValueError("没有可读取的图片。")
    _check_size(image.size())
    try:
        gray = image.convertToFormat(QImage.Format.Format_Grayscale8)
        # Qt aligns scan lines to four bytes. Keep that stride in the buffer.
        pixels = gray.constBits().cast("B", (gray.height(), gray.bytesPerLine()))
        codes = zxingcpp.read_barcodes(pixels, formats=zxingcpp.BarcodeFormat.QRCode)
    except Exception:
        raise ValueError("二维码解码失败，请更换图片。") from None
    if not codes:
        raise ValueError("未找到二维码，请使用清晰完整的图片。")
    if len(codes) != 1:
        raise ValueError("检测到多个二维码，请裁剪后仅保留一个。")
    try:
        value = codes[0].bytes.decode("utf-8-sig").strip()
    except UnicodeError:
        raise ValueError("二维码内容不是 UTF-8 文本。") from None
    if not value or "\x00" in value:
        raise ValueError("二维码未包含有效文本。")
    return value
