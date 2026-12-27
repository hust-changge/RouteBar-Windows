"""Data allowed across the Windows MCP boundary."""
import hashlib
import re
import unicodedata


def opaque(prefix, value):
    return prefix + "_" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def label(value, fallback):
    """Only expose short display labels. Imported names are untrusted data."""
    if not isinstance(value, str) or len(value) > 60 or not value.isprintable():
        return fallback
    value = unicodedata.normalize("NFKC", value).strip()
    if not value or len(value) > 60 or not re.fullmatch(r"[\w +().·\-\[\]【】|×\U0001F1E6-\U0001F1FF]+", value):
        return fallback
    if re.search(r"(?:\d+\.){3}\d+|\d{9,}|[a-z0-9_-]{18,}|[a-z0-9-]+\.[a-z]{2,}|"
                 r"token|password|passwd|secret|uuid|api[-_ ]?key|密码|密钥|凭据|令牌|账号|邮箱|手机",
                 value, re.I):
        return fallback
    return value
