"""Windows app picker for MCP. Only locally discovered targets reach apps.assign."""
import re

from . import apps
from .mcp_common import label, opaque


def _inventory(include_candidates):
    """Keep local targets separate from the small set of public fields."""
    entries = {}
    for row in apps.load():
        key = opaque("app", row["id"])
        port = row["port"]
        if key in entries or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("应用分配重复或无效，请先检查本机配置。")
        entries[key] = row, dict(id=row["id"], expectedPort=port)
    if not include_candidates:
        return entries

    for candidate in apps.candidates():
        try:
            row = apps.describe(candidate)
        except (OSError, ValueError):
            continue  # An application can disappear while the picker is open.
        key = opaque("app", row["id"])
        target = dict(name=row["name"], newOnly=True)
        if row.get("aumid"):
            target.update(aumid=row["aumid"], folder=candidate["folder"])
        else:
            target["path"] = row["path"]
        if key in entries:
            known, previous = entries[key]
            if known["id"] != row["id"] or ("id" not in previous and previous != target):
                raise ValueError("应用标识不唯一，请在 RouteBar 中选择应用。")
            continue  # Prefer a saved binding over its copy in the picker.
        entries[key] = row, target
    return entries


def list_apps(query="", include_candidates=False, offset=0, limit=30):
    if (not isinstance(query, str) or type(include_candidates) is not bool
            or type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 100):
        raise ValueError("应用查询参数无效。")
    search = query.strip().casefold()
    matches = []
    for key, (row, _) in _inventory(include_candidates).items():
        name = label(row["name"], "应用")
        if re.search(r"[0-9a-f]{16}", name, re.I):
            name = "应用"
        if search in name.casefold():
            matches.append(dict(app_id=key, name=name, port=row.get("port", 0),
                                forced=row["forced"] is True))
    matches.sort(key=lambda item: (not item["port"], item["name"].casefold(), item["app_id"]))
    end = offset + limit
    return dict(apps=matches[offset:end], total=len(matches), offset=offset, limit=limit,
                next_offset=end if end < len(matches) else None)


def resolve(app_id, expected_port):
    """Rebuild the picker under the caller's operation lock before a write."""
    if (not isinstance(app_id, str) or not re.fullmatch(r"app_[0-9a-f]{16}", app_id)
            or type(expected_port) is not int or not 0 <= expected_port <= 65535):
        raise ValueError("请使用应用列表返回的标识和当前端口。")
    entry = _inventory(expected_port == 0).get(app_id)
    if entry is None or entry[0].get("port", 0) != expected_port:
        raise ValueError("应用或原分配已变化，请刷新应用列表。")
    return entry[1]
