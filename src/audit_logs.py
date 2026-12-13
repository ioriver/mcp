import json
from typing import Any

MAX_CHANGES_PER_ENTRY = 50
MAX_VALUE_CHARS = 300

_MISSING = object()


def shorten(value: Any) -> Any:
    """Return `value`, or a short string describing it when its JSON form is too long."""
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    if len(text) <= MAX_VALUE_CHARS:
        return value
    return f"{text[:MAX_VALUE_CHARS]}... (truncated, {len(text)} chars)"


def parse_json(text: str | None) -> tuple[Any, bool]:
    """Parse an audit before/after string. Returns (value, ok); an empty string is (None, True)."""
    if text is None or text == "":
        return None, True
    try:
        return json.loads(text), True
    except ValueError:
        return text, False


def derive_action(before: Any, after: Any) -> str:
    if before is None and after is None:
        return "event"
    if before is None:
        return "created"
    if after is None:
        return "deleted"
    return "updated"


def _join(path: str, key: str) -> str:
    return f"{path}.{key}" if path else key


def _uuid_label(item: dict) -> str:
    return str(item.get("name") or item.get("domain") or item.get("uuid"))


def _is_uuid_list(items: Any) -> bool:
    return isinstance(items, list) and bool(items) and all(isinstance(i, dict) and "uuid" in i for i in items)


def _change(path: str, kind: str, before: Any = None, after: Any = None) -> dict:
    change: dict[str, Any] = {"path": path, "change": kind}
    if kind != "added":
        change["before"] = shorten(before)
    if kind != "removed":
        change["after"] = shorten(after)
    return change


def _diff_uuid_lists(path: str, before: list[dict], after: list[dict]) -> list[dict]:
    before_by_id = {str(i["uuid"]): i for i in before}
    after_by_id = {str(i["uuid"]): i for i in after}
    changes: list[dict] = []
    for item_id, item in after_by_id.items():
        item_path = f"{path}[{_uuid_label(item)}]"
        if item_id not in before_by_id:
            changes.append(_change(item_path, "added", after=item))
        else:
            changes.extend(diff_values(item_path, before_by_id[item_id], item))
    for item_id, item in before_by_id.items():
        if item_id not in after_by_id:
            changes.append(_change(f"{path}[{_uuid_label(item)}]", "removed", before=item))
    if [str(i["uuid"]) for i in before if str(i["uuid"]) in after_by_id] != \
            [str(i["uuid"]) for i in after if str(i["uuid"]) in before_by_id]:
        changes.append(_change(f"{path} (order)", "changed"))
    return changes


def diff_values(path: str, before: Any, after: Any) -> list[dict]:
    """Return a flat list of field-level changes between two JSON values."""
    if isinstance(before, dict) and isinstance(after, dict):
        changes: list[dict] = []
        for key in sorted(before.keys() | after.keys()):
            child = _join(path, key)
            old, new = before.get(key, _MISSING), after.get(key, _MISSING)
            if old is _MISSING:
                changes.append(_change(child, "added", after=new))
            elif new is _MISSING:
                changes.append(_change(child, "removed", before=old))
            else:
                changes.extend(diff_values(child, old, new))
        return changes
    if _is_uuid_list(before) and _is_uuid_list(after):
        return _diff_uuid_lists(path, before, after)
    if before != after:
        return [_change(path, "changed", before, after)]
    return []


def summarize_entry(entry: dict, include_raw: bool = False) -> dict:
    """Turn a raw audit log entry into a compact one with the derived action and a field-level diff."""
    before, before_ok = parse_json(entry.get("before"))
    after, after_ok = parse_json(entry.get("after"))
    summary: dict[str, Any] = {
        "id": entry.get("id"),
        "time": entry.get("created"),
        "type": entry.get("type"),
        "scope": entry.get("scope"),
        "actor": entry.get("name"),
        "action": derive_action(before, after),
    }
    if before_ok and after_ok:
        # a create or delete is diffed against an empty object so the added/removed fields are listed
        base = {} if before is None and isinstance(after, dict) else before
        target = {} if after is None and isinstance(before, dict) else after
        changes = diff_values("", base, target) if base is not None or target is not None else []
        summary["total_changes"] = len(changes)
        summary["changes"] = changes[:MAX_CHANGES_PER_ENTRY]
        if len(changes) > MAX_CHANGES_PER_ENTRY:
            summary["truncated"] = True
    else:
        summary["changes"] = []
        summary["unparsed"] = {"before": shorten(entry.get("before")), "after": shorten(entry.get("after"))}
    if include_raw:
        summary["before"] = before
        summary["after"] = after
    return summary
