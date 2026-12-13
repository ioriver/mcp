import functools
import json
from pathlib import Path
from typing import Any

SCHEMAS_DIR = Path(__file__).parent / "schemas"
REF_PREFIX = "#/definitions/"

# Each generated schema file holds every definition reachable from its root schemas.
BEHAVIORS_FILE = SCHEMAS_DIR / "behaviors.json"
RESOURCES_FILE = SCHEMAS_DIR / "resources.json"

# Section name -> root definition returned by get_behavior_schema
BEHAVIOR_SECTIONS = {
    "behavior": "Behavior",
    "action": "BehaviorAction",
    "conditions": "BehaviorConditionOr",
    "default_behavior": "DefaultBehavior",
}

# Resource name -> root definition returned by get_service_config_schema
RESOURCE_ROOTS = {
    "domain": "Domain",
    "origin": "Origin",
    "origin_set": "OriginSet",
    "origin_probe": "OriginProbe",
    "waf_custom_rule": "WAFCustomRule",
    "waf_rate_limit_rule": "RateLimitRule",
    "log_destination": "LogDestination",
    "edge_compute_function": "UserCompute",
    "protocol": "ProtocolConfig",
    "geo_restriction": "GeoRestriction",
}


def _find_refs(node: Any, prefix: str, found: set[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref" and isinstance(value, str) and value.startswith(prefix):
                found.add(value.removeprefix(prefix))
            else:
                _find_refs(value, prefix, found)
    elif isinstance(node, list):
        for item in node:
            _find_refs(item, prefix, found)


def collect_closure(definitions: dict[str, Any], roots: list[str], prefix: str) -> set[str]:
    """Return the names of `roots` and every definition reachable from them through $ref."""
    seen: set[str] = set()
    pending = list(roots)
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        if name not in definitions:
            raise KeyError(f"Schema definition '{name}' not found")
        seen.add(name)
        refs: set[str] = set()
        _find_refs(definitions[name], prefix, refs)
        pending.extend(refs)
    return seen


@functools.lru_cache(maxsize=None)
def _load_definitions(schema_file: Path) -> dict[str, Any]:
    with open(schema_file, encoding="utf-8") as f:
        return json.load(f)["definitions"]


def _schema_document(schema_file: Path, root: str) -> dict[str, Any]:
    """Return a self-contained JSON Schema document rooted at `root`."""
    definitions = _load_definitions(schema_file)
    names = collect_closure(definitions, [root], REF_PREFIX)
    return {
        "$ref": f"{REF_PREFIX}{root}",
        "definitions": {name: definitions[name] for name in sorted(names)},
    }


def _lookup(roots: dict[str, str], name: str, label: str) -> str:
    if name not in roots:
        raise ValueError(f"Unknown {label} '{name}'. Valid values: {', '.join(roots)}")
    return roots[name]


def get_behavior_schema(section: str) -> dict[str, Any]:
    return _schema_document(BEHAVIORS_FILE, _lookup(BEHAVIOR_SECTIONS, section, "section"))


def get_resource_schema(resource: str) -> dict[str, Any]:
    return _schema_document(RESOURCES_FILE, _lookup(RESOURCE_ROOTS, resource, "resource"))
