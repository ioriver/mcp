from dataclasses import dataclass
from typing import Any, Callable

ORIGIN_TYPES = ("custom_origin", "s3_origin", "msl_origin")


@dataclass(frozen=True)
class Resource:
    """A UUID-keyed list inside the service config (domains, origins, waf.custom, ...)."""
    path: tuple[str, ...]
    kind: str
    list_name: str | None = None
    required: tuple[str, ...] = ()
    validate: Callable[[dict], None] | None = None
    unique_field: str | None = None
    unique_ignore_case: bool = True
    referrers: Callable[[dict, str], list[str]] | None = None
    list_extras: Callable[[dict], dict] | None = None

    @property
    def name(self) -> str:
        """Key under which the list is returned to the caller."""
        return self.list_name or self.path[-1]

    def check(self, data: dict) -> None:
        missing = [field for field in self.required if data.get(field) is None]
        if missing:
            raise ValueError(f"{self.kind} is missing required fields: {', '.join(missing)}")
        if self.validate:
            self.validate(data)

    def ensure_unique(self, others: list[dict], data: dict) -> None:
        if not self.unique_field:
            return

        def normalise(value: Any) -> str:
            return str(value).lower() if self.unique_ignore_case else str(value)

        value = normalise(data[self.unique_field])
        if any(normalise(item.get(self.unique_field, "")) == value for item in others):
            raise ValueError(f"A {self.kind} with {self.unique_field} '{data[self.unique_field]}' already exists")


def get_items(config: dict, resource: Resource) -> list[dict]:
    """Return the resource list of the config (empty if the list or a parent section is missing)."""
    node = config
    for part in resource.path[:-1]:
        node = node.get(part) or {}
    return node.get(resource.path[-1]) or []


def ensure_items(config: dict, resource: Resource) -> list[dict]:
    """Return the resource list of the config, creating it (and parent sections) if missing or null."""
    node = config
    for part in resource.path[:-1]:
        if node.get(part) is None:
            node[part] = {}
        node = node[part]
    if node.get(resource.path[-1]) is None:
        node[resource.path[-1]] = []
    return node[resource.path[-1]]


def insert_item(items: list[dict], item: dict, position: int | None) -> None:
    """Append `item`, or insert it at the 0-based `position` when given."""
    if position is None:
        items.append(item)
    elif 0 <= position <= len(items):
        items.insert(position, item)
    else:
        raise ValueError(f"position must be between 0 and {len(items)}")


def find_index(items: list[dict], item_id: str, kind: str) -> int:
    for index, item in enumerate(items):
        if str(item.get("uuid")) == str(item_id):
            return index
    raise ValueError(f"{kind} {item_id} not found")


def _validate_origin(data: dict) -> None:
    configured = [key for key in ORIGIN_TYPES if data.get(key)]
    if len(configured) != 1:
        raise ValueError(f"An origin requires exactly one of: {', '.join(ORIGIN_TYPES)}")


def _mapping_referrers(config: dict, target_type: str, target_id: str) -> list[str]:
    return [
        f"domain '{domain.get('domain')}' mapping"
        for domain in config.get("domains") or []
        for mapping in domain.get("mappings") or []
        if mapping.get("target_type") == target_type and str(mapping.get("target_id")) == target_id
    ]


def _behavior_referrers(config: dict, target_type: str, target_id: str) -> list[str]:
    behaviors = config.get("behaviors") or {}
    named = [("the default behavior", behaviors.get("default"))]
    named += [(f"behavior '{b.get('name')}'", b) for b in behaviors.get("all_match") or []]
    referrers = []
    for label, behavior in named:
        override = ((behavior or {}).get("action") or {}).get("override_origin") or {}
        if override.get("type") == target_type and str(override.get("target_id")) == target_id:
            referrers.append(label)
    return referrers


def _origin_referrers(config: dict, origin_id: str) -> list[str]:
    in_sets = [
        f"origin set '{origin_set.get('name')}'"
        for origin_set in config.get("origin_sets") or []
        if origin_id in [str(i) for i in origin_set.get("origin_ids") or []]
    ]
    return (
        _mapping_referrers(config, "origin", origin_id)
        + in_sets
        + _behavior_referrers(config, "origin", origin_id)
    )


def _origin_set_referrers(config: dict, set_id: str) -> list[str]:
    return _mapping_referrers(config, "origin_set", set_id) + _behavior_referrers(config, "origin_set", set_id)


def _probe_referrers(config: dict, probe_id: str) -> list[str]:
    return [
        f"origin set '{origin_set.get('name')}'"
        for origin_set in config.get("origin_sets") or []
        if str(origin_set.get("probe_id")) == probe_id
    ]


def _validate_custom_rule(data: dict) -> None:
    has_ignore_params = data.get("ignore_params") is not None
    if data.get("action", "block") == "ignore" and not has_ignore_params:
        raise ValueError("ignore_params must be set when action is ignore")
    if data.get("action", "block") != "ignore" and has_ignore_params:
        raise ValueError("ignore_params must be empty unless action is ignore")


def _waf_enabled(config: dict) -> dict:
    return {"waf_enabled": bool((config.get("waf") or {}).get("enabled"))}


def _log_destination_referrers(config: dict, destination_id: str) -> list[str]:
    behaviors = config.get("behaviors") or {}
    named = [("the default behavior", behaviors.get("default"))]
    named += [(f"behavior '{b.get('name')}'", b) for b in behaviors.get("all_match") or []]
    referrers = [
        f"{label} (logs_streaming)"
        for label, behavior in named
        if str((((behavior or {}).get("action") or {}).get("logs_streaming") or {}).get("destination")) == destination_id
    ]
    shipping = (config.get("waf") or {}).get("logs_shipping") or {}
    if str(shipping.get("destination")) == destination_id:
        referrers.append("the WAF security log shipping")
    return referrers


GEO_MODES = ("allow", "deny")
MAX_GEO_COUNTRIES = 20


def validate_geo_restriction(mode: str, countries: list[str]) -> list[str]:
    """Validate a geo restriction and return the normalised (upper-case, de-duplicated) country codes."""
    if mode not in GEO_MODES:
        raise ValueError(f"mode must be one of: {', '.join(GEO_MODES)}")
    codes = list(dict.fromkeys(str(c).strip().upper() for c in countries or []))
    if not codes:
        raise ValueError("countries must contain at least one country code")
    bad = [c for c in codes if len(c) != 2 or not c.isalpha()]
    if bad:
        raise ValueError(f"countries must be ISO 3166-1 alpha-2 codes (e.g. US), got: {', '.join(bad)}")
    if len(codes) > MAX_GEO_COUNTRIES:
        raise ValueError(f"countries can contain at most {MAX_GEO_COUNTRIES} codes, got {len(codes)}")
    return codes


PROTOCOL_FIELDS = (
    "http2_enabled", "http3_enabled", "ipv6_enabled", "enable_websockets",
    "enable_viewer_mtls", "viewer_mtls_truststore_id",
)
PROTOCOL_BOOL_FIELDS = ("http2_enabled", "http3_enabled", "ipv6_enabled", "enable_websockets", "enable_viewer_mtls")


def validate_protocol_changes(changes: dict) -> dict:
    """Return only the protocol fields that were given, rejecting unknown fields and non-boolean flags."""
    unknown = sorted(set(changes) - set(PROTOCOL_FIELDS))
    if unknown:
        raise ValueError(f"Unknown protocol fields: {', '.join(unknown)}. Valid fields: {', '.join(PROTOCOL_FIELDS)}")
    for field in PROTOCOL_BOOL_FIELDS:
        if field in changes and changes[field] is not None and not isinstance(changes[field], bool):
            raise ValueError(f"{field} must be true or false")
    if not changes:
        raise ValueError("Provide at least one protocol field to change")
    return changes


DOMAIN = Resource(path=("domains",), kind="domain", required=("domain",), unique_field="domain")
ORIGIN = Resource(path=("origins",), kind="origin", validate=_validate_origin, referrers=_origin_referrers)
ORIGIN_SET = Resource(
    path=("origin_sets",), kind="origin_set", required=("name",), referrers=_origin_set_referrers)
ORIGIN_PROBE = Resource(
    path=("origin_probes",), kind="origin_probe", required=("name", "path"), referrers=_probe_referrers)
LOG_DESTINATION = Resource(
    path=("log_destinations",), kind="log_destination", required=("name", "type"),
    unique_field="name", unique_ignore_case=False, referrers=_log_destination_referrers)
USER_COMPUTE = Resource(
    path=("compute", "user_compute"), kind="edge_compute_function", list_name="user_compute", required=("name",))
WAF_CUSTOM_RULE = Resource(
    path=("waf", "custom"), kind="waf_custom_rule", list_name="waf_custom_rules",
    required=("name", "condition"), validate=_validate_custom_rule,
    unique_field="name", unique_ignore_case=False, list_extras=_waf_enabled)
WAF_RATE_LIMIT_RULE = Resource(
    path=("waf", "rate_limit"), kind="waf_rate_limit_rule", list_name="waf_rate_limit_rules",
    required=("name", "condition", "num_of_requests", "time_window_seconds", "block_duration_seconds"),
    unique_field="name", unique_ignore_case=False, list_extras=_waf_enabled)


def describe_referrers(resource: Resource, item_id: str, referrers: list[str]) -> str:
    return f"Cannot delete {resource.kind} {item_id}: it is used by {'; '.join(referrers)}. Remove those references first."


def find_created(saved_items: list[dict[str, Any]], existing_ids: set[str]) -> dict:
    created = [item for item in saved_items if str(item.get("uuid")) not in existing_ids]
    if len(created) != 1:
        raise RuntimeError("Draft was saved but the created item could not be identified; list items to find it")
    return created[0]
