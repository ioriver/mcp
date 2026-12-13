import uuid
from typing import Any

from filter_params import build_filter_pairs, is_int

# Filter fields accepted by the events-reporting WAF analytics API, grouped for the tool descriptions
FILTER_FIELD_GROUPS = {
    "request": [
        "host", "path", "query_string", "method", "referer", "user_agent", "request_id", "status_code",
        "http_version", "tls_version",
    ],
    "client": [
        "client_ip", "asn", "country", "subdivision", "device_type", "operating_system", "browser", "ja3", "ja4",
    ],
    "mitigation": ["action", "mitigation_source", "managed_action", "custom_action", "rate_limit_action"],
    "rules": ["custom_rule_id", "custom_rules", "rate_limit_rule_id", "rate_limit_rules"],
    "waf_match": [
        "aggregated_severity", "waf_matched_parameter", "waf_matched_sample", "waf_cp_raw_event_confidence",
        "waf_cp_raw_matched_location", "waf_cp_raw_incident_type", "waf_cp_raw_matched_indicators",
    ],
    "bot": ["bot_classification", "bot_name", "bot_category"],
    "tuning": [
        "tuning_suggestion_path", "tuning_suggestion_body", "tuning_suggestion_ip",
        "tuning_suggestion_param_name", "tuning_suggestion_param_value", "tuning_suggestion_severity",
    ],
}
FILTER_FIELDS = frozenset(field for fields in FILTER_FIELD_GROUPS.values() for field in fields)

OPERATORS = (
    "eq", "neq", "in", "!in", "contains", "!contains", "starts", "!starts", "ends", "!ends", "gte", "lte",
)
LIST_OPERATORS = ("in", "!in")

ARRAY_FIELDS = frozenset({"custom_rules", "rate_limit_rules"})
ARRAY_OPERATORS = frozenset({"eq", "neq", "in", "!in"})
TUNING_EQ_ONLY = frozenset(f for f in FILTER_FIELD_GROUPS["tuning"] if f != "tuning_suggestion_severity")
TUNING_SEVERITY_OPERATORS = frozenset({"eq", "neq", "in", "!in"})

UUID_FIELDS = frozenset({"request_id", "custom_rule_id", "custom_rules", "rate_limit_rule_id", "rate_limit_rules"})
INT_FIELDS = frozenset({"asn", "status_code"})


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


def _check_value(field: str, operator: str, value: str) -> None:
    if field not in UUID_FIELDS and field not in INT_FIELDS:
        return
    values = [v.strip() for v in value.split(",")] if operator in LIST_OPERATORS else [value]
    for item in values:
        if field in UUID_FIELDS and not _is_uuid(item):
            raise ValueError(f"Filter '{field}' requires UUID values, got '{item}'")
        # the API accepts 'none' for status_code (requests without a status code)
        if field in INT_FIELDS and not is_int(item) and not (field == "status_code" and item.lower() == "none"):
            raise ValueError(f"Filter '{field}' requires integer values, got '{item}'")


def _check_operator(field: str, operator: str) -> None:
    if operator not in OPERATORS:
        raise ValueError(f"Unknown filter operator '{operator}'. Valid operators: {', '.join(OPERATORS)}")
    if field in ARRAY_FIELDS and operator not in ARRAY_OPERATORS:
        raise ValueError(f"Filter '{field}' only supports operators: {', '.join(sorted(ARRAY_OPERATORS))}")
    if field in TUNING_EQ_ONLY and operator != "eq":
        raise ValueError(f"Filter '{field}' only supports the eq operator")
    if field == "tuning_suggestion_severity" and operator not in TUNING_SEVERITY_OPERATORS:
        raise ValueError(
            f"Filter '{field}' only supports operators: {', '.join(sorted(TUNING_SEVERITY_OPERATORS))}"
        )


def _validate_filter(field: str, operator: str, value: str) -> None:
    _check_operator(field, operator)
    _check_value(field, operator, value)


def build_filter_params(filters: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Convert tool filters to the API's `field=operator:value` query parameters."""
    return build_filter_pairs(filters, FILTER_FIELDS, _validate_filter)
