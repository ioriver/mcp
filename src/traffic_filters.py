import math
import time
from typing import Any

from filter_params import build_filter_pairs, is_int

# Filter fields accepted by traffic-reporting-service, grouped by the operators the backend allows for them
TEXT_FIELDS = (
    "host", "path", "query_string", "referer", "client_ip", "user_agent", "x_forwarded_for", "content_encoding",
    "response_content_type",
)
ENUM_FIELDS = (
    "provider", "method", "country", "subdivision", "device_type", "operating_system", "browser", "http_version",
    "protocol", "response_source", "cmcd_object_type", "cmcd_stream_type", "cmcd_streaming_format",
    "cmcd_buffer_starvation", "cmcd_startup",
)
INT_COMPARABLE_FIELDS = ("status_code", "response_bytes")
INT_FIELDS = ("asn",)
CMCD_GROUP_LABELS = {
    "cmcd_buffer_length": ("very_long", "long", "medium", "short", "very_short"),
    "cmcd_measured_throughput": ("very_high", "high", "medium", "low", "very_low"),
    "cmcd_requested_throughput": ("very_high", "high", "medium", "low", "very_low"),
    "cmcd_top_bitrate": ("very_high", "high", "medium", "low", "very_low"),
    "cmcd_encoded_bitrate": ("very_high", "high", "medium", "low", "very_low"),
    "cmcd_deadline": ("excellent", "good", "adequate", "bad", "critical"),
    "cmcd_object_duration": ("more_than_10s", "6s_10s", "4s_6s", "2s_4s", "less_than_2s"),
}
CMCD_COMMON_LABELS = ("missing", "not_reported", "unknown_category")
CMCD_GROUPED_FIELDS = tuple(CMCD_GROUP_LABELS)

FILTER_FIELDS = frozenset(
    TEXT_FIELDS + ENUM_FIELDS + INT_COMPARABLE_FIELDS + INT_FIELDS + CMCD_GROUPED_FIELDS
)

TEXT_OPERATORS = frozenset({"eq", "neq", "in", "!in", "contains", "!contains", "starts", "!starts", "ends", "!ends"})
ENUM_OPERATORS = frozenset({"eq", "neq", "in", "!in"})
INT_OPERATORS = ENUM_OPERATORS
INT_COMPARABLE_OPERATORS = ENUM_OPERATORS | {"gte", "lte"}
ALL_OPERATORS = (
    "eq", "neq", "in", "!in", "contains", "!contains", "starts", "!starts", "ends", "!ends", "gte", "lte",
)
LIST_OPERATORS = ("in", "!in")

# Dimensions that can be ranked by get_traffic_top_values (the backend's group-by list plus provider)
TOP_FIELDS = (
    "provider", "status_code", "host", "path", "query_string", "method", "referer", "client_ip", "asn", "country",
    "subdivision", "user_agent", "device_type", "operating_system", "browser", "http_version", "protocol",
    "x_forwarded_for", "content_encoding", "response_content_type", "response_source", "cmcd_object_type",
    "cmcd_stream_type", "cmcd_streaming_format", "cmcd_buffer_length", "cmcd_measured_throughput",
    "cmcd_requested_throughput", "cmcd_buffer_starvation", "cmcd_startup", "cmcd_top_bitrate",
    "cmcd_encoded_bitrate", "cmcd_deadline", "cmcd_object_duration",
)

MEASURE_TYPES = ("requests", "bytes")
GRANULARITY_MS = {"minute": 60_000, "hour": 3_600_000, "day": 86_400_000}
MAX_OVERTIME_POINTS = 2000
MAX_LOOKBACK_DAYS = 31


def _split(value: str, operator: str) -> list[str]:
    return [v.strip() for v in value.split(",")] if operator in LIST_OPERATORS else [value]


def _check_int_values(field: str, values: list[str]) -> None:
    for item in values:
        # the API uses 'none' for an empty value
        if not is_int(item) and item.lower() != "none":
            raise ValueError(f"Filter '{field}' requires integer values (or 'none'), got '{item}'")


def _check_cmcd_values(field: str, operator: str, values: list[str]) -> None:
    labels = CMCD_GROUP_LABELS[field] + CMCD_COMMON_LABELS
    numeric = [is_int(v) for v in values]
    if any(numeric) and not all(numeric):
        raise ValueError(f"Filter '{field}' cannot mix numbers and group labels in one list")
    for item, is_number in zip(values, numeric):
        if not is_number and item not in labels:
            raise ValueError(f"Filter '{field}' takes a number or one of: {', '.join(labels)}; got '{item}'")
    if not all(numeric) and operator in ("gte", "lte"):
        raise ValueError(f"Filter '{field}' only supports gte/lte with numeric values")


def _check_operator(field: str, operator: str) -> None:
    if operator not in ALL_OPERATORS:
        raise ValueError(f"Unknown filter operator '{operator}'. Valid operators: {', '.join(ALL_OPERATORS)}")
    if field in TEXT_FIELDS:
        allowed = TEXT_OPERATORS
    elif field in ENUM_FIELDS:
        allowed = ENUM_OPERATORS
    elif field in INT_COMPARABLE_FIELDS:
        allowed = INT_COMPARABLE_OPERATORS
    elif field in INT_FIELDS:
        allowed = INT_OPERATORS
    else:  # grouped CMCD field: numbers allow comparisons, labels only set operators
        allowed = INT_COMPARABLE_OPERATORS
    if operator not in allowed:
        raise ValueError(f"Filter '{field}' only supports operators: {', '.join(o for o in ALL_OPERATORS if o in allowed)}")


def _validate_filter(field: str, operator: str, value: str) -> None:
    _check_operator(field, operator)
    values = _split(value, operator)
    if field in INT_COMPARABLE_FIELDS or field in INT_FIELDS:
        _check_int_values(field, values)
    elif field in CMCD_GROUPED_FIELDS:
        _check_cmcd_values(field, operator, values)


def build_traffic_filter_params(filters: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Convert tool filters to the API's `field=operator:value` query parameters."""
    return build_filter_pairs(filters, FILTER_FIELDS, _validate_filter)


def validate_measure_type(measure_type: str) -> str:
    if measure_type not in MEASURE_TYPES:
        raise ValueError(f"measure_type must be one of: {', '.join(MEASURE_TYPES)}")
    return measure_type


def validate_granularity(granularity: str) -> str:
    if granularity not in GRANULARITY_MS:
        raise ValueError(f"granularity must be one of: {', '.join(GRANULARITY_MS)}")
    return granularity


def validate_top_field(top_field: str) -> str:
    if top_field not in TOP_FIELDS:
        raise ValueError(f"Unknown top_field '{top_field}'. Valid fields: {', '.join(TOP_FIELDS)}")
    return top_field


def validate_overtime_points(start: int, end: int | None, granularity: str) -> None:
    """Reject ranges that would exceed the API's 2000-point limit (end defaults to now)."""
    end_ms = end if end is not None else int(time.time() * 1000)
    points = math.ceil((end_ms - start) / GRANULARITY_MS[granularity])
    if points > MAX_OVERTIME_POINTS:
        raise ValueError(
            f"The range would produce {points} data points at {granularity} granularity; "
            f"the maximum is {MAX_OVERTIME_POINTS}. Use a coarser granularity or a shorter range."
        )
