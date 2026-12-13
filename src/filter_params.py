from typing import Any, Callable


def is_int(value: str) -> bool:
    try:
        int(value)
    except ValueError:
        return False
    return True


def build_filter_pairs(
    filters: list[dict[str, Any]],
    valid_fields: frozenset[str],
    validate: Callable[[str, str, str], None],
) -> list[tuple[str, str]]:
    """Convert tool filters to `field=operator:value` query pairs, validating each with `validate`.

    Fields may repeat (e.g. status_code gte and lte for a range), so a list of pairs is returned.
    `validate(field, operator, value)` raises ValueError for a filter the API would reject.
    """
    params: list[tuple[str, str]] = []
    for item in filters:
        if "field" not in item or "value" not in item:
            raise ValueError("Each filter requires 'field' and 'value'")
        field = item["field"]
        operator = item.get("operator", "eq")
        if field not in valid_fields:
            raise ValueError(f"Unknown filter field '{field}'. Valid fields: {', '.join(sorted(valid_fields))}")
        value = item["value"]
        value = ",".join(str(v) for v in value) if isinstance(value, list) else str(value)
        validate(field, operator, value)
        params.append((field, f"{operator}:{value}"))
    return params
