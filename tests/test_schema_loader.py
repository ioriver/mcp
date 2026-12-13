import pytest

from schema_loader import (
    BEHAVIOR_SECTIONS,
    REF_PREFIX,
    RESOURCE_ROOTS,
    collect_closure,
    get_behavior_schema,
    get_resource_schema,
)


@pytest.mark.parametrize("section", list(BEHAVIOR_SECTIONS))
def test_behavior_section_is_self_contained(section):
    schema = get_behavior_schema(section)
    root = schema["$ref"].removeprefix(REF_PREFIX)
    assert root == BEHAVIOR_SECTIONS[section]
    # Every $ref reachable from the root must be defined in the returned document.
    assert collect_closure(schema["definitions"], [root], REF_PREFIX) == set(schema["definitions"])


def test_behavior_section_describes_name_condition_action():
    schema = get_behavior_schema("behavior")
    behavior = schema["definitions"]["Behavior"]
    assert {"name", "condition", "action"} <= set(behavior["properties"])
    assert "cache_ttl" in schema["definitions"]["BehaviorAction"]["properties"]


def test_unknown_behavior_section_rejected():
    with pytest.raises(ValueError, match="Unknown section"):
        get_behavior_schema("nope")


@pytest.mark.parametrize("resource", list(RESOURCE_ROOTS))
def test_resource_schema_is_self_contained(resource):
    schema = get_resource_schema(resource)
    root = schema["$ref"].removeprefix(REF_PREFIX)
    assert root == RESOURCE_ROOTS[resource]
    assert collect_closure(schema["definitions"], [root], REF_PREFIX) == set(schema["definitions"])


def test_resource_schemas_describe_key_fields():
    assert {"domain", "mappings"} <= set(get_resource_schema("domain")["definitions"]["Domain"]["properties"])
    assert {"custom_origin", "s3_origin", "msl_origin"} <= set(
        get_resource_schema("origin")["definitions"]["Origin"]["properties"]
    )
    assert "origin_ids" in get_resource_schema("origin_set")["definitions"]["OriginSet"]["properties"]
    assert "interval_seconds" in get_resource_schema("origin_probe")["definitions"]["OriginProbe"]["properties"]
    custom_rule = get_resource_schema("waf_custom_rule")["definitions"]["WAFCustomRule"]["properties"]
    assert {"name", "condition", "action", "ignore_params"} <= set(custom_rule)
    rate_limit = get_resource_schema("waf_rate_limit_rule")["definitions"]["RateLimitRule"]["properties"]
    assert {"num_of_requests", "time_window_seconds", "block_duration_seconds"} <= set(rate_limit)
    assert "NEW_RELIC" in get_resource_schema("log_destination")["definitions"]["LogDestinationType"]["enum"]
    assert {"name", "routes", "viewer_request"} <= set(
        get_resource_schema("edge_compute_function")["definitions"]["UserCompute"]["properties"])
    assert {"http3_enabled", "enable_viewer_mtls"} <= set(
        get_resource_schema("protocol")["definitions"]["ProtocolConfig"]["properties"])
    assert {"mode", "countries"} <= set(
        get_resource_schema("geo_restriction")["definitions"]["GeoRestriction"]["properties"])


def test_unknown_resource_rejected():
    with pytest.raises(ValueError, match="Unknown resource"):
        get_resource_schema("nope")
