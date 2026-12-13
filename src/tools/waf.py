import json
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP

from ioriver import IoRiverClient
from tools.draft import DRAFT_NOTE

WAF_CONDITION_FORMAT = (
    "condition: {\"or\": [{\"and\": [<cond>, ...]}, ...]} - at least one 'and' group must match, and all conditions "
    "in a group must match. Each <cond> is {field, operator, value}. These are WAF conditions, which differ from "
    "behavior conditions. Fields:\n"
    "  - http.request.path, http.request.uri_raw (string operators)\n"
    "  - http.request.body (string operators); value: string or list\n"
    "  - http.request.header, http.request.cookie, http.request.query_param, http.request.json_param "
    "(string operators plus exists, does_not_exist); also requires field_key (the name); value may be null with exists\n"
    "  - http.request.method (eq, ne, in, not_in); value: list of HTTP methods\n"
    "  - client.ip.address (ip_match, not_ip_match); value: a single IP or CIDR string\n"
    "  - client.ip.asn (eq, ne, in, not_in); value: integer or list\n"
    "  - client.geo.country (eq, ne, in, not_in); value: country code or list\n"
    "  - client.ja3, client.ja4 (eq, ne, in, not_in); value: fingerprint string\n"
    "  - action_token.score (lt, gt, le, ge); value: number 0-1; also requires field_key (action name)\n"
    "  String operators: eq, ne, regex, not_regex, contains, not_contains, begins_with, not_begins_with, ends_with, "
    "not_ends_with, contains_word, not_contains_word, in, not_in."
)

ORDER_NOTE = (
    "Rule ORDER MATTERS: rules are evaluated in list order. By default the new rule is appended; "
    "pass position (0-based index) to insert it elsewhere, and use the list tool to see the current order. "
)

WAF_ENABLED_NOTE = (
    "Rules only take effect when the service's WAF is enabled; the list result shows waf_enabled "
    "(WAF settings themselves are not managed by these tools). "
)

CUSTOM_RULE_FORMAT = (
    "A custom rule is {name, condition, action, ignore_params, enabled, block_custom_response_id}.\n"
    "- name: required, unique among custom rules.\n"
    f"- {WAF_CONDITION_FORMAT}\n"
    "- action: block (default) | log | allow | bypass_managed | ignore | challenge | interactive_challenge.\n"
    "- ignore_params: {ignore_type: json_body_param|indicators|query_param|header|cookie|url_encoded_form_param, value}; "
    "REQUIRED when action is 'ignore' and must be omitted for every other action.\n"
    "- enabled: bool, default true.\n"
    "- block_custom_response_id: optional UUID of an existing custom response of the service "
    "(see get_service_config, custom_responses).\n"
    "Call get_service_config_schema(resource='waf_custom_rule') for the exact schema."
)

RATE_LIMIT_RULE_FORMAT = (
    "A rate-limit rule is {name, condition, num_of_requests, time_window_seconds, block_duration_seconds, action, "
    "enabled, block_custom_response_id}.\n"
    "- name: required, unique among rate-limit rules.\n"
    f"- {WAF_CONDITION_FORMAT}\n"
    "- num_of_requests: matching requests allowed within time_window_seconds (sliding window); "
    "block_duration_seconds: how long the client is blocked after exceeding it. All three are required integers.\n"
    "- action: block (default) | log | challenge | interactive_challenge.\n"
    "- enabled: bool, default true.\n"
    "- block_custom_response_id: optional UUID of an existing custom response of the service.\n"
    "Call get_service_config_schema(resource='waf_rate_limit_rule') for the exact schema."
)


def register_waf_tools(mcp: FastMCP, get_client: Callable[[], IoRiverClient]) -> None:

    @mcp.tool(
        description=(
            "List the WAF custom rules of a service in evaluation order, plus waf_enabled. "
            "Reads the pending draft if one exists (is_draft=true), otherwise the live config."
        )
    )
    async def list_waf_custom_rules(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().list_waf_custom_rules(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(description="Get a WAF custom rule by UUID. Reads the pending draft if one exists, otherwise the live config.")
    async def get_waf_custom_rule(service_id: str, rule_id: str) -> str:
        """Args:
            service_id: The service ID
            rule_id: The custom rule UUID
        """
        data = await get_client().get_waf_custom_rule(service_id, rule_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            f"Create a WAF custom rule. Returns the new rule with its UUID. {ORDER_NOTE}{WAF_ENABLED_NOTE}"
            f"{DRAFT_NOTE}\n{CUSTOM_RULE_FORMAT}"
        )
    )
    async def create_waf_custom_rule(service_id: str, rule: dict[str, Any], position: int | None = None) -> str:
        """Args:
            service_id: The service ID
            rule: Custom rule object; name and condition are required
            position: Optional 0-based index in the ordered rule list; appended at the end when omitted
        """
        data = await get_client().create_waf_custom_rule(service_id, rule, position)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Update a WAF custom rule. Replaces the entire rule while keeping its UUID and position. "
            f"Fetch it with get_waf_custom_rule first, modify it, then submit. {DRAFT_NOTE}\n{CUSTOM_RULE_FORMAT}"
        )
    )
    async def update_waf_custom_rule(service_id: str, rule_id: str, rule: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            rule_id: The UUID of the custom rule to update
            rule: Full custom rule object
        """
        data = await get_client().update_waf_custom_rule(service_id, rule_id, rule)
        return json.dumps(data, indent=2)

    @mcp.tool(description=f"Delete a WAF custom rule. {DRAFT_NOTE}")
    async def delete_waf_custom_rule(service_id: str, rule_id: str) -> str:
        """Args:
            service_id: The service ID
            rule_id: The UUID of the custom rule to delete
        """
        data = await get_client().delete_waf_custom_rule(service_id, rule_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "List the WAF rate-limit rules of a service in evaluation order, plus waf_enabled. "
            "Reads the pending draft if one exists (is_draft=true), otherwise the live config."
        )
    )
    async def list_waf_rate_limit_rules(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().list_waf_rate_limit_rules(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(description="Get a WAF rate-limit rule by UUID. Reads the pending draft if one exists, otherwise the live config.")
    async def get_waf_rate_limit_rule(service_id: str, rule_id: str) -> str:
        """Args:
            service_id: The service ID
            rule_id: The rate-limit rule UUID
        """
        data = await get_client().get_waf_rate_limit_rule(service_id, rule_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            f"Create a WAF rate-limit rule. Returns the new rule with its UUID. {ORDER_NOTE}{WAF_ENABLED_NOTE}"
            f"{DRAFT_NOTE}\n{RATE_LIMIT_RULE_FORMAT}"
        )
    )
    async def create_waf_rate_limit_rule(service_id: str, rule: dict[str, Any], position: int | None = None) -> str:
        """Args:
            service_id: The service ID
            rule: Rate-limit rule object; name, condition, num_of_requests, time_window_seconds and block_duration_seconds are required
            position: Optional 0-based index in the ordered rule list; appended at the end when omitted
        """
        data = await get_client().create_waf_rate_limit_rule(service_id, rule, position)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Update a WAF rate-limit rule. Replaces the entire rule while keeping its UUID and position. "
            f"Fetch it with get_waf_rate_limit_rule first, modify it, then submit. {DRAFT_NOTE}\n{RATE_LIMIT_RULE_FORMAT}"
        )
    )
    async def update_waf_rate_limit_rule(service_id: str, rule_id: str, rule: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            rule_id: The UUID of the rate-limit rule to update
            rule: Full rate-limit rule object
        """
        data = await get_client().update_waf_rate_limit_rule(service_id, rule_id, rule)
        return json.dumps(data, indent=2)

    @mcp.tool(description=f"Delete a WAF rate-limit rule. {DRAFT_NOTE}")
    async def delete_waf_rate_limit_rule(service_id: str, rule_id: str) -> str:
        """Args:
            service_id: The service ID
            rule_id: The UUID of the rate-limit rule to delete
        """
        data = await get_client().delete_waf_rate_limit_rule(service_id, rule_id)
        return json.dumps(data, indent=2)
