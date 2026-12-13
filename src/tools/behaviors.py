import json
from typing import Any, Callable, Literal

from mcp.server.fastmcp import FastMCP

from schema_loader import get_behavior_schema as load_behavior_schema
from ioriver import IoRiverClient
from tools.draft import DRAFT_NOTE

BEHAVIOR_FORMAT = (
    "A behavior is {name, condition, action}.\n"
    "- name: unique within the service, cannot be 'default'.\n"
    "- condition: {\"or\": [{\"and\": [<cond>, ...]}, ...]} - at least one 'and' group must match, "
    "and all conditions in a group must match. Each <cond> is {field, operator, value} where field is one of:\n"
    "  - http.request.path (eq, ne, match, not_match, regex, not_regex, matches_one_of, does_not_match_any_of, in, not_in); value: string or list\n"
    "  - http.request.domain (same operators as path); value: string or list\n"
    "  - http.request.method (eq, ne, in, not_in); value: HTTP method or list\n"
    "  - http.request.header / http.response.header (eq, ne, match, not_match, regex, not_regex, "
    "matches_one_of, does_not_match_any_of, in, not_in, exists, does_not_exist); also requires field_key (header name)\n"
    "  - http.request.query_param (same operators as header); also requires field_key (param name)\n"
    "  - http.response.status_code (eq, ne, lt, gt, le, ge, in, not_in); value: integer or list\n"
    "  - client.ip (eq, ne, in, not_in); value: IP/CIDR or list\n"
    "  - client.geo.country (eq, ne, in, not_in); value: country code or list\n"
    "  - client.device.is_mobile (eq); value: bool\n"
    "- action: object whose fields are all optional; set only what you need. Common fields:\n"
    "  - cache_ttl (int seconds), browser_cache_ttl (int), stale_ttl (int)\n"
    "  - cache_behavior: {bypass_cache: bool, cached_methods: [GET, HEAD, ...]} "
    "(cached_methods required when bypass_cache=false, must be absent when true)\n"
    "  - cache_key: {headers: [], cookies: [], query_params: [], query_params_mode, country: bool, device_type: bool}\n"
    "  - add_cache_tag: [tag, ...]\n"
    "  - status_code_cache: [{code: '4xx'|'404'|..., ttl: int, bypass_cache: bool}]\n"
    "  - status_code_browser_cache: [{code, ttl}]\n"
    "  - request_headers / response_headers: [{name, values: [..], override: bool, delete: bool}]\n"
    "  - host_header_override (string) or host_header_use_origin (bool)\n"
    "  - override_origin: {type: 'origin'|'origin_set', target_id: <uuid>}\n"
    "  - redirect: {destination, source}\n"
    "  - url_rewrites: [{source, destination}]\n"
    "  - remove_query_strings: [param, ...]\n"
    "  - viewer_protocol: http_and_https | https_only | redirect_http_to_https\n"
    "  - allowed_methods: [..], compression: bool, enable_websockets: bool, origin_cache_control: bool, "
    "follow_redirects: bool, request_collapsing: bool, large_files_optimization, true_client_ip, url_signing: bool\n"
    "  - cors: CORS configuration object; generate_preflight: preflight response configuration\n"
    "  - logs_streaming: {destination: <log destination uuid>, enabled: bool, sampling_percentage: number}\n"
    "  - deny_access: bool, deny_access_by_ip, allow_access_only_from_ip: [ip/cidr, ...], deny_access_by_time\n"
    "  - status_code_custom_response: [{...}] mapping status codes to custom responses\n"
    "  The full list is defined by the BehaviorAction schema; call get_behavior_schema for exact field names, types and constraints."
)


def register_behavior_tools(mcp: FastMCP, get_client: Callable[[], IoRiverClient]) -> None:

    @mcp.tool(
        description=(
            "Get the JSON Schema that defines a valid behavior, with field descriptions. "
            "Call this before create_behavior or update_behavior when unsure about exact field names, types, "
            "enum values or constraints. Sections: 'behavior' (a full conditional behavior: name, condition, action), "
            "'action' (all action fields), 'conditions' (condition structure and every condition type/operator), "
            "'default_behavior' (the default behavior and its action). "
            "Large: 'action' and 'behavior' are ~25-35 KB, so request only the section you need."
        )
    )
    async def get_behavior_schema(
        section: Literal["behavior", "action", "conditions", "default_behavior"] = "behavior",
    ) -> str:
        """Args:
            section: Which part of the schema to return
        """
        return json.dumps(load_behavior_schema(section), separators=(",", ":"))

    @mcp.tool(
        description=(
            "List the behaviors (cache/routing rules) of a service: the default behavior and the ordered "
            "list of conditional behaviors (all_match, evaluated in order). "
            "If the service has a pending draft, the draft is returned (is_draft=true), otherwise the live config."
        )
    )
    async def list_behaviors(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().list_behaviors(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Get a specific behavior by UUID (a conditional behavior or the default behavior). "
            "Reads from the pending draft if one exists, otherwise from the live config."
        )
    )
    async def get_behavior(service_id: str, behavior_id: str) -> str:
        """Args:
            service_id: The service ID
            behavior_id: The behavior UUID
        """
        data = await get_client().get_behavior(service_id, behavior_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Create a new conditional behavior for a service. "
            f"{DRAFT_NOTE}\n"
            "Behaviors are evaluated in order, so position matters; by default the new behavior is appended.\n"
            f"{BEHAVIOR_FORMAT}"
        )
    )
    async def create_behavior(service_id: str, behavior: dict[str, Any], position: int | None = None) -> str:
        """Args:
            service_id: The service ID
            behavior: Behavior object with required fields name, condition and action
            position: Optional 0-based index in the ordered behavior list; appended at the end when omitted
        """
        data = await get_client().create_behavior(service_id, behavior, position)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Update an existing behavior. Replaces the entire behavior (name, condition and action) while keeping "
            "its UUID and position. Fetch the current behavior with get_behavior first, modify it, then submit. "
            "For the default behavior (it has no name or condition) pass only {action: {...}}. "
            f"{DRAFT_NOTE}\n"
            f"{BEHAVIOR_FORMAT}"
        )
    )
    async def update_behavior(service_id: str, behavior_id: str, behavior: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            behavior_id: The UUID of the behavior to update
            behavior: Full behavior object (name, condition, action), or {action} for the default behavior
        """
        data = await get_client().update_behavior(service_id, behavior_id, behavior)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Delete a conditional behavior from a service. The default behavior cannot be deleted. "
            f"{DRAFT_NOTE}"
        )
    )
    async def delete_behavior(service_id: str, behavior_id: str) -> str:
        """Args:
            service_id: The service ID
            behavior_id: The UUID of the behavior to delete
        """
        data = await get_client().delete_behavior(service_id, behavior_id)
        return json.dumps(data, indent=2)
