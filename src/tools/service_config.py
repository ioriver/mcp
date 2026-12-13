import json
from typing import Any, Callable, Literal

from mcp.server.fastmcp import FastMCP

from ioriver import IoRiverClient
from schema_loader import get_resource_schema
from tools.draft import DRAFT_NOTE


def register_service_config_tools(mcp: FastMCP, get_client: Callable[[], IoRiverClient]) -> None:

    @mcp.tool(
        description=(
            "Get the JSON Schema of a service config resource, with field descriptions. "
            "Call this before creating or updating a domain, origin, origin set, origin probe, WAF custom rule, "
            "WAF rate-limit rule, log destination, edge-compute function or the protocol configuration when unsure "
            "about exact field names, types, enum values or constraints. "
            "For behaviors use get_behavior_schema."
        )
    )
    async def get_service_config_schema(
        resource: Literal[
            "domain", "origin", "origin_set", "origin_probe", "waf_custom_rule", "waf_rate_limit_rule",
            "log_destination", "edge_compute_function", "protocol", "geo_restriction",
        ],
    ) -> str:
        """Args:
            resource: Which resource's schema to return
        """
        return json.dumps(get_resource_schema(resource), separators=(",", ":"))

    @mcp.tool(
        description=(
            "Get the service's geo restriction: {mode: 'allow'|'deny', countries: [ISO country codes]}, or null if "
            "none is configured. Reads the pending draft if one exists (is_draft=true), otherwise the live config."
        )
    )
    async def list_geo_restrictions(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().list_geo_restrictions(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Set the service's geo restriction, replacing any existing one. mode 'deny' blocks traffic from the "
            "listed countries; mode 'allow' allows traffic only from the listed countries. countries is 1-20 "
            "ISO 3166-1 alpha-2 codes (e.g. ['CN', 'RU']); codes are upper-cased and de-duplicated. "
            f"{DRAFT_NOTE}"
        )
    )
    async def set_geo_restriction(service_id: str, mode: Literal["allow", "deny"], countries: list[str]) -> str:
        """Args:
            service_id: The service ID
            mode: 'deny' to block the listed countries, 'allow' to allow only the listed countries
            countries: 1-20 ISO 3166-1 alpha-2 country codes
        """
        data = await get_client().set_geo_restriction(service_id, mode, countries)
        return json.dumps(data, indent=2)

    @mcp.tool(description=f"Remove the service's geo restriction, so traffic is no longer restricted by country. {DRAFT_NOTE}")
    async def remove_geo_restriction(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().remove_geo_restriction(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Get the protocol configuration of a service: HTTP/2, HTTP/3, IPv6, WebSocket and viewer mTLS settings. "
            "Reads the pending draft if one exists (is_draft=true), otherwise the live config."
        )
    )
    async def list_protocol_configs(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().list_protocol_configs(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Change the protocol configuration of a service. Unlike the other update tools this is a PARTIAL "
            "update: only the fields you pass are changed and every other field keeps its current value. "
            "Fields: http2_enabled, http3_enabled, ipv6_enabled, enable_websockets, enable_viewer_mtls (all true/false) "
            "and viewer_mtls_truststore_id (ID of an existing viewer mTLS truststore; required for the service to "
            "deploy when enable_viewer_mtls is true). "
            "Call get_service_config_schema(resource='protocol') for the exact schema. "
            f"{DRAFT_NOTE}"
        )
    )
    async def update_protocol_config(service_id: str, changes: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            changes: Only the protocol fields to change, e.g. {"http3_enabled": true}
        """
        data = await get_client().update_protocol_config(service_id, changes)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "List the URL signing keys of a service (name and public key; encryption keys are never returned). "
            "Reads the pending draft if one exists (is_draft=true), otherwise the live config."
        )
    )
    async def list_url_signing_keys(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().list_url_signing_keys(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Get the full service configuration (behaviors, domains, origins, etc.). "
            "With draft=false returns the live config; with draft=true returns the pending draft "
            "(error if there is no draft)."
        )
    )
    async def get_service_config(service_id: str, draft: bool = False) -> str:
        """Args:
            service_id: The service ID
            draft: Return the pending draft instead of the live config
        """
        client = get_client()
        if draft:
            data = await client.get_draft_service_config(service_id)
            if data is None:
                raise ValueError("Service has no pending draft")
        else:
            data = await client.get_current_service_config(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Check whether the service has a pending (undeployed) draft of its configuration. "
            "If it does, returns the draft version, its auto-generated change description and the top-level "
            "config sections that differ from the live config (e.g. behaviors, origins)."
        )
    )
    async def get_draft_status(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().get_draft_status(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Deploy the service's pending draft, making all of its changes live. "
            "The draft is the whole service config, so this deploys every pending change in it - including "
            "changes not made through this tool (e.g. from the UI). Use get_draft_status first to review. "
            "Waits until the deployment finishes."
        )
    )
    async def deploy_draft(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        await get_client().deploy_draft(service_id)
        return "Draft deployed successfully"

    @mcp.tool(
        description=(
            "Discard the service's pending draft, dropping all of its undeployed changes. "
            "The live configuration is not affected. This cannot be undone."
        )
    )
    async def discard_draft(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        await get_client().discard_draft(service_id)
        return "Draft discarded successfully"

    @mcp.tool(description="List the recent deployed versions of the service configuration (history).")
    async def list_service_config_versions(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        versions = await get_client().list_service_config_versions(service_id)
        summary = [
            {k: v.get(k) for k in ("uuid", "id", "version", "parent_version", "description")}
            for v in versions
        ]
        return json.dumps(summary, indent=2)
