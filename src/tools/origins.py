import json
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP

from ioriver import IoRiverClient
from tools.draft import DRAFT_NOTE, REFERENCE_NOTE

ORIGIN_FORMAT = (
    "An origin has no name; it is identified by its UUID. It must define exactly ONE of:\n"
    "- custom_origin: {host (required), protocol: 'HTTP'|'HTTPS'|'HTTP & HTTPS', custom_http_port, custom_https_port, "
    "enable_mtls, mtls_certificate_id}\n"
    "- s3_origin: {host (required), s3_bucket_name, s3_aws_region, is_private, is_static_website, s3_aws_key, s3_aws_secret}\n"
    "- msl_origin: {host (required), version: 4|5, msl_data/msl_secret (v4) or secret_key/nonce (v5)}\n"
    "Optional common fields: path (default '/'), verify_ssl (default true), timeout_ms (0-600000), sni_hostname, "
    "shield {location: {country, subdivision}, providers: []}, disabled (only origins that belong to an origin set can be disabled).\n"
    "Secrets (s3_aws_key + s3_aws_secret, msl_data + msl_secret, or secret_key + nonce) are never returned when reading an origin. "
    "They are required when creating a private S3 or MSL origin, and each pair must be sent together. "
    "On update, omit them to keep the stored values; send them only to replace them.\n"
    "Call get_service_config_schema(resource='origin') for the exact schema."
)

ORIGIN_SET_FORMAT = (
    "An origin set groups origins for failover: {name (required), type: 'failover', origin_ids, probe_id, "
    "failover_on_probe_error, failover_on_traffic_errors, failover_config}.\n"
    "- origin_ids: ORDERED list of existing origin UUIDs; failover goes to the next origin in the list.\n"
    "- probe_id: optional UUID of an existing origin probe (see list_origin_probes) used to check origin health.\n"
    "- failover_config: {failover_response_codes: [status codes that trigger failover]}.\n"
    "Call get_service_config_schema(resource='origin_set') for the exact schema."
)

ORIGIN_PROBE_FORMAT = (
    "An origin probe is a health check used by origin sets: {name (required), path (required), method, interval_seconds, "
    "timeout_ms, expected_status_codes, host_header_override, num_failures_to_failover, num_successes_to_recover}. "
    "timeout_ms must be lower than interval_seconds * 1000.\n"
    "Call get_service_config_schema(resource='origin_probe') for the exact schema."
)

DELETE_NOTE = "Refused with an error naming the referencing items if it is still in use."


def register_origin_tools(mcp: FastMCP, get_client: Callable[[], IoRiverClient]) -> None:

    @mcp.tool(
        description=(
            "List the origins (backend servers) of a service. "
            "If the service has a pending draft, the draft is returned (is_draft=true), otherwise the live config."
        )
    )
    async def list_origins(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().list_origins(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(description="Get a specific origin by UUID. Reads from the pending draft if one exists, otherwise from the live config.")
    async def get_origin(service_id: str, origin_id: str) -> str:
        """Args:
            service_id: The service ID
            origin_id: The origin UUID
        """
        data = await get_client().get_origin(service_id, origin_id)
        return json.dumps(data, indent=2)

    @mcp.tool(description=f"Add an origin (backend server) to a service. Returns the new origin with its UUID. {DRAFT_NOTE}\n{ORIGIN_FORMAT}")
    async def create_origin(service_id: str, origin: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            origin: Origin object with exactly one of custom_origin, s3_origin or msl_origin
        """
        data = await get_client().create_origin(service_id, origin)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Update an existing origin. Replaces the entire origin while keeping its UUID. "
            f"Fetch it with get_origin first, modify it, then submit. {DRAFT_NOTE}\n{ORIGIN_FORMAT}"
        )
    )
    async def update_origin(service_id: str, origin_id: str, origin: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            origin_id: The UUID of the origin to update
            origin: Full origin object
        """
        data = await get_client().update_origin(service_id, origin_id, origin)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Delete an origin from a service. Domain mappings, origin sets and behaviors (override_origin) "
            f"that use it must be changed first. {DELETE_NOTE} {DRAFT_NOTE}"
        )
    )
    async def delete_origin(service_id: str, origin_id: str) -> str:
        """Args:
            service_id: The service ID
            origin_id: The UUID of the origin to delete
        """
        data = await get_client().delete_origin(service_id, origin_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "List the origin sets (failover groups of origins) of a service. "
            "If the service has a pending draft, the draft is returned (is_draft=true), otherwise the live config."
        )
    )
    async def list_origin_sets(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().list_origin_sets(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(description="Get a specific origin set by UUID. Reads from the pending draft if one exists, otherwise from the live config.")
    async def get_origin_set(service_id: str, origin_set_id: str) -> str:
        """Args:
            service_id: The service ID
            origin_set_id: The origin set UUID
        """
        data = await get_client().get_origin_set(service_id, origin_set_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Create an origin set (failover group). Returns the new set with its UUID. "
            f"{DRAFT_NOTE} {REFERENCE_NOTE}\n{ORIGIN_SET_FORMAT}"
        )
    )
    async def create_origin_set(service_id: str, origin_set: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            origin_set: Origin set object; name is required
        """
        data = await get_client().create_origin_set(service_id, origin_set)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Update an existing origin set. Replaces the entire set while keeping its UUID. "
            f"Fetch it with get_origin_set first, modify it, then submit. {DRAFT_NOTE} {REFERENCE_NOTE}\n{ORIGIN_SET_FORMAT}"
        )
    )
    async def update_origin_set(service_id: str, origin_set_id: str, origin_set: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            origin_set_id: The UUID of the origin set to update
            origin_set: Full origin set object
        """
        data = await get_client().update_origin_set(service_id, origin_set_id, origin_set)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Delete an origin set. Domain mappings and behaviors (override_origin) that use it must be changed first. "
            f"{DELETE_NOTE} {DRAFT_NOTE}"
        )
    )
    async def delete_origin_set(service_id: str, origin_set_id: str) -> str:
        """Args:
            service_id: The service ID
            origin_set_id: The UUID of the origin set to delete
        """
        data = await get_client().delete_origin_set(service_id, origin_set_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "List the origin probes (health checks used by origin sets) of a service. "
            "If the service has a pending draft, the draft is returned (is_draft=true), otherwise the live config."
        )
    )
    async def list_origin_probes(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().list_origin_probes(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(description="Get a specific origin probe by UUID. Reads from the pending draft if one exists, otherwise from the live config.")
    async def get_origin_probe(service_id: str, probe_id: str) -> str:
        """Args:
            service_id: The service ID
            probe_id: The origin probe UUID
        """
        data = await get_client().get_origin_probe(service_id, probe_id)
        return json.dumps(data, indent=2)

    @mcp.tool(description=f"Create an origin probe. Returns the new probe with its UUID. {DRAFT_NOTE}\n{ORIGIN_PROBE_FORMAT}")
    async def create_origin_probe(service_id: str, probe: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            probe: Origin probe object; name and path are required
        """
        data = await get_client().create_origin_probe(service_id, probe)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Update an existing origin probe. Replaces the entire probe while keeping its UUID. "
            f"Fetch it with get_origin_probe first, modify it, then submit. {DRAFT_NOTE}\n{ORIGIN_PROBE_FORMAT}"
        )
    )
    async def update_origin_probe(service_id: str, probe_id: str, probe: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            probe_id: The UUID of the probe to update
            probe: Full origin probe object
        """
        data = await get_client().update_origin_probe(service_id, probe_id, probe)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Delete an origin probe. Origin sets that use it must be changed first. "
            f"{DELETE_NOTE} {DRAFT_NOTE}"
        )
    )
    async def delete_origin_probe(service_id: str, probe_id: str) -> str:
        """Args:
            service_id: The service ID
            probe_id: The UUID of the probe to delete
        """
        data = await get_client().delete_origin_probe(service_id, probe_id)
        return json.dumps(data, indent=2)
