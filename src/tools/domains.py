import json
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP

from ioriver import IoRiverClient
from tools.draft import DRAFT_NOTE, REFERENCE_NOTE

DOMAIN_FORMAT = (
    "A domain is {domain, aliases, mappings}.\n"
    "- domain: the primary hostname (required, unique within the service).\n"
    "- aliases: optional list of additional hostnames (CNAME aliases).\n"
    "- mappings: optional list of {target_type, target_id, path_pattern}. target_type is 'origin' or 'origin_set', "
    "target_id is the UUID of an existing origin / origin set (use list_origins / list_origin_sets), "
    "and path_pattern is an optional path glob. A mapping cannot target a disabled origin.\n"
    "Call get_service_config_schema(resource='domain') for the exact schema."
)


def register_domain_tools(mcp: FastMCP, get_client: Callable[[], IoRiverClient]) -> None:

    @mcp.tool(
        description=(
            "List the domains of a service, with their aliases and path-to-origin mappings. "
            "If the service has a pending draft, the draft is returned (is_draft=true), otherwise the live config."
        )
    )
    async def list_domains(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().list_domains(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(description="Get a specific domain by UUID. Reads from the pending draft if one exists, otherwise from the live config.")
    async def get_domain(service_id: str, domain_id: str) -> str:
        """Args:
            service_id: The service ID
            domain_id: The domain UUID
        """
        data = await get_client().get_domain(service_id, domain_id)
        return json.dumps(data, indent=2)

    @mcp.tool(description=f"Add a domain to a service. {DRAFT_NOTE} {REFERENCE_NOTE}\n{DOMAIN_FORMAT}")
    async def create_domain(service_id: str, domain: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            domain: Domain object; domain is required
        """
        data = await get_client().create_domain(service_id, domain)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Update an existing domain. Replaces the entire domain (hostname, aliases and mappings) while keeping its UUID. "
            "Fetch it with get_domain first, modify it, then submit. "
            f"{DRAFT_NOTE} {REFERENCE_NOTE}\n{DOMAIN_FORMAT}"
        )
    )
    async def update_domain(service_id: str, domain_id: str, domain: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            domain_id: The UUID of the domain to update
            domain: Full domain object
        """
        data = await get_client().update_domain(service_id, domain_id, domain)
        return json.dumps(data, indent=2)

    @mcp.tool(description=f"Delete a domain from a service. {DRAFT_NOTE}")
    async def delete_domain(service_id: str, domain_id: str) -> str:
        """Args:
            service_id: The service ID
            domain_id: The UUID of the domain to delete
        """
        data = await get_client().delete_domain(service_id, domain_id)
        return json.dumps(data, indent=2)
