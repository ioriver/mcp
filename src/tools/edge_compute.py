import json
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP

from ioriver import IoRiverClient
from tools.draft import DRAFT_NOTE

EDGE_COMPUTE_FORMAT = (
    "An edge-compute function is {name, routes, viewer_request, origin_request, origin_response, viewer_response}.\n"
    "- name: required.\n"
    "- routes: list of host-and-path combinations that trigger the function (e.g. 'example.com/api/*'); only a host "
    "and path are allowed.\n"
    "- viewer_request / origin_request / origin_response / viewer_response: the code run on that event "
    "(before the CDN cache, before the origin request, after the origin response, before the response reaches the "
    "user); each is optional.\n"
    "A service can have at most 10 functions. Whether edge compute is enabled for the service is not managed by "
    "these tools. Code strings can be large, so list results may be big.\n"
    "Call get_service_config_schema(resource='edge_compute_function') for the exact schema."
)


def register_edge_compute_tools(mcp: FastMCP, get_client: Callable[[], IoRiverClient]) -> None:

    @mcp.tool(
        description=(
            "List the edge-compute functions of a service (user_compute): name, routes and the code run on "
            "viewer/origin request/response events. "
            "Reads the pending draft if one exists (is_draft=true), otherwise the live config."
        )
    )
    async def list_edge_compute_functions(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().list_edge_compute_functions(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description="Get an edge-compute function by UUID. Reads the pending draft if one exists, otherwise the live config."
    )
    async def get_edge_compute_function(service_id: str, function_id: str) -> str:
        """Args:
            service_id: The service ID
            function_id: The edge-compute function UUID
        """
        data = await get_client().get_edge_compute_function(service_id, function_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            f"Create an edge-compute function. Returns the new function with its UUID. {DRAFT_NOTE}\n"
            f"{EDGE_COMPUTE_FORMAT}"
        )
    )
    async def create_edge_compute_function(service_id: str, function: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            function: Edge-compute function object; name is required
        """
        data = await get_client().create_edge_compute_function(service_id, function)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Update an edge-compute function. Replaces the entire function (name, routes and all code) while keeping "
            f"its UUID. Fetch it with get_edge_compute_function first, modify it, then submit. {DRAFT_NOTE}\n"
            f"{EDGE_COMPUTE_FORMAT}"
        )
    )
    async def update_edge_compute_function(service_id: str, function_id: str, function: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            function_id: The UUID of the function to update
            function: Full edge-compute function object
        """
        data = await get_client().update_edge_compute_function(service_id, function_id, function)
        return json.dumps(data, indent=2)

    @mcp.tool(description=f"Delete an edge-compute function. {DRAFT_NOTE}")
    async def delete_edge_compute_function(service_id: str, function_id: str) -> str:
        """Args:
            service_id: The service ID
            function_id: The UUID of the function to delete
        """
        data = await get_client().delete_edge_compute_function(service_id, function_id)
        return json.dumps(data, indent=2)
