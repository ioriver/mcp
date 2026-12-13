import json
from typing import Callable

from mcp.server.fastmcp import FastMCP

from ioriver import IoRiverClient


def register_traffic_stats_tools(mcp: FastMCP, get_client: Callable[[], IoRiverClient]) -> None:

    @mcp.tool(
        description=(
            "Get traffic consumption (requests and bandwidth) over time for one or more services, broken down by CDN provider. "
            "Use this as the PRIMARY tool whenever the user asks about traffic usage, consumption, volume, or bandwidth — "
            "e.g. 'how much traffic did service X serve?', 'what is my bandwidth usage?', 'show me traffic over the last week'. "
            "When the user asks for account-level or aggregated traffic across all services, first call list_services to get all "
            "service IDs, then pass them all in a single call to this tool. "
            "Returns per-provider time-series data, ideal for cost tracking and week-over-week comparisons."
        )
    )
    async def get_traffic_stats(
        service_ids: list[str],
        start_time: int,
        end_time: int,
    ) -> str:
        """Args:
            service_ids: One or more service IDs. Pass multiple IDs to get aggregated stats in a single request.
            start_time: Start time as a Unix timestamp in milliseconds e.g. 1778319300000
            end_time: End time as a Unix timestamp in milliseconds e.g. 1778322939410
        """
        data = await get_client().get_traffic_stats(service_ids, start_time, end_time)
        return json.dumps(data, indent=2)
