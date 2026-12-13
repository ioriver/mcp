import json
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP

from ioriver import IoRiverClient
from tools.draft import DRAFT_NOTE

LOG_DESTINATION_FORMAT = (
    "A log destination is {name, type, source, log_file_format, anonymize_ip, s3_path, s3_region, credentials, "
    "selected_fields, ...} plus the config object matching its type.\n"
    "- name: required, unique among the service's log destinations.\n"
    "- type: S3 | S3_COMPATIBLE | HYDROLIX | OTLP | SPLUNK | HTTPS | CROWDSTRIKE | NEW_RELIC. The type needs its "
    "config object: otlp, splunk, https, crowdstrike or new_relic (S3-style types use s3_bucket, s3_path, "
    "s3_region and optionally s3_domain). New Relic accepts no custom endpoint config.\n"
    "- log_file_format: OTLP and New Relic destinations require 'otlp'; CrowdStrike requires 'json-line-delimited'.\n"
    "- source: TRAFFIC (access logs, used by the logs_streaming behavior action) or SECURITY (WAF security logs, used "
    "by the WAF log shipping). It cannot be changed while a behavior or the WAF still uses the destination.\n"
    "- selected_fields (log fields to deliver), request_headers, response_headers, object_name, timestamp_format, "
    "max_samples_per_object (10000-250000), max_gap_seconds (60-600), anonymize_ip.\n"
    "- credentials: write-only and never returned when reading a destination. Required when creating one; "
    "on update, omit it to keep the stored value and send it only to replace it.\n"
    "Call get_service_config_schema(resource='log_destination') for the exact schema."
)

def register_log_destination_tools(mcp: FastMCP, get_client: Callable[[], IoRiverClient]) -> None:

    @mcp.tool(
        description=(
            "List the log destinations of a service (where access or security logs are delivered: S3-compatible, "
            "HTTPS, Splunk, OTLP, CrowdStrike, New Relic, ...). Credentials are never returned. "
            "Reads the pending draft if one exists (is_draft=true), otherwise the live config."
        )
    )
    async def list_log_destinations(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().list_log_destinations(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(description="Get a log destination by UUID. Reads the pending draft if one exists, otherwise the live config.")
    async def get_log_destination(service_id: str, destination_id: str) -> str:
        """Args:
            service_id: The service ID
            destination_id: The log destination UUID
        """
        data = await get_client().get_log_destination(service_id, destination_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            f"Create a log destination. Returns the new destination with its UUID. {DRAFT_NOTE}\n"
            f"{LOG_DESTINATION_FORMAT}"
        )
    )
    async def create_log_destination(service_id: str, destination: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            destination: Log destination object; name and type are required, plus credentials
        """
        data = await get_client().create_log_destination(service_id, destination)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Update a log destination. Replaces the entire destination while keeping its UUID. "
            f"Fetch it with get_log_destination first, modify it, then submit. {DRAFT_NOTE}\n{LOG_DESTINATION_FORMAT}"
        )
    )
    async def update_log_destination(service_id: str, destination_id: str, destination: dict[str, Any]) -> str:
        """Args:
            service_id: The service ID
            destination_id: The UUID of the log destination to update
            destination: Full log destination object
        """
        data = await get_client().update_log_destination(service_id, destination_id, destination)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Delete a log destination. Refused with an error naming the users if a behavior (logs_streaming) or "
            f"the WAF security log shipping still uses it; change those first. {DRAFT_NOTE}"
        )
    )
    async def delete_log_destination(service_id: str, destination_id: str) -> str:
        """Args:
            service_id: The service ID
            destination_id: The UUID of the log destination to delete
        """
        data = await get_client().delete_log_destination(service_id, destination_id)
        return json.dumps(data, indent=2)
