# pylint: disable=too-many-positional-arguments,unused-argument,duplicate-code
import json
from typing import Callable, Literal

from mcp.server.fastmcp import FastMCP

from ioriver import IoRiverClient
from traffic_filters import (
    CMCD_COMMON_LABELS,
    CMCD_GROUP_LABELS,
    ENUM_FIELDS,
    INT_COMPARABLE_FIELDS,
    INT_FIELDS,
    TEXT_FIELDS,
    TOP_FIELDS,
)

_CMCD_LABELS_TEXT = "; ".join(f"{field}: {', '.join(labels)}" for field, labels in CMCD_GROUP_LABELS.items())

_FILTER_NOTE = (
    "Filters is a list of {field, operator, value} objects; operator defaults to eq. "
    "Fields and the operators they support - "
    f"text fields ({', '.join(TEXT_FIELDS)}): eq, neq, in, !in, contains, !contains, starts, !starts, ends, !ends; "
    f"enum fields ({', '.join(ENUM_FIELDS)}): eq, neq, in, !in; "
    f"numeric fields ({', '.join(INT_COMPARABLE_FIELDS)}): eq, neq, in, !in, gte, lte; "
    f"{', '.join(INT_FIELDS)}: eq, neq, in, !in. "
    "The CMCD streaming-quality fields (cmcd_buffer_length, cmcd_measured_throughput, cmcd_requested_throughput, "
    "cmcd_top_bitrate, cmcd_encoded_bitrate, cmcd_deadline, cmcd_object_duration) take either a number (all numeric "
    "operators, incl. gte/lte) or a group label (eq, neq, in, !in only); numbers and labels cannot be mixed in one "
    f"list. Labels - {_CMCD_LABELS_TEXT}; every CMCD field also accepts {', '.join(CMCD_COMMON_LABELS)}. "
    "in/!in take a comma-separated value (e.g. \"US,SG\"). The same field may be used more than once, e.g. status_code "
    "gte 500 and lte 599 for a range. "
    "Empty values are matched with the value 'none' (e.g. status_code, asn, client_ip, country, referer). "
    "asn, status_code and response_bytes take integers. "
    "country, subdivision and method are matched in upper case; query_string, path, user_agent, referer and protocol "
    "are case-sensitive; all other values are lower-cased. "
    "Values - provider: fastly, cloudflare, cloudfront, azure cdn, akamai, lumen, stackpath, edgenext, gcore, "
    "highwinds, cachefly, limelight, edgio, cdnetworks, gcpcloudcdn, gcpmediacdn, mainstreaming, bunny, vcdn, azure "
    "front door; method: GET, POST, PUT, DELETE, OPTIONS, PATCH, HEAD; device_type: desktop, mobile, tablet, unknown; "
    "operating_system: windows, mac, android, ios, linux, unknown; browser: chrome, ie, safari, firefox, netscape, "
    "opera, edge, unknown; http_version: 1.0, 1.1, 2, 3; protocol: HTTP, HTTPS, unknown; response_source: origin, "
    "edge, shield (where the response was served from, i.e. cache hit versus origin fetch). "
    "Examples: [{\"field\": \"country\", \"operator\": \"in\", \"value\": \"US,SG\"}, "
    "{\"field\": \"status_code\", \"operator\": \"gte\", \"value\": \"500\"}, "
    "{\"field\": \"path\", \"operator\": \"starts\", \"value\": \"/api\"}]."
)

_TIME_RULES = (
    "start (and end) are Unix timestamps in milliseconds. start must be within the last 31 days and before end. "
    "end is optional and defaults to now. "
)

_MEASURE_NOTE = "measure_type is 'requests' (request counts, the default) or 'bytes' (bytes served). "

_RATE_NOTE = "Analytics calls are rate-limited per account; a 429 error means wait and retry later."

_DEEP_DIVE = (
    "Advanced CDN traffic analysis - use for DEEP DIVES, not for general traffic consumption queries "
    "(use get_traffic_stats for that). "
)


def register_traffic_analytics_tools(mcp: FastMCP, get_client: Callable[[], IoRiverClient]) -> None:

    @mcp.tool(
        description=(
            f"{_DEEP_DIVE}"
            "Use when the user needs filtering by specific dimensions (country, provider, path, status code, etc.), "
            "detailed time-series breakdowns, or is investigating a specific traffic pattern or anomaly. "
            "Returns points: [{timestamp, metrics: {<provider>: {<group>: value}}}] bucketed by granularity, plus "
            "all_providers and the echoed metadata (the series is split by provider; the group key is a single total "
            "because no group-by is applied). "
            f"{_TIME_RULES}"
            "granularity is minute, hour or day, and the range may contain at most 2000 points "
            "(so minute granularity covers about 33 hours). tz_offset is in milliseconds, less than 24 hours in "
            f"absolute value. {_MEASURE_NOTE}{_FILTER_NOTE} {_RATE_NOTE}"
        )
    )
    async def get_traffic_analytics_overtime(
        service_id: str,
        start: int,
        end: int | None = None,
        granularity: Literal["minute", "hour", "day"] = "hour",
        measure_type: str = "requests",
        tz_offset: int | None = None,
        filters: list[dict] | None = None,
    ) -> str:
        """Args:
            service_id: The service ID
            start: Start time as Unix timestamp in milliseconds (within the last 31 days)
            end: End time as Unix timestamp in milliseconds; defaults to now
            granularity: Time bucket size: minute, hour or day (at most 2000 points per call)
            measure_type: Metric to measure: requests | bytes
            tz_offset: Timezone offset in milliseconds, less than 24 hours in absolute value, e.g. 10800000 for UTC+3
            filters: List of {field, operator, value} objects
        """
        data = await get_client().get_traffic_analytics_overtime(
            service_id=service_id,
            start=start,
            end=end,
            granularity=granularity,
            measure_type=measure_type,
            tz_offset=tz_offset,
            filters=filters or [],
        )
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            f"{_DEEP_DIVE}"
            "Returns the top 5 values (with counts) of each traffic dimension - provider, host, method, path, "
            "query string, referer, client IP, ASN, country, subdivision, user agent, device type, OS, browser, HTTP "
            "version, protocol, status code, x-forwarded-for, response content type, response source and the CMCD "
            "streaming-quality fields - for requests matching the filters. Useful when investigating which countries, "
            "paths or providers drive traffic. "
            "Returns total_count and metrics: [{name, top_values: [{value, count}]}], plus has_cmcd_data in the "
            "metadata; the value 'none' means the field was empty. For more than 5 values of one dimension use "
            "get_traffic_top_values. "
            f"{_TIME_RULES}{_MEASURE_NOTE}{_FILTER_NOTE} {_RATE_NOTE}"
        )
    )
    async def get_traffic_analytics_top_stats(
        service_id: str,
        start: int,
        end: int | None = None,
        granularity: Literal["minute", "hour", "day"] = "hour",
        measure_type: str = "requests",
        filters: list[dict] | None = None,
    ) -> str:
        """Args:
            service_id: The service ID
            start: Start time as Unix timestamp in milliseconds (within the last 31 days)
            end: End time as Unix timestamp in milliseconds; defaults to now
            granularity: Ignored by this tool (kept for compatibility)
            measure_type: Metric to measure: requests | bytes
            filters: Same filter schema as get_traffic_analytics_overtime
        """
        data = await get_client().get_traffic_analytics_top_stats(
            service_id=service_id,
            start=start,
            end=end,
            measure_type=measure_type,
            filters=filters or [],
        )
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            f"{_DEEP_DIVE}"
            "Returns up to 100 sampled individual request log records (newest first) matching the filters. "
            "Use when the user needs to inspect specific requests, debug traffic anomalies, or trace a particular "
            "path or IP. The response is {metadata, samples}; each sample has: service_id, timestamp, provider, "
            "status_code, response_bytes, host, path, query_string, method, referer, client_ip, asn, country, "
            "subdivision, user_agent, device_type, operating_system, browser, http_version, protocol, x_forwarded_for, "
            "content_encoding, response_content_type, response_source, server_ip, vendor_detailed_result and the CMCD "
            "fields (cmcd_object_type, cmcd_stream_type, cmcd_streaming_format, cmcd_buffer_length, "
            "cmcd_measured_throughput, cmcd_buffer_starvation, cmcd_startup, cmcd_requested_throughput, "
            "cmcd_top_bitrate, cmcd_encoded_bitrate, cmcd_deadline, cmcd_object_duration). Empty status_code, asn, "
            "client_ip, country, subdivision, referer, query_string and user_agent are returned as 'none'. "
            f"{_TIME_RULES}{_FILTER_NOTE} {_RATE_NOTE}"
        )
    )
    async def get_traffic_analytics_sampled_logs(
        service_id: str,
        start: int,
        end: int | None = None,
        granularity: Literal["minute", "hour", "day"] = "hour",
        measure_type: str = "requests",
        filters: list[dict] | None = None,
    ) -> str:
        """Args:
            service_id: The service ID
            start: Start time as Unix timestamp in milliseconds (within the last 31 days)
            end: End time as Unix timestamp in milliseconds; defaults to now
            granularity: Ignored by this tool (kept for compatibility)
            measure_type: Ignored by this tool (kept for compatibility)
            filters: Same filter schema as get_traffic_analytics_overtime
        """
        data = await get_client().get_traffic_analytics_sampled_logs(
            service_id=service_id,
            start=start,
            end=end,
            filters=filters or [],
        )
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            f"{_DEEP_DIVE}"
            "Returns the top N values of ONE traffic dimension (top_field), e.g. the 50 most requested paths or the "
            "20 biggest ASNs, for requests matching the filters. Unlike get_traffic_analytics_top_stats, which "
            "returns only the top 5 of every dimension, you choose the dimension and N (1-100). "
            f"top_field is one of: {', '.join(TOP_FIELDS)}. "
            "Returns total_count and metrics: [{name, top_values: [{value, count}]}]; the value 'none' means the "
            f"field was empty. {_TIME_RULES}{_MEASURE_NOTE}{_FILTER_NOTE} {_RATE_NOTE}"
        )
    )
    async def get_traffic_top_values(
        service_id: str,
        start: int,
        top_field: str,
        num_tops: int = 10,
        end: int | None = None,
        measure_type: str = "requests",
        filters: list[dict] | None = None,
    ) -> str:
        """Args:
            service_id: The service ID
            start: Start time as Unix timestamp in milliseconds (within the last 31 days)
            top_field: The dimension to rank, e.g. path, country, asn, client_ip, user_agent, provider
            num_tops: How many top values to return, 1-100 (default: 10)
            end: End time as Unix timestamp in milliseconds; defaults to now
            measure_type: Metric to measure: requests | bytes
            filters: Same filter schema as get_traffic_analytics_overtime
        """
        data = await get_client().get_traffic_top_values(
            service_id=service_id,
            start=start,
            end=end,
            top_field=top_field,
            num_tops=num_tops,
            measure_type=measure_type,
            filters=filters or [],
        )
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            f"{_DEEP_DIVE}"
            "Returns traffic by country, with each country's total and the split per CDN provider: "
            "{metadata, total, metrics: [{country, total, per_provider: [{provider, total}]}]}. Countries with no "
            "country information appear as 'none'. Useful for seeing where traffic comes from and which providers "
            f"serve each region. {_TIME_RULES}{_MEASURE_NOTE}{_FILTER_NOTE} {_RATE_NOTE}"
        )
    )
    async def get_traffic_by_country(
        service_id: str,
        start: int,
        end: int | None = None,
        measure_type: str = "requests",
        filters: list[dict] | None = None,
    ) -> str:
        """Args:
            service_id: The service ID
            start: Start time as Unix timestamp in milliseconds (within the last 31 days)
            end: End time as Unix timestamp in milliseconds; defaults to now
            measure_type: Metric to measure: requests | bytes
            filters: Same filter schema as get_traffic_analytics_overtime
        """
        data = await get_client().get_traffic_by_country(
            service_id=service_id,
            start=start,
            end=end,
            measure_type=measure_type,
            filters=filters or [],
        )
        return json.dumps(data, indent=2)
