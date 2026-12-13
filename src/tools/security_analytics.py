# pylint: disable=too-many-positional-arguments
import json
from typing import Callable, Literal

from mcp.server.fastmcp import FastMCP

from ioriver import IoRiverClient
from waf_filters import FILTER_FIELD_GROUPS, OPERATORS

_FIELDS_TEXT = "; ".join(f"{group}: {', '.join(fields)}" for group, fields in FILTER_FIELD_GROUPS.items())

FILTER_FORMAT = (
    "Filters is a list of {field, operator, value} objects; operator defaults to eq. "
    f"Fields - {_FIELDS_TEXT}. "
    f"Operators: {', '.join(OPERATORS)}. in/!in take a comma-separated value (e.g. \"CN,BE,PT\"). "
    "contains/starts/ends (and their negations) are for text fields; gte/lte are for numeric fields such as "
    "status_code. The same field may be used more than once, e.g. status_code gte 400 and lte 499 for a range. "
    "Value rules: request_id, custom_rule_id, rate_limit_rule_id, custom_rules and rate_limit_rules take UUIDs "
    "(custom_rules and rate_limit_rules match any rule that matched the request, and only support eq, neq, in, !in); "
    "asn and status_code take integers (status_code also accepts 'none' for requests without a status); "
    "country, subdivision and method are matched in upper case, and most other values are case-insensitive, but "
    "path, query_string, user_agent, referer, ja3, ja4, waf_matched_parameter and the waf_cp_raw_* fields are "
    "case-sensitive. "
    "tuning_suggestion_* fields select the traffic behind a WAF tuning suggestion (use the event_title of a "
    "suggestion from list_waf_tuning_suggestions): they only support eq, except tuning_suggestion_severity which "
    "also supports neq, in, !in."
)

TIME_RULES = (
    "start (and end) are Unix timestamps in milliseconds. start must be within the last 31 days and before end. "
    "end is optional and defaults to now. "
)

RATE_LIMIT_NOTE = "Analytics calls are rate-limited per account; a 429 error means wait and retry later."

FILTER_EXAMPLES = (
    "Examples: "
    "[{\"field\": \"action\", \"value\": \"block\"}, "
    "{\"field\": \"country\", \"operator\": \"in\", \"value\": \"CN,BE,PT\"}, "
    "{\"field\": \"status_code\", \"operator\": \"gte\", \"value\": \"400\"}, "
    "{\"field\": \"path\", \"operator\": \"starts\", \"value\": \"/api\"}]"
)


def register_security_analytics_tools(mcp: FastMCP, get_client: Callable[[], IoRiverClient]) -> None:

    @mcp.tool(
        description=(
            "Get WAF request counts over time for a service, matching the applied filters. "
            "Each point is {timestamp, metrics: {allowed, blocked, logged, challenge_invoked}}; the response also "
            "echoes the applied filters and the time range. Useful for visualizing attack trends. "
            f"{TIME_RULES}"
            "Granularity is minute, hour or day, and the range may contain at most 1000 points "
            "(so minute granularity covers about 16 hours). "
            f"{FILTER_FORMAT} {FILTER_EXAMPLES} {RATE_LIMIT_NOTE}"
        )
    )
    async def get_security_requests_overtime(
        service_id: str,
        start: int,
        end: int | None = None,
        granularity: Literal["minute", "hour", "day"] = "hour",
        tz_offset: int = 0,
        filters: list[dict] | None = None,
    ) -> str:
        """Args:
            service_id: The service ID
            start: Start time as Unix timestamp in milliseconds (within the last 31 days)
            end: End time as Unix timestamp in milliseconds; defaults to now
            granularity: minute, hour or day (at most 1000 points per call)
            tz_offset: Timezone offset in milliseconds, less than 24 hours in absolute value, e.g. 10800000 for UTC+3
            filters: List of {field, operator, value} objects
        """
        data = await get_client().get_security_requests_overtime(
            service_id=service_id,
            start=start,
            end=end,
            granularity=granularity,
            tz_offset=tz_offset,
            filters=filters or [],
        )
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Get WAF top statistics for a service: the top 5 values (with counts) of each request property "
            "(action, mitigation source, severity, WAF incident type and matched location/indicators/parameter, bot "
            "classification/name/category, host, method, path, query string, status code, user agent, device type, "
            "OS, browser, referer, country, subdivision, ASN, client IP, TLS/HTTP version, ja3, ja4, and the custom "
            "and rate-limit rules that matched, when the service has any) for requests matching the filters. "
            "Returns total_count and metrics: [{name, top_values: [{value, count}]}]. "
            f"{TIME_RULES}{FILTER_FORMAT} {RATE_LIMIT_NOTE}"
        )
    )
    async def get_security_top_stats(
        service_id: str,
        start: int,
        end: int | None = None,
        filters: list[dict] | None = None,
    ) -> str:
        """Args:
            service_id: The service ID
            start: Start time as Unix timestamp in milliseconds (within the last 31 days)
            end: End time as Unix timestamp in milliseconds; defaults to now
            filters: List of {field, operator, value} objects, same schema as get_security_requests_overtime
        """
        data = await get_client().get_security_top_stats(
            service_id=service_id,
            start=start,
            end=end,
            filters=filters or [],
        )
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Get sampled raw WAF log entries for a service matching the filters, up to max_limit (at most 1000). "
            "Each entry has: timestamp, request_id, client_ip, method, host, uri, query_string, user_agent, "
            "device_type, operating_system, browser, ja3, ja4, country, subdivision, http_version, tls_version, "
            "asn, referer, action, mitigation_source, status_code; custom_rule_id and custom_rules (ids of all "
            "custom rules that matched); rate_limit_rule_id and rate_limit_rules; WAF match details: "
            "waf_matched_parameter, waf_matched_sample, waf_cp_raw_event_confidence, waf_cp_raw_matched_location, "
            "waf_cp_raw_incident_type, waf_cp_raw_matched_indicators; severities: waap_severity, "
            "matched_signature_severity, aggregated_severity (the highest of the two); bot fields: "
            "bot_classification, verified_bot_name, verified_bot_category, bot_classification_source; and "
            "security_analysis, a JSON string with the full WAF provider data (e.g. CVE list, signature version, "
            "indicators source and version). "
            f"{TIME_RULES}{FILTER_FORMAT} {RATE_LIMIT_NOTE}"
        )
    )
    async def get_security_sampled_logs(
        service_id: str,
        start: int,
        end: int | None = None,
        max_limit: int = 100,
        filters: list[dict] | None = None,
    ) -> str:
        """Args:
            service_id: The service ID
            start: Start time as Unix timestamp in milliseconds (within the last 31 days)
            end: End time as Unix timestamp in milliseconds; defaults to now
            max_limit: Maximum number of log entries to return, 1-1000 (default: 100)
            filters: List of {field, operator, value} objects, same schema as get_security_requests_overtime
        """
        data = await get_client().get_security_sampled_logs(
            service_id=service_id,
            start=start,
            end=end,
            filters=filters or [],
            max_limit=max_limit,
        )
        return json.dumps(data, indent=2)
