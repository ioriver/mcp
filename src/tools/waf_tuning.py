import json
from typing import Callable, Literal

from mcp.server.fastmcp import FastMCP

from ioriver import IoRiverClient

SUGGESTION_FORMAT = (
    "Each suggestion has: id (numeric), event_type, event_title (the value that triggered it), description (sample "
    "details), severity, count (how often it was seen) and decision. "
    "event_type is one of: url (a request path), source (a client IP), parameterName (a parameter name), "
    "parameterNameValue (a parameter name/value pair), body (a request body pattern)."
)

LIVE_WARNING = (
    "IMPORTANT: tuning decisions are applied IMMEDIATELY to the live WAF configuration on all of the service's CDN "
    "providers (they trigger a provider redeploy) and are NOT part of the service-config draft, so deploy_draft is "
    "neither needed nor related. "
)


def register_waf_tuning_tools(mcp: FastMCP, get_client: Callable[[], IoRiverClient]) -> None:

    @mcp.tool(
        description=(
            "Get the WAF learning level of a service: how much traffic the WAF tuning has learned from and what to do "
            "next. Returns learning_level (NoData, Kindergarten, PrimarySchool, HighSchool, Graduate, Master, Phd), "
            "recommendation (SendTraffic, KeepLearning, ReviewCritical, PreventCritical, ReviewTuning, PreventHigh), "
            "learning_start, num_requests and num_indicators."
        )
    )
    async def get_waf_learning_level(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().get_waf_learning_level(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "List the pending WAF tuning suggestions of a service: patterns the managed WAF flagged that still need "
            "a decision (legit or malicious), most frequent first. Only suggestions updated in the last 7 days are "
            f"available. {SUGGESTION_FORMAT}"
        )
    )
    async def list_waf_tuning_suggestions(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().list_waf_tuning_suggestions(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Decide a pending WAF tuning suggestion as 'legit' (a false positive: the WAF will stop treating this "
            "pattern as an attack, which REDUCES protection) or 'malicious' (confirmed attack traffic). "
            f"{LIVE_WARNING}"
            "Only call this when the user has explicitly decided; never decide on your own initiative or in bulk. "
            "Show the user the suggestion (event_type, event_title, severity, count, description) from "
            "list_waf_tuning_suggestions first. A suggestion that already has a decision must be undone first with "
            "undo_waf_tuning_decision. If the call fails with a server error the decision may still have been stored; "
            "check list_waf_tuning_decisions."
        )
    )
    async def decide_waf_tuning_suggestion(
        service_id: str, suggestion_id: int, decision: Literal["legit", "malicious"]
    ) -> str:
        """Args:
            service_id: The service ID
            suggestion_id: The numeric suggestion id from list_waf_tuning_suggestions
            decision: 'legit' for a false positive, 'malicious' for a real attack
        """
        data = await get_client().decide_waf_tuning_suggestion(service_id, suggestion_id, decision)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "List the WAF tuning decisions already made for a service (suggestions decided as legit or malicious). "
            "Only decisions on suggestions updated in the last 7 days are listed; older decisions stay in effect but "
            f"cannot be seen or undone through this API. {SUGGESTION_FORMAT}"
        )
    )
    async def list_waf_tuning_decisions(service_id: str) -> str:
        """Args:
            service_id: The service ID
        """
        data = await get_client().list_waf_tuning_decisions(service_id)
        return json.dumps(data, indent=2)

    @mcp.tool(
        description=(
            "Undo a WAF tuning decision, returning the suggestion to pending so it can be decided again. "
            f"{LIVE_WARNING}"
            "Undoing a 'malicious' decision changes how the WAF treats that pattern again; only call this when the "
            "user explicitly asked. If the call fails with a server error the change may still have been stored; "
            "check list_waf_tuning_decisions."
        )
    )
    async def undo_waf_tuning_decision(service_id: str, suggestion_id: int) -> str:
        """Args:
            service_id: The service ID
            suggestion_id: The numeric id of the decided suggestion, from list_waf_tuning_decisions
        """
        data = await get_client().undo_waf_tuning_decision(service_id, suggestion_id)
        return json.dumps(data, indent=2)
