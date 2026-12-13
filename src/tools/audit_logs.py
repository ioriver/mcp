# pylint: disable=too-many-positional-arguments
import json
from typing import Callable

from mcp.server.fastmcp import FastMCP

from ioriver import IoRiverClient


def register_audit_log_tools(mcp: FastMCP, get_client: Callable[[], IoRiverClient]) -> None:

    @mcp.tool(
        description=(
            "Review the changes made in the account (the audit log) within a time window. Requires an admin or "
            "admin-viewer role. start and end are required Unix timestamps in milliseconds, so choose a window that "
            "fits the question (e.g. the last 24 hours). "
            "Each entry has: id, time, type, scope, actor, action, and changes. "
            "type is the kind of object that changed (e.g. Service, Origin, ServiceConfig) or Login/Logout; "
            "scope is the service NAME (not its id) or 'Account'; actor is the user email or API token name; "
            "action is created, updated, deleted or event (login/logout and similar, with no changes). "
            "changes is a field-level diff of {path, change: added|removed|changed, before, after}; list items "
            "with a uuid (origins, domains, behaviors, ...) are labelled by name. Long values are shortened and at "
            "most 50 changes are listed per entry (total_changes and truncated tell you when more exist); set "
            "include_raw=true to also get the full parsed before/after objects, which for service configuration "
            "deployments are the entire configuration and can be very large. "
            "Results are paged, 10 entries per page, newest first by default: check has_more and request the next "
            "page. The response also lists filter_options (the types, names and scopes that exist in the account) "
            "which you can use for the filters. "
            "Filters: types (object types), names (user emails or API token names, i.e. who made the change), "
            "scopes (service names, or 'Account'); each is a list and matches any of its values."
        )
    )
    async def list_audit_logs(
        start: int,
        end: int,
        types: list[str] | None = None,
        names: list[str] | None = None,
        scopes: list[str] | None = None,
        page: int = 1,
        newest_first: bool = True,
        include_raw: bool = False,
    ) -> str:
        """Args:
            start: Start of the window as Unix timestamp in milliseconds
            end: End of the window as Unix timestamp in milliseconds
            types: Only entries of these object types
            names: Only changes made by these users (email) or API tokens (name)
            scopes: Only entries of these services (by name) or 'Account'
            page: Page number, starting at 1 (10 entries per page)
            newest_first: Newest entries first (default) or oldest first
            include_raw: Also return the full parsed before/after objects (can be very large)
        """
        data = await get_client().list_audit_logs(
            start=start,
            end=end,
            types=types,
            names=names,
            scopes=scopes,
            page=page,
            newest_first=newest_first,
            include_raw=include_raw,
        )
        return json.dumps(data, indent=2)
