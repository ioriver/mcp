# pylint: disable=invalid-name,too-many-positional-arguments

import asyncio
import os
from typing import Any, Callable

import httpx

from audit_logs import summarize_entry
from config_resources import (
    DOMAIN,
    LOG_DESTINATION,
    ORIGIN,
    ORIGIN_PROBE,
    ORIGIN_SET,
    USER_COMPUTE,
    WAF_CUSTOM_RULE,
    WAF_RATE_LIMIT_RULE,
    Resource,
    describe_referrers,
    ensure_items,
    find_created,
    find_index,
    get_items,
    insert_item,
    validate_geo_restriction,
    validate_protocol_changes,
)
from traffic_filters import (
    build_traffic_filter_params,
    validate_granularity,
    validate_measure_type,
    validate_overtime_points,
    validate_top_field,
)
from waf_filters import build_filter_params

IORIVER_API_BASE = os.environ.get('IORIVER_API_BASE', "https://manage.ioriver.io")

# Sentinel returned by IoRiverClient._locate_behavior for the default behavior
_DEFAULT_BEHAVIOR = -1

# WAF tuning: the API stores "benign" for what the tools call "legit"; "NONE" marks a pending suggestion
_NO_DECISION = "NONE"
_DECISION_API_VALUES = {"legit": "benign", "malicious": "malicious"}
_DECISION_DISPLAY_VALUES = {api: shown for shown, api in _DECISION_API_VALUES.items()}


class IoRiverClient:
    """
    IO River API client scoped to a single request's token.

    The token arrives as "Bearer <token>" from mcp-remote and is forwarded
    to IO River as "Token <token>".
    """

    def __init__(self, bearer_token: str):
        # Strip "Bearer " prefix to get the raw token
        raw_token = bearer_token.removeprefix("Bearer ").removeprefix("bearer ").strip()
        self._headers = {
            "Authorization": f"Token {raw_token}",
            "Content-Type": "application/json",
        }

    async def _get(self, path: str, params: dict | list[tuple[str, Any]] | None = None) -> Any:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(
                f"{IORIVER_API_BASE}{path}",
                headers=self._headers,
                params=params,
            )
            self._raise_for_status(response)
            return response.json()

    async def _post(self, path: str, body: dict) -> Any:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(
                f"{IORIVER_API_BASE}{path}",
                headers=self._headers,
                json=body,
            )
            self._raise_for_status(response)
            task_id = response.headers.get("x-background-task-id")
            if task_id:
                await self._await_background_task(int(task_id), response.headers.get("x-request-id", ""))
            return response.json()

    async def _put(self, path: str, body: dict) -> Any:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.put(
                f"{IORIVER_API_BASE}{path}",
                headers=self._headers,
                json=body,
            )
            self._raise_for_status(response)
            task_id = response.headers.get("x-background-task-id")
            if task_id:
                await self._await_background_task(int(task_id), response.headers.get("x-request-id", ""))
            return response.json() if response.content else {}

    async def _delete(self, path: str) -> None:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.delete(
                f"{IORIVER_API_BASE}{path}",
                headers=self._headers,
            )
            self._raise_for_status(response)
            task_id = response.headers.get("x-background-task-id")
            if task_id:
                await self._await_background_task(int(task_id), response.headers.get("x-request-id", ""))

    @staticmethod
    def _raise_for_status(response: httpx.Response) -> None:
        if response.is_error:
            request_id = response.headers.get("x-request-id")
            detail = f"{response.status_code} {response.reason_phrase}"
            if request_id:
                detail += f" (x-request-id: {request_id})"
            try:
                body = response.json()
                detail += f" — {body}"
            except Exception:
                if response.text:
                    detail += f" — {response.text}"
            raise httpx.HTTPStatusError(detail, request=response.request, response=response)

    async def _await_background_task(self, task_id: int, request_id: str) -> None:
        timeout = 3600
        elapsed = 0
        while elapsed < timeout:
            tasks = await self._get("/api/v1/async_tasks/")
            task = next((t for t in tasks if t["id"] == task_id), None)
            if task is None:
                # Task not found — assume it completed and was purged from the list
                return
            if task["status"] == "Status.COMPLETED":
                return
            if task["status"] == "Status.ERROR":
                raise RuntimeError(
                    f"Background task {task_id} failed: {task.get('message', '')} — {task.get('details', '')} (x-request-id: {request_id})"
                )
            await asyncio.sleep(1)
            elapsed += 1
        raise TimeoutError(f"Background task {task_id} did not complete within {timeout}s")

    # --- Services ---
    async def list_services(self) -> Any:
        return await self._get("/api/v1/services/")

    async def get_service(self, service_id: str) -> Any:
        return await self._get(f"/api/v1/services/{service_id}/")

    async def create_service(self, data: dict) -> Any:
        return await self._post("/api/v1/services/", data)

    async def update_service(self, service_id: str, data: dict) -> Any:
        return await self._put(f"/api/v1/services/{service_id}/", data)

    async def delete_service(self, service_id: str) -> None:
        await self._delete(f"/api/v1/services/{service_id}/")

    # --- Service Certificates ---
    async def attach_certificate_to_service(self, service_id: str, certificate_id: str) -> Any:
        return await self._post(f"/api/v1/services/{service_id}/certificates/", {"certificate": certificate_id, "service": service_id})

    async def remove_certificate_from_service(self, service_id: str, service_certificate_id: str) -> None:
        await self._delete(f"/api/v1/services/{service_id}/certificates/{service_certificate_id}/")

    async def replace_certificate_in_service(self, service_id: str, service_certificate_id: str, new_certificate_id: str) -> Any:
        return await self._put(
            f"/api/v1/services/{service_id}/certificates/{service_certificate_id}/replace/",
            {"certificate": new_certificate_id, "service": service_id},
        )

    # --- Traffic Policies ---
    async def list_traffic_policies(self, service_id: str) -> Any:
        return await self._get(f"/api/v1/services/{service_id}/traffic-policies/")

    async def get_traffic_policy(self, service_id: str, policy_id: str) -> Any:
        return await self._get(f"/api/v1/services/{service_id}/traffic-policies/{policy_id}/")

    async def create_traffic_policy(self, service_id: str, data: dict) -> Any:
        return await self._post(f"/api/v1/services/{service_id}/traffic-policies/", data)

    async def update_traffic_policy(self, service_id: str, policy_id: str, data: dict) -> Any:
        return await self._put(f"/api/v1/services/{service_id}/traffic-policies/{policy_id}/", data)

    async def delete_traffic_policy(self, service_id: str, policy_id: str) -> None:
        await self._delete(f"/api/v1/services/{service_id}/traffic-policies/{policy_id}/")

    # --- Providers ---
    async def list_service_providers(self, service_id: str) -> Any:
        return await self._get(f"/api/v1/services/{service_id}/providers/")

    async def add_service_provider(self, service_id: str, data: dict) -> Any:
        return await self._post(f"/api/v1/services/{service_id}/providers/", data)

    async def remove_service_provider(self, service_id: str, provider_id: str) -> None:
        await self._delete(f"/api/v1/services/{service_id}/providers/{provider_id}/")

    async def list_account_providers(self) -> Any:
        return await self._get("/api/v1/account-providers/")

    async def get_account_provider(self, provider_id: str) -> Any:
        return await self._get(f"/api/v1/account-providers/{provider_id}/")

    async def create_account_provider(self, data: dict) -> Any:
        return await self._post("/api/v1/account-providers/", data)

    async def update_account_provider(self, provider_id: str, data: dict) -> Any:
        return await self._put(f"/api/v1/account-providers/{provider_id}/", data)

    async def delete_account_provider(self, provider_id: str) -> None:
        await self._delete(f"/api/v1/account-providers/{provider_id}/")

    # --- Health & Performance ---
    async def list_health_checks(self, service_id: str) -> Any:
        return await self._get(f"/api/v1/services/{service_id}/health-checks/")

    async def get_health_check(self, service_id: str, check_id: str) -> Any:
        return await self._get(f"/api/v1/services/{service_id}/health-checks/{check_id}/")

    async def create_health_check(self, service_id: str, data: dict) -> Any:
        return await self._post(f"/api/v1/services/{service_id}/health-checks/", {**data, "service": service_id})

    async def update_health_check(self, service_id: str, check_id: str, data: dict) -> Any:
        return await self._put(f"/api/v1/services/{service_id}/health-checks/{check_id}/", {**data, "service": service_id})

    async def delete_health_check(self, service_id: str, check_id: str) -> None:
        await self._delete(f"/api/v1/services/{service_id}/health-checks/{check_id}/")

    async def list_performance_checks(self, service_id: str) -> Any:
        return await self._get(f"/api/v1/services/{service_id}/performance-checks/")

    async def get_performance_check(self, service_id: str, check_id: str) -> Any:
        return await self._get(f"/api/v1/services/{service_id}/performance-checks/{check_id}/")

    async def create_performance_check(self, service_id: str, data: dict) -> Any:
        return await self._post(f"/api/v1/services/{service_id}/performance-checks/", {**data, "service": service_id})

    async def update_performance_check(self, service_id: str, check_id: str, data: dict) -> Any:
        return await self._put(f"/api/v1/services/{service_id}/performance-checks/{check_id}/", {**data, "service": service_id})

    async def delete_performance_check(self, service_id: str, check_id: str) -> None:
        await self._delete(f"/api/v1/services/{service_id}/performance-checks/{check_id}/")

    # --- Analytics ---
    async def get_traffic_stats(self, service_ids: list[str], start_time: int, end_time: int) -> Any:
        params = {"startTime": start_time, "endTime": end_time}
        ids = ",".join(service_ids)
        return await self._get(f"/api/v2/traffic/overtime/{ids}", params=params)

    # --- Alerts & Certificates ---
    async def list_alerts(self) -> Any:
        return await self._get("/api/v1/alerts/")

    async def list_certificates(self) -> Any:
        return await self._get("/api/v1/certificates/")

    async def get_certificate(self, certificate_id: str) -> Any:
        return await self._get(f"/api/v1/certificates/{certificate_id}/")

    async def create_certificate(self, data: dict) -> Any:
        return await self._post("/api/v1/certificates/", data)

    async def update_certificate(self, certificate_id: str, data: dict) -> Any:
        return await self._put(f"/api/v1/certificates/{certificate_id}/", data)

    async def delete_certificate(self, certificate_id: str) -> None:
        await self._delete(f"/api/v1/certificates/{certificate_id}/")

    async def _post_no_content(self, path: str, body: dict) -> None:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(
                f"{IORIVER_API_BASE}{path}",
                headers=self._headers,
                json=body,
            )
            self._raise_for_status(response)

    # --- Cache Purge ---
    async def get_purge_history(self, service_id: str, start_time: int, end_time: int) -> Any:
        params = {"start_time": start_time, "end_time": end_time}
        return await self._get(f"/api/v1/purges/{service_id}", params=params)

    async def purge_cache(self, service_id: str, urls: list[str]) -> None:
        await self._post_no_content(f"/api/v1/purges/{service_id}/purge", {"patterns": urls})

    async def purge_cache_tags(self, service_id: str, tags: list[str]) -> None:
        await self._post_no_content(f"/api/v1/purges/{service_id}/purge-cache-tags", {"tags": tags})

    async def purge_all(self, service_id: str) -> None:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(
                f"{IORIVER_API_BASE}/api/v1/purges/{service_id}/purge-all",
                headers=self._headers,
            )
            self._raise_for_status(response)

    # --- Audit Logs ---
    async def list_audit_logs(
        self,
        start: int,
        end: int,
        types: list[str] | None = None,
        names: list[str] | None = None,
        scopes: list[str] | None = None,
        page: int = 1,
        newest_first: bool = True,
        include_raw: bool = False,
    ) -> Any:
        if start >= end:
            raise ValueError("start must be before end")
        if page < 1:
            raise ValueError("page must be 1 or greater")
        params: list[tuple[str, Any]] = [
            ("startTime", start), ("endTime", end), ("page", page), ("desc", str(newest_first).lower()),
        ]
        for name, values in (("types", types), ("names", names), ("scopes", scopes)):
            if values:
                params.append((name, ",".join(values)))
        response = await self._get("/api/v1/auth/account/audit-logs/", params=params)
        count = response.get("count", 0)
        page_size = response.get("limit") or 10
        return {
            "count": count,
            "page": page,
            "page_size": page_size,
            "has_more": page * page_size < count,
            "entries": [summarize_entry(entry, include_raw) for entry in response.get("list") or []],
            "filter_options": {key: response.get(key) or [] for key in ("types", "names", "scopes")},
        }

    # --- WAF Security Analytics ---
    @staticmethod
    def _build_waf_params(start: int, end: int | None, filters: list[dict]) -> list[tuple[str, Any]]:
        params: list[tuple[str, Any]] = [("start", start)]
        if end is not None:
            params.append(("end", end))
        params.extend(build_filter_params(filters))
        return params

    async def get_security_requests_overtime(
        self,
        service_id: str,
        start: int,
        end: int | None,
        granularity: str,
        tz_offset: int,
        filters: list[dict],
    ) -> Any:
        params = self._build_waf_params(start, end, filters)
        params.append(("granularity", granularity))
        params.append(("tz_offset", tz_offset))
        return await self._get(f"/api/v1/events/waf/analytics/{service_id}/requests-overtime", params=params)

    async def get_security_top_stats(
        self,
        service_id: str,
        start: int,
        end: int | None,
        filters: list[dict],
    ) -> Any:
        params = self._build_waf_params(start, end, filters)
        return await self._get(f"/api/v1/events/waf/analytics/{service_id}/top-stats", params=params)

    async def get_security_sampled_logs(
        self,
        service_id: str,
        start: int,
        end: int | None,
        filters: list[dict],
        max_limit: int = 100,
    ) -> Any:
        if not 1 <= max_limit <= 1000:
            raise ValueError("max_limit must be between 1 and 1000")
        params = self._build_waf_params(start, end, filters)
        params.append(("max_limit", max_limit))
        return await self._get(f"/api/v1/events/waf/analytics/{service_id}/sampled-logs", params=params)

    # --- Traffic Analytics ---
    @staticmethod
    def _build_traffic_params(
        start: int,
        end: int | None,
        filters: list[dict],
        granularity: str | None = None,
        measure_type: str | None = None,
    ) -> list[tuple[str, Any]]:
        """Build the query for traffic-reporting-service; endpoints that ignore granularity or measureType omit them."""
        params: list[tuple[str, Any]] = [("start", start)]
        if end is not None:
            params.append(("end", end))
        if granularity is not None:
            params.append(("granularity", granularity))
        if measure_type is not None:
            params.append(("measureType", measure_type))
        params.extend(build_traffic_filter_params(filters))
        return params

    async def get_traffic_analytics_overtime(
        self,
        service_id: str,
        start: int,
        end: int | None,
        granularity: str,
        measure_type: str,
        tz_offset: int | None,
        filters: list[dict],
    ) -> Any:
        validate_granularity(granularity)
        validate_measure_type(measure_type)
        validate_overtime_points(start, end, granularity)
        params = self._build_traffic_params(start, end, filters, granularity, measure_type)
        if tz_offset is not None:
            params.append(("tz_offset", tz_offset))
        return await self._get(f"/api/v1/advanced_stats/{service_id}/traffic-overtime", params=params)

    async def get_traffic_analytics_top_stats(
        self,
        service_id: str,
        start: int,
        end: int | None,
        measure_type: str,
        filters: list[dict],
    ) -> Any:
        validate_measure_type(measure_type)
        params = self._build_traffic_params(start, end, filters, measure_type=measure_type)
        return await self._get(f"/api/v1/advanced_stats/{service_id}/top-stats", params=params)

    async def get_traffic_analytics_sampled_logs(
        self,
        service_id: str,
        start: int,
        end: int | None,
        filters: list[dict],
    ) -> Any:
        params = self._build_traffic_params(start, end, filters)
        return await self._get(f"/api/v1/advanced_stats/{service_id}/sampled-logs", params=params)

    async def get_traffic_top_values(
        self,
        service_id: str,
        start: int,
        end: int | None,
        top_field: str,
        num_tops: int,
        measure_type: str,
        filters: list[dict],
    ) -> Any:
        validate_top_field(top_field)
        validate_measure_type(measure_type)
        if not 1 <= num_tops <= 100:
            raise ValueError("num_tops must be between 1 and 100")
        params = self._build_traffic_params(start, end, filters, measure_type=measure_type)
        params.extend([("topField", top_field), ("numTops", num_tops)])
        return await self._get(f"/api/v1/advanced_stats/{service_id}/specific-top-stats", params=params)

    async def get_traffic_by_country(
        self,
        service_id: str,
        start: int,
        end: int | None,
        measure_type: str,
        filters: list[dict],
    ) -> Any:
        validate_measure_type(measure_type)
        params = self._build_traffic_params(start, end, filters, measure_type=measure_type)
        return await self._get(f"/api/v1/advanced_stats/{service_id}/traffic-by-country", params=params)

    # --- Traffic Events ---
    async def get_traffic_events_for_service(
        self,
        service_id: str,
        start: int | None = None,
        end: int | None = None,
        locations: str | None = None,
        providers: str | None = None,
        codes: str | None = None,
        severities: str | None = None,
    ) -> Any:
        params = {k: v for k, v in {
            "start": start, "end": end, "locations": locations,
            "providers": providers, "codes": codes, "severities": severities,
        }.items() if v is not None}
        return await self._get(f"/api/v1/aggregated-events/service/{service_id}", params=params or None)

    async def get_traffic_events_for_account(
        self,
        account_id: str,
        start: int | None = None,
        end: int | None = None,
        locations: str | None = None,
        providers: str | None = None,
        codes: str | None = None,
        severities: str | None = None,
    ) -> Any:
        params = {k: v for k, v in {
            "start": start, "end": end, "locations": locations,
            "providers": providers, "codes": codes, "severities": severities,
        }.items() if v is not None}
        return await self._get(f"/api/v1/aggregated-events/account/{account_id}", params=params or None)

    # --- Service Config (current / draft) ---
    async def get_current_service_config(self, service_id: str) -> Any:
        return await self._get(f"/api/v1/services/{service_id}/current_service_config/")

    async def get_draft_service_config(self, service_id: str) -> dict | None:
        drafts = await self._get(f"/api/v1/services/{service_id}/service-config-drafts/")
        return drafts[0] if drafts else None

    async def list_service_config_versions(self, service_id: str) -> Any:
        return await self._get(f"/api/v1/services/{service_id}/service-configs/")

    async def save_draft(self, service_id: str, config_json: dict, parent_version: int) -> Any:
        """Create the draft, or update it if one already exists."""
        return await self._post(
            f"/api/v1/services/{service_id}/service-config-drafts/",
            {"config_json": config_json, "parent_version": parent_version},
        )

    async def deploy_draft(self, service_id: str) -> Any:
        return await self._post(f"/api/v1/services/{service_id}/service-config-drafts/deploy/", {})

    async def discard_draft(self, service_id: str) -> None:
        await self._delete(f"/api/v1/services/{service_id}/service-config-drafts/")

    async def get_draft_status(self, service_id: str) -> dict:
        """Describe the pending draft, including which top-level config sections differ from the live config."""
        draft = await self.get_draft_service_config(service_id)
        if not draft:
            return {"has_draft": False}
        current = await self.get_current_service_config(service_id)
        draft_config, current_config = draft["config_json"], current["config_json"]
        changed = sorted(
            key for key in draft_config.keys() | current_config.keys()
            if draft_config.get(key) != current_config.get(key)
        )
        return {
            "has_draft": True,
            "draft_version": draft["version"],
            "parent_version": draft["parent_version"],
            "description": draft.get("description"),
            "changed_sections": changed,
        }

    async def _load_working_config(self, service_id: str) -> tuple[dict, int, bool]:
        """Return (config_json, parent_version, is_draft), preferring the pending draft."""
        draft = await self.get_draft_service_config(service_id)
        if draft:
            return draft["config_json"], draft["parent_version"], True
        current = await self.get_current_service_config(service_id)
        return current["config_json"], current["version"], False

    # --- Behaviors (stored in service config; writes are saved to the draft) ---
    async def list_behaviors(self, service_id: str) -> Any:
        config_json, _, is_draft = await self._load_working_config(service_id)
        behaviors = config_json.get("behaviors") or {}
        return {
            "is_draft": is_draft,
            "default": behaviors.get("default"),
            "all_match": behaviors.get("all_match") or [],
        }

    async def get_behavior(self, service_id: str, behavior_id: str) -> Any:
        config_json, _, is_draft = await self._load_working_config(service_id)
        behaviors = config_json.get("behaviors") or {}
        index = self._locate_behavior(behaviors, behavior_id)
        behavior = behaviors["default"] if index == _DEFAULT_BEHAVIOR else behaviors["all_match"][index]
        return {"is_draft": is_draft, "behavior": behavior}

    async def create_behavior(self, service_id: str, data: dict, position: int | None = None) -> Any:
        self._validate_conditional_behavior(data)
        name = data["name"]
        new_behavior = {"name": name, "condition": data["condition"], "action": data["action"]}

        def mutate(behaviors: dict) -> None:
            all_match = behaviors["all_match"]
            self._ensure_unique_name(all_match, name)
            insert_item(all_match, new_behavior, position)

        saved = await self._save_behaviors(service_id, mutate)
        return {
            "draft_saved": True,
            "behavior": next(b for b in saved.get("all_match", []) if b.get("name") == name),
        }

    async def update_behavior(self, service_id: str, behavior_id: str, data: dict) -> Any:
        def mutate(behaviors: dict) -> None:
            index = self._locate_behavior(behaviors, behavior_id)
            if index == _DEFAULT_BEHAVIOR:
                if "action" not in data:
                    raise ValueError("The default behavior requires an 'action'")
                behaviors["default"] = {"uuid": behavior_id, "action": data["action"]}
                return
            self._validate_conditional_behavior(data)
            others = [b for i, b in enumerate(behaviors["all_match"]) if i != index]
            self._ensure_unique_name(others, data["name"])
            behaviors["all_match"][index] = {
                "uuid": behavior_id,
                "name": data["name"],
                "condition": data["condition"],
                "action": data["action"],
            }

        saved = await self._save_behaviors(service_id, mutate)
        candidates = [saved.get("default"), *saved.get("all_match", [])]
        return {
            "draft_saved": True,
            "behavior": next(b for b in candidates if b and b.get("uuid") == behavior_id),
        }

    async def delete_behavior(self, service_id: str, behavior_id: str) -> Any:
        def mutate(behaviors: dict) -> None:
            index = self._locate_behavior(behaviors, behavior_id)
            if index == _DEFAULT_BEHAVIOR:
                raise ValueError("The default behavior cannot be deleted")
            del behaviors["all_match"][index]

        await self._save_behaviors(service_id, mutate)
        return {"draft_saved": True, "deleted": behavior_id}

    async def _save_behaviors(self, service_id: str, mutate: Callable[[dict], None]) -> dict:
        """Apply `mutate` to the working behaviors and save the result as the draft."""
        def apply(config_json: dict) -> None:
            behaviors = config_json.setdefault("behaviors", {})
            if behaviors.get("all_match") is None:
                behaviors["all_match"] = []
            mutate(behaviors)

        saved = await self._modify_config(service_id, apply)
        return saved.get("behaviors") or {}

    async def _modify_config(self, service_id: str, mutate: Callable[[dict], None]) -> dict:
        """Apply `mutate` to the working config_json, save it as the draft and return the saved config_json."""
        config_json, parent_version, _ = await self._load_working_config(service_id)
        mutate(config_json)
        saved = await self.save_draft(service_id, config_json, parent_version)
        return saved.get("config_json") or {}

    @staticmethod
    def _locate_behavior(behaviors: dict, behavior_id: str) -> int:
        """Return the index in all_match, or _DEFAULT_BEHAVIOR if it is the default behavior."""
        if (behaviors.get("default") or {}).get("uuid") == behavior_id:
            return _DEFAULT_BEHAVIOR
        for index, behavior in enumerate(behaviors.get("all_match") or []):
            if behavior.get("uuid") == behavior_id:
                return index
        raise ValueError(f"Behavior {behavior_id} not found")

    @staticmethod
    def _validate_conditional_behavior(data: dict) -> None:
        missing = [key for key in ("name", "condition", "action") if key not in data]
        if missing:
            raise ValueError(f"Behavior is missing required fields: {', '.join(missing)}")
        if str(data["name"]).lower() == "default":
            raise ValueError("Behavior name cannot be 'default'")

    @staticmethod
    def _ensure_unique_name(behaviors: list[dict], name: str) -> None:
        if any(b.get("name") == name for b in behaviors):
            raise ValueError(f"A behavior named '{name}' already exists")

    # --- Domains, Origins, Origin Sets, Origin Probes (stored in service config; writes are saved to the draft) ---
    async def list_domains(self, service_id: str) -> Any:
        return await self._list_items(service_id, DOMAIN)

    async def get_domain(self, service_id: str, domain_id: str) -> Any:
        return await self._get_item(service_id, DOMAIN, domain_id)

    async def create_domain(self, service_id: str, data: dict) -> Any:
        return await self._create_item(service_id, DOMAIN, data)

    async def update_domain(self, service_id: str, domain_id: str, data: dict) -> Any:
        return await self._update_item(service_id, DOMAIN, domain_id, data)

    async def delete_domain(self, service_id: str, domain_id: str) -> Any:
        return await self._delete_item(service_id, DOMAIN, domain_id)

    async def list_origins(self, service_id: str) -> Any:
        return await self._list_items(service_id, ORIGIN)

    async def get_origin(self, service_id: str, origin_id: str) -> Any:
        return await self._get_item(service_id, ORIGIN, origin_id)

    async def create_origin(self, service_id: str, data: dict) -> Any:
        return await self._create_item(service_id, ORIGIN, data)

    async def update_origin(self, service_id: str, origin_id: str, data: dict) -> Any:
        return await self._update_item(service_id, ORIGIN, origin_id, data)

    async def delete_origin(self, service_id: str, origin_id: str) -> Any:
        return await self._delete_item(service_id, ORIGIN, origin_id)

    async def list_origin_sets(self, service_id: str) -> Any:
        return await self._list_items(service_id, ORIGIN_SET)

    async def get_origin_set(self, service_id: str, origin_set_id: str) -> Any:
        return await self._get_item(service_id, ORIGIN_SET, origin_set_id)

    async def create_origin_set(self, service_id: str, data: dict) -> Any:
        return await self._create_item(service_id, ORIGIN_SET, data)

    async def update_origin_set(self, service_id: str, origin_set_id: str, data: dict) -> Any:
        return await self._update_item(service_id, ORIGIN_SET, origin_set_id, data)

    async def delete_origin_set(self, service_id: str, origin_set_id: str) -> Any:
        return await self._delete_item(service_id, ORIGIN_SET, origin_set_id)

    async def list_origin_probes(self, service_id: str) -> Any:
        return await self._list_items(service_id, ORIGIN_PROBE)

    async def get_origin_probe(self, service_id: str, probe_id: str) -> Any:
        return await self._get_item(service_id, ORIGIN_PROBE, probe_id)

    async def create_origin_probe(self, service_id: str, data: dict) -> Any:
        return await self._create_item(service_id, ORIGIN_PROBE, data)

    async def update_origin_probe(self, service_id: str, probe_id: str, data: dict) -> Any:
        return await self._update_item(service_id, ORIGIN_PROBE, probe_id, data)

    async def delete_origin_probe(self, service_id: str, probe_id: str) -> Any:
        return await self._delete_item(service_id, ORIGIN_PROBE, probe_id)

    async def _list_items(self, service_id: str, resource: Resource) -> dict:
        config_json, _, is_draft = await self._load_working_config(service_id)
        extras = resource.list_extras(config_json) if resource.list_extras else {}
        return {"is_draft": is_draft, **extras, resource.name: get_items(config_json, resource)}

    async def _get_item(self, service_id: str, resource: Resource, item_id: str) -> dict:
        config_json, _, is_draft = await self._load_working_config(service_id)
        items = get_items(config_json, resource)
        return {"is_draft": is_draft, resource.kind: items[find_index(items, item_id, resource.kind)]}

    async def _create_item(
        self, service_id: str, resource: Resource, data: dict, position: int | None = None
    ) -> dict:
        resource.check(data)
        new_item = {k: v for k, v in data.items() if k != "uuid"}
        existing_ids: set[str] = set()

        def mutate(config_json: dict) -> None:
            items = ensure_items(config_json, resource)
            existing_ids.update(str(item.get("uuid")) for item in items)
            resource.ensure_unique(items, new_item)
            insert_item(items, new_item, position)

        saved = await self._modify_config(service_id, mutate)
        return {"draft_saved": True, resource.kind: find_created(get_items(saved, resource), existing_ids)}

    async def _update_item(self, service_id: str, resource: Resource, item_id: str, data: dict) -> dict:
        resource.check(data)

        def mutate(config_json: dict) -> None:
            items = ensure_items(config_json, resource)
            index = find_index(items, item_id, resource.kind)
            resource.ensure_unique([item for i, item in enumerate(items) if i != index], data)
            items[index] = {**data, "uuid": items[index]["uuid"]}

        saved = await self._modify_config(service_id, mutate)
        saved_items = get_items(saved, resource)
        return {"draft_saved": True, resource.kind: saved_items[find_index(saved_items, item_id, resource.kind)]}

    async def _delete_item(self, service_id: str, resource: Resource, item_id: str) -> dict:
        def mutate(config_json: dict) -> None:
            items = ensure_items(config_json, resource)
            index = find_index(items, item_id, resource.kind)
            referrers = resource.referrers(config_json, str(item_id)) if resource.referrers else []
            if referrers:
                raise ValueError(describe_referrers(resource, item_id, referrers))
            del items[index]

        await self._modify_config(service_id, mutate)
        return {"draft_saved": True, "deleted": item_id}

    # --- Config sections (read from the draft if one exists, otherwise the live config) ---
    async def list_geo_restrictions(self, service_id: str) -> Any:
        return await self._read_section(service_id, "geo_restriction", lambda config: config.get("geo_restriction"))

    async def set_geo_restriction(self, service_id: str, mode: str, countries: list[str]) -> Any:
        codes = validate_geo_restriction(mode, countries)
        saved = await self._modify_config(
            service_id, lambda config: config.update(geo_restriction={"mode": mode, "countries": codes})
        )
        return {"draft_saved": True, "geo_restriction": saved.get("geo_restriction")}

    async def remove_geo_restriction(self, service_id: str) -> Any:
        await self._modify_config(service_id, lambda config: config.update(geo_restriction=None))
        return {"draft_saved": True, "geo_restriction": None}

    async def list_protocol_configs(self, service_id: str) -> Any:
        return await self._read_section(service_id, "protocol", lambda config: config.get("protocol"))

    async def update_protocol_config(self, service_id: str, changes: dict) -> Any:
        """Change only the given protocol fields; the others keep their current value."""
        changes = validate_protocol_changes(changes)

        def mutate(config_json: dict) -> None:
            protocol = config_json.get("protocol") or {}
            config_json["protocol"] = {**protocol, **changes}

        saved = await self._modify_config(service_id, mutate)
        return {"draft_saved": True, "protocol": saved.get("protocol")}

    async def list_url_signing_keys(self, service_id: str) -> Any:
        return await self._read_section(service_id, "signed_urls_keys", lambda config: config.get("signed_urls_keys") or [])

    async def _read_section(self, service_id: str, name: str, extract: Callable[[dict], Any]) -> dict:
        config_json, _, is_draft = await self._load_working_config(service_id)
        return {"is_draft": is_draft, name: extract(config_json)}

    # --- Log destinations and edge-compute functions (stored in service config; writes are saved to the draft) ---
    async def list_log_destinations(self, service_id: str) -> Any:
        return await self._list_items(service_id, LOG_DESTINATION)

    async def get_log_destination(self, service_id: str, destination_id: str) -> Any:
        return await self._get_item(service_id, LOG_DESTINATION, destination_id)

    async def create_log_destination(self, service_id: str, data: dict) -> Any:
        return await self._create_item(service_id, LOG_DESTINATION, data)

    async def update_log_destination(self, service_id: str, destination_id: str, data: dict) -> Any:
        return await self._update_item(service_id, LOG_DESTINATION, destination_id, data)

    async def delete_log_destination(self, service_id: str, destination_id: str) -> Any:
        return await self._delete_item(service_id, LOG_DESTINATION, destination_id)

    async def list_edge_compute_functions(self, service_id: str) -> Any:
        return await self._list_items(service_id, USER_COMPUTE)

    async def get_edge_compute_function(self, service_id: str, function_id: str) -> Any:
        return await self._get_item(service_id, USER_COMPUTE, function_id)

    async def create_edge_compute_function(self, service_id: str, data: dict) -> Any:
        return await self._create_item(service_id, USER_COMPUTE, data)

    async def update_edge_compute_function(self, service_id: str, function_id: str, data: dict) -> Any:
        return await self._update_item(service_id, USER_COMPUTE, function_id, data)

    async def delete_edge_compute_function(self, service_id: str, function_id: str) -> Any:
        return await self._delete_item(service_id, USER_COMPUTE, function_id)

    # --- WAF rules (stored in service config under waf.custom / waf.rate_limit; writes are saved to the draft) ---
    async def list_waf_custom_rules(self, service_id: str) -> Any:
        return await self._list_items(service_id, WAF_CUSTOM_RULE)

    async def get_waf_custom_rule(self, service_id: str, rule_id: str) -> Any:
        return await self._get_item(service_id, WAF_CUSTOM_RULE, rule_id)

    async def create_waf_custom_rule(self, service_id: str, data: dict, position: int | None = None) -> Any:
        return await self._create_item(service_id, WAF_CUSTOM_RULE, data, position)

    async def update_waf_custom_rule(self, service_id: str, rule_id: str, data: dict) -> Any:
        return await self._update_item(service_id, WAF_CUSTOM_RULE, rule_id, data)

    async def delete_waf_custom_rule(self, service_id: str, rule_id: str) -> Any:
        return await self._delete_item(service_id, WAF_CUSTOM_RULE, rule_id)

    async def list_waf_rate_limit_rules(self, service_id: str) -> Any:
        return await self._list_items(service_id, WAF_RATE_LIMIT_RULE)

    async def get_waf_rate_limit_rule(self, service_id: str, rule_id: str) -> Any:
        return await self._get_item(service_id, WAF_RATE_LIMIT_RULE, rule_id)

    async def create_waf_rate_limit_rule(self, service_id: str, data: dict, position: int | None = None) -> Any:
        return await self._create_item(service_id, WAF_RATE_LIMIT_RULE, data, position)

    async def update_waf_rate_limit_rule(self, service_id: str, rule_id: str, data: dict) -> Any:
        return await self._update_item(service_id, WAF_RATE_LIMIT_RULE, rule_id, data)

    async def delete_waf_rate_limit_rule(self, service_id: str, rule_id: str) -> Any:
        return await self._delete_item(service_id, WAF_RATE_LIMIT_RULE, rule_id)

    # --- WAF Tuning (separate service; decisions are applied live, they are not part of the config draft) ---
    async def get_waf_learning_level(self, service_id: str) -> Any:
        return await self._get(f"/api/v1/events/waf/tuning/{service_id}/learning-level")

    async def list_waf_tuning_suggestions(self, service_id: str) -> Any:
        suggestions = await self._tuning_suggestions(service_id)
        return {"suggestions": [s for s in suggestions if s.get("decision") == _NO_DECISION]}

    async def list_waf_tuning_decisions(self, service_id: str) -> Any:
        suggestions = await self._tuning_suggestions(service_id)
        return {"decisions": [s for s in suggestions if s.get("decision") != _NO_DECISION]}

    async def decide_waf_tuning_suggestion(self, service_id: str, suggestion_id: int, decision: str) -> Any:
        if decision not in _DECISION_API_VALUES:
            raise ValueError(f"decision must be one of: {', '.join(_DECISION_API_VALUES)}")
        suggestion = await self._find_tuning_suggestion(service_id, suggestion_id)
        if suggestion["decision"] != _NO_DECISION:
            raise ValueError(
                f"Suggestion {suggestion_id} is already decided as '{suggestion['decision']}'; undo that decision first"
            )
        await self._put_tuning_decision(service_id, suggestion_id, _DECISION_API_VALUES[decision])
        return {"decided": True, "suggestion": {**suggestion, "decision": decision}}

    async def undo_waf_tuning_decision(self, service_id: str, suggestion_id: int) -> Any:
        suggestion = await self._find_tuning_suggestion(service_id, suggestion_id)
        if suggestion["decision"] == _NO_DECISION:
            raise ValueError(f"Suggestion {suggestion_id} has no decision to undo")
        await self._put_tuning_decision(service_id, suggestion_id, _NO_DECISION)
        return {"undone": True, "suggestion": {**suggestion, "decision": _NO_DECISION}}

    async def _tuning_suggestions(self, service_id: str) -> list[dict]:
        """Return all suggestions of the service (pending and decided), with decisions in tool terms."""
        suggestions = await self._get(f"/api/v1/events/waf/tuning/{service_id}/suggestions") or []
        return [{**s, "decision": _DECISION_DISPLAY_VALUES.get(s.get("decision"), s.get("decision"))}
                for s in suggestions]

    async def _find_tuning_suggestion(self, service_id: str, suggestion_id: int) -> dict:
        """Look the suggestion up in this service's own list, so an id of another service is never sent."""
        for suggestion in await self._tuning_suggestions(service_id):
            if suggestion.get("id") == suggestion_id:
                return suggestion
        raise ValueError(
            f"Suggestion {suggestion_id} not found for this service "
            "(only suggestions updated in the last 7 days are available)"
        )

    async def _put_tuning_decision(self, service_id: str, suggestion_id: int, api_decision: str) -> None:
        try:
            await self._put(
                f"/api/v1/events/waf/tuning/{service_id}/suggestions/{suggestion_id}", {"decision": api_decision}
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code >= 500:
                # The decision is stored before providers are redeployed, so a failure may leave it applied
                raise RuntimeError(
                    f"{exc} - the decision may have been stored before the failure; "
                    "call list_waf_tuning_decisions to check its current state"
                ) from exc
            raise

    # --- Alert Channels ---
    async def list_alert_channels(self) -> Any:
        return await self._get("/api/v1/alert-channels/")

    async def test_alert(self, alert_id: str) -> None:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(
                f"{IORIVER_API_BASE}/api/v1/alerts/{alert_id}/test_sending/",
                headers=self._headers,
            )
            self._raise_for_status(response)

    # --- Account Provider Commitments ---
    async def list_account_provider_commitments(self) -> Any:
        return await self._get("/api/v1/account-provider-commitment/")
