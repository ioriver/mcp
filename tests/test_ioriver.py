# pylint: disable=invalid-name

"""
Unit tests for IoRiverClient.

Covers:
  - Token stripping from the Authorization header
  - _raise_for_status: success, error without x-request-id, error with x-request-id
  - _build_waf_params: all operator types
  - _get / _post: correct URL, headers, params; error propagation
"""

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from ioriver import IoRiverClient, IORIVER_API_BASE

SERVICE_ID = "aaaa-bbbb-cccc"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _mock_http_client(response: MagicMock) -> MagicMock:
    """Return an httpx.AsyncClient mock that yields *response* from any call."""
    mock = MagicMock()
    mock.__aenter__ = AsyncMock(return_value=mock)
    mock.__aexit__ = AsyncMock(return_value=False)
    mock.get = AsyncMock(return_value=response)
    mock.post = AsyncMock(return_value=response)
    return mock


def _ok_response(data, status: int = 200) -> MagicMock:
    r = MagicMock()
    r.is_error = False
    r.status_code = status
    r.reason_phrase = "OK"
    r.headers = {}
    r.json.return_value = data
    return r


def _error_response(status: int, request_id: str | None = None) -> MagicMock:
    r = MagicMock()
    r.is_error = True
    r.status_code = status
    r.reason_phrase = "Error"
    r.headers = {"x-request-id": request_id} if request_id else {}
    r.request = httpx.Request("GET", f"{IORIVER_API_BASE}/test")
    return r


# ---------------------------------------------------------------------------
# Token stripping
# ---------------------------------------------------------------------------

class TestTokenStripping:
    def test_bearer_prefix_stripped(self):
        client = IoRiverClient("Bearer mytoken")
        assert client._headers["Authorization"] == "Token mytoken"

    def test_lowercase_bearer_stripped(self):
        client = IoRiverClient("bearer mytoken")
        assert client._headers["Authorization"] == "Token mytoken"

    def test_raw_token_no_prefix(self):
        client = IoRiverClient("mytoken")
        assert client._headers["Authorization"] == "Token mytoken"

    def test_extra_whitespace_stripped(self):
        client = IoRiverClient("Bearer   mytoken  ")
        assert client._headers["Authorization"] == "Token mytoken"

    def test_content_type_set(self):
        client = IoRiverClient("Bearer mytoken")
        assert client._headers["Content-Type"] == "application/json"


# ---------------------------------------------------------------------------
# _raise_for_status
# ---------------------------------------------------------------------------

class TestRaiseForStatus:
    def _response(self, status: int, headers: dict | None = None) -> httpx.Response:
        req = httpx.Request("GET", f"{IORIVER_API_BASE}/test")
        return httpx.Response(status, headers=headers or {}, request=req)

    def test_2xx_does_not_raise(self):
        IoRiverClient._raise_for_status(self._response(200))
        IoRiverClient._raise_for_status(self._response(204))

    def test_4xx_raises(self):
        with pytest.raises(httpx.HTTPStatusError):
            IoRiverClient._raise_for_status(self._response(400))

    def test_5xx_raises(self):
        with pytest.raises(httpx.HTTPStatusError):
            IoRiverClient._raise_for_status(self._response(500))

    def test_error_message_includes_status(self):
        with pytest.raises(httpx.HTTPStatusError) as exc:
            IoRiverClient._raise_for_status(self._response(403))
        assert "403" in str(exc.value)

    def test_error_without_request_id_omits_header(self):
        with pytest.raises(httpx.HTTPStatusError) as exc:
            IoRiverClient._raise_for_status(self._response(400))
        assert "x-request-id" not in str(exc.value)

    def test_error_with_request_id_included(self):
        with pytest.raises(httpx.HTTPStatusError) as exc:
            IoRiverClient._raise_for_status(self._response(400, {"x-request-id": "abc-123"}))
        assert "x-request-id: abc-123" in str(exc.value)

    def test_500_with_request_id(self):
        with pytest.raises(httpx.HTTPStatusError) as exc:
            IoRiverClient._raise_for_status(self._response(500, {"x-request-id": "xyz-999"}))
        assert "500" in str(exc.value)
        assert "x-request-id: xyz-999" in str(exc.value)


# ---------------------------------------------------------------------------
# _build_waf_params
# ---------------------------------------------------------------------------

class TestBuildWafParams:
    def test_start_always_present_and_end_optional(self):
        assert IoRiverClient._build_waf_params(1000, 2000, []) == [("start", 1000), ("end", 2000)]
        assert IoRiverClient._build_waf_params(1000, None, []) == [("start", 1000)]

    def test_eq_is_the_default_operator(self):
        p = IoRiverClient._build_waf_params(0, 1, [{"field": "action", "value": "block"}])
        assert ("action", "eq:block") in p

    @pytest.mark.parametrize("field,operator,value", [
        ("action", "neq", "allow"),
        ("country", "in", "CN,BE,PT"),
        ("method", "!in", "PUT,POST"),
        ("status_code", "gte", "400"),
        ("status_code", "lte", "499"),
        ("query_string", "contains", "test"),
        ("host", "!contains", "example"),
        ("path", "starts", "/api"),
        ("path", "!starts", "/internal"),
        ("host", "ends", ".example.com"),
        ("host", "!ends", ".test"),
    ])
    def test_operator_is_sent_as_prefix_of_the_value(self, field, operator, value):
        p = IoRiverClient._build_waf_params(0, 1, [{"field": field, "operator": operator, "value": value}])
        assert (field, f"{operator}:{value}") in p

    def test_repeated_field_is_kept_for_ranges(self):
        filters = [
            {"field": "status_code", "operator": "gte", "value": "400"},
            {"field": "status_code", "operator": "lte", "value": "499"},
        ]
        p = IoRiverClient._build_waf_params(1000, 2000, filters)
        assert p == [("start", 1000), ("end", 2000), ("status_code", "gte:400"), ("status_code", "lte:499")]

    def test_list_and_non_string_values_are_stringified(self):
        p = IoRiverClient._build_waf_params(0, 1, [
            {"field": "country", "operator": "in", "value": ["CN", "US"]},
            {"field": "asn", "value": 1001},
        ])
        assert ("country", "in:CN,US") in p
        assert ("asn", "eq:1001") in p


# ---------------------------------------------------------------------------
# _get / _post URL and param construction
# ---------------------------------------------------------------------------

class TestClientRequests:
    async def test_list_services_url(self):
        client = IoRiverClient("Bearer tok")
        mock = _mock_http_client(_ok_response([{"id": "s1"}]))
        with patch("httpx.AsyncClient", return_value=mock):
            result = await client.list_services()
        mock.get.assert_called_once_with(
            f"{IORIVER_API_BASE}/api/v1/services/",
            headers=client._headers,
            params=None,
        )
        assert result == [{"id": "s1"}]

    async def test_get_service_url(self):
        client = IoRiverClient("Bearer tok")
        mock = _mock_http_client(_ok_response({"id": SERVICE_ID}))
        with patch("httpx.AsyncClient", return_value=mock):
            await client.get_service(SERVICE_ID)
        mock.get.assert_called_once_with(
            f"{IORIVER_API_BASE}/api/v1/services/{SERVICE_ID}/",
            headers=client._headers,
            params=None,
        )

    async def test_get_traffic_stats_single_service(self):
        client = IoRiverClient("Bearer tok")
        mock = _mock_http_client(_ok_response({}))
        with patch("httpx.AsyncClient", return_value=mock):
            await client.get_traffic_stats([SERVICE_ID], 1_000_000, 2_000_000)
        mock.get.assert_called_once_with(
            f"{IORIVER_API_BASE}/api/v2/traffic/overtime/{SERVICE_ID}",
            headers=client._headers,
            params={"startTime": 1_000_000, "endTime": 2_000_000},
        )

    async def test_get_traffic_stats_multiple_services(self):
        second_id = "c6eac270-3a2b-4e5a-887e-e65c38f2739d"
        client = IoRiverClient("Bearer tok")
        mock = _mock_http_client(_ok_response({}))
        with patch("httpx.AsyncClient", return_value=mock):
            await client.get_traffic_stats([SERVICE_ID, second_id], 1_000_000, 2_000_000)
        mock.get.assert_called_once_with(
            f"{IORIVER_API_BASE}/api/v2/traffic/overtime/{SERVICE_ID},{second_id}",
            headers=client._headers,
            params={"startTime": 1_000_000, "endTime": 2_000_000},
        )

    async def test_purge_cache_post_body(self):
        client = IoRiverClient("Bearer tok")
        urls = ["https://example.com/page"]
        # purge returns 204 No Content; purge_cache does not call .json()
        mock = _mock_http_client(_ok_response(None, status=204))
        with patch("httpx.AsyncClient", return_value=mock):
            await client.purge_cache(SERVICE_ID, urls)
        mock.post.assert_called_once_with(
            f"{IORIVER_API_BASE}/api/v1/purges/{SERVICE_ID}/purge",
            headers=client._headers,
            json={"patterns": urls},
        )

    async def test_get_security_requests_overtime_params(self):
        client = IoRiverClient("Bearer tok")
        mock = _mock_http_client(_ok_response({"points": []}))
        filters = [
            {"field": "action", "value": "block"},
            {"field": "country", "operator": "in", "value": "CN,US"},
        ]
        with patch("httpx.AsyncClient", return_value=mock):
            await client.get_security_requests_overtime(SERVICE_ID, 1000, 2000, "hour", 3600000, filters)
        params = mock.get.call_args.kwargs["params"]
        assert params == [
            ("start", 1000), ("end", 2000), ("action", "eq:block"), ("country", "in:CN,US"),
            ("granularity", "hour"), ("tz_offset", 3600000),
        ]

    async def test_end_is_omitted_when_not_given(self):
        client = IoRiverClient("Bearer tok")
        mock = _mock_http_client(_ok_response({}))
        with patch("httpx.AsyncClient", return_value=mock):
            await client.get_security_top_stats(SERVICE_ID, 1000, None, [])
        assert mock.get.call_args.kwargs["params"] == [("start", 1000)]

    async def test_get_security_top_stats_url(self):
        client = IoRiverClient("Bearer tok")
        mock = _mock_http_client(_ok_response({}))
        with patch("httpx.AsyncClient", return_value=mock):
            await client.get_security_top_stats(SERVICE_ID, 1000, 2000, [])
        url = mock.get.call_args.args[0]
        assert url == f"{IORIVER_API_BASE}/api/v1/events/waf/analytics/{SERVICE_ID}/top-stats"

    async def test_get_security_sampled_logs_max_limit(self):
        client = IoRiverClient("Bearer tok")
        mock = _mock_http_client(_ok_response([]))
        with patch("httpx.AsyncClient", return_value=mock):
            await client.get_security_sampled_logs(SERVICE_ID, 1000, 2000, [], max_limit=50)
        params = mock.get.call_args.kwargs["params"]
        assert ("max_limit", 50) in params

    @pytest.mark.parametrize("max_limit", [0, 1001])
    async def test_sampled_logs_rejects_out_of_range_max_limit(self, max_limit):
        client = IoRiverClient("Bearer tok")
        mock = _mock_http_client(_ok_response([]))
        with patch("httpx.AsyncClient", return_value=mock):
            with pytest.raises(ValueError, match="max_limit"):
                await client.get_security_sampled_logs(SERVICE_ID, 1000, 2000, [], max_limit=max_limit)
        mock.get.assert_not_called()

    async def test_error_propagates_with_request_id(self):
        client = IoRiverClient("Bearer tok")
        err_response = _error_response(403, request_id="req-xyz")
        mock = _mock_http_client(err_response)
        with patch("httpx.AsyncClient", return_value=mock):
            with pytest.raises(httpx.HTTPStatusError) as exc:
                await client.list_services()
        assert "x-request-id: req-xyz" in str(exc.value)

    async def test_error_without_request_id(self):
        client = IoRiverClient("Bearer tok")
        err_response = _error_response(500)
        mock = _mock_http_client(err_response)
        with patch("httpx.AsyncClient", return_value=mock):
            with pytest.raises(httpx.HTTPStatusError) as exc:
                await client.list_services()
        assert "x-request-id" not in str(exc.value)


# ---------------------------------------------------------------------------
# Service config drafts and behaviors
# ---------------------------------------------------------------------------

DEFAULT_ID = "11111111-1111-1111-1111-111111111111"
BEHAVIOR_A = "aaaaaaaa-0000-0000-0000-000000000001"
BEHAVIOR_B = "bbbbbbbb-0000-0000-0000-000000000002"


def _config(extra: list[dict] | None = None) -> dict:
    return {
        "name": "svc",
        "behaviors": {
            "default": {"uuid": DEFAULT_ID, "action": {"cache_ttl": 60}},
            "all_match": [
                {"uuid": BEHAVIOR_A, "name": "a", "condition": {"or": []}, "action": {}},
                {"uuid": BEHAVIOR_B, "name": "b", "condition": {"or": []}, "action": {}},
                *(extra or []),
            ],
        },
    }


NEW_BEHAVIOR = {
    "name": "static",
    "condition": {"or": [{"and": [{"field": "http.request.path", "operator": "match", "value": "/static/*"}]}]},
    "action": {"cache_ttl": 300},
}


@pytest.fixture(name="behavior_client")
def behavior_client_fixture():
    """Client whose service-config reads/writes are mocked; no draft exists by default."""
    client = IoRiverClient("Bearer tok")
    client.get_draft_service_config = AsyncMock(return_value=None)
    client.get_current_service_config = AsyncMock(
        return_value={"version": 7, "parent_version": 6, "config_json": _config()}
    )

    async def echo_draft(_service_id, config_json, _parent_version):
        return {"config_json": config_json}

    client.save_draft = AsyncMock(side_effect=echo_draft)
    return client


class TestDraftRequests:
    async def test_get_draft_returns_none_when_empty(self):
        client = IoRiverClient("Bearer tok")
        mock = _mock_http_client(_ok_response([]))
        with patch("httpx.AsyncClient", return_value=mock):
            assert await client.get_draft_service_config(SERVICE_ID) is None
        assert mock.get.call_args.args[0] == f"{IORIVER_API_BASE}/api/v1/services/{SERVICE_ID}/service-config-drafts/"

    async def test_save_draft_body(self):
        client = IoRiverClient("Bearer tok")
        mock = _mock_http_client(_ok_response({}, 201))
        with patch("httpx.AsyncClient", return_value=mock):
            await client.save_draft(SERVICE_ID, {"name": "svc"}, 7)
        mock.post.assert_called_once_with(
            f"{IORIVER_API_BASE}/api/v1/services/{SERVICE_ID}/service-config-drafts/",
            headers=client._headers,
            json={"config_json": {"name": "svc"}, "parent_version": 7},
        )

    async def test_deploy_draft_url(self):
        client = IoRiverClient("Bearer tok")
        mock = _mock_http_client(_ok_response({}, 201))
        with patch("httpx.AsyncClient", return_value=mock):
            await client.deploy_draft(SERVICE_ID)
        assert mock.post.call_args.args[0] == (
            f"{IORIVER_API_BASE}/api/v1/services/{SERVICE_ID}/service-config-drafts/deploy/"
        )

    async def test_discard_draft_url(self):
        client = IoRiverClient("Bearer tok")
        mock = _mock_http_client(_ok_response(None, 204))
        mock.delete = AsyncMock(return_value=_ok_response(None, 204))
        with patch("httpx.AsyncClient", return_value=mock):
            await client.discard_draft(SERVICE_ID)
        mock.delete.assert_called_once_with(
            f"{IORIVER_API_BASE}/api/v1/services/{SERVICE_ID}/service-config-drafts/",
            headers=client._headers,
        )

    async def test_draft_status_lists_changed_sections(self):
        client = IoRiverClient("Bearer tok")
        draft_config = _config()
        draft_config["behaviors"]["all_match"].pop()
        client.get_draft_service_config = AsyncMock(
            return_value={"version": 8, "parent_version": 7, "description": "d", "config_json": draft_config}
        )
        client.get_current_service_config = AsyncMock(return_value={"version": 7, "config_json": _config()})
        status = await client.get_draft_status(SERVICE_ID)
        assert status["has_draft"] is True
        assert status["changed_sections"] == ["behaviors"]

    async def test_draft_status_without_draft(self, behavior_client):
        assert await behavior_client.get_draft_status(SERVICE_ID) == {"has_draft": False}


class TestBehaviors:
    async def test_list_reads_current_when_no_draft(self, behavior_client):
        result = await behavior_client.list_behaviors(SERVICE_ID)
        assert result["is_draft"] is False
        assert [b["uuid"] for b in result["all_match"]] == [BEHAVIOR_A, BEHAVIOR_B]

    async def test_create_appends_and_saves_draft_with_active_version(self, behavior_client):
        result = await behavior_client.create_behavior(SERVICE_ID, NEW_BEHAVIOR)
        service_id, config_json, parent_version = behavior_client.save_draft.call_args.args
        assert (service_id, parent_version) == (SERVICE_ID, 7)
        assert [b["name"] for b in config_json["behaviors"]["all_match"]] == ["a", "b", "static"]
        assert result["draft_saved"] is True
        assert result["behavior"]["name"] == "static"

    async def test_create_uses_existing_draft_as_base(self, behavior_client):
        draft_config = _config()
        draft_config["behaviors"]["all_match"].pop()
        behavior_client.get_draft_service_config.return_value = {
            "version": 8, "parent_version": 7, "config_json": draft_config
        }
        await behavior_client.create_behavior(SERVICE_ID, NEW_BEHAVIOR)
        behavior_client.get_current_service_config.assert_not_called()
        config_json = behavior_client.save_draft.call_args.args[1]
        assert [b["name"] for b in config_json["behaviors"]["all_match"]] == ["a", "static"]

    async def test_create_at_position(self, behavior_client):
        await behavior_client.create_behavior(SERVICE_ID, NEW_BEHAVIOR, position=0)
        config_json = behavior_client.save_draft.call_args.args[1]
        assert [b["name"] for b in config_json["behaviors"]["all_match"]] == ["static", "a", "b"]

    @pytest.mark.parametrize("override", [{"name": "a"}, {"name": "default"}, {"condition": None}])
    async def test_create_rejects_invalid(self, behavior_client, override):
        data = {**NEW_BEHAVIOR, **override}
        if override == {"condition": None}:
            del data["condition"]
        with pytest.raises(ValueError):
            await behavior_client.create_behavior(SERVICE_ID, data)
        behavior_client.save_draft.assert_not_called()

    async def test_create_rejects_bad_position(self, behavior_client):
        with pytest.raises(ValueError):
            await behavior_client.create_behavior(SERVICE_ID, NEW_BEHAVIOR, position=5)

    async def test_update_keeps_uuid_and_position(self, behavior_client):
        result = await behavior_client.update_behavior(SERVICE_ID, BEHAVIOR_A, NEW_BEHAVIOR)
        config_json = behavior_client.save_draft.call_args.args[1]
        first = config_json["behaviors"]["all_match"][0]
        assert first["uuid"] == BEHAVIOR_A and first["name"] == "static"
        assert result["behavior"]["uuid"] == BEHAVIOR_A

    async def test_update_allows_keeping_own_name(self, behavior_client):
        await behavior_client.update_behavior(SERVICE_ID, BEHAVIOR_A, {**NEW_BEHAVIOR, "name": "a"})
        behavior_client.save_draft.assert_called_once()

    async def test_update_rejects_name_of_other_behavior(self, behavior_client):
        with pytest.raises(ValueError):
            await behavior_client.update_behavior(SERVICE_ID, BEHAVIOR_A, {**NEW_BEHAVIOR, "name": "b"})

    async def test_update_default_only_replaces_action(self, behavior_client):
        await behavior_client.update_behavior(SERVICE_ID, DEFAULT_ID, {"action": {"cache_ttl": 5}})
        default = behavior_client.save_draft.call_args.args[1]["behaviors"]["default"]
        assert default == {"uuid": DEFAULT_ID, "action": {"cache_ttl": 5}}

    async def test_delete_removes_behavior(self, behavior_client):
        result = await behavior_client.delete_behavior(SERVICE_ID, BEHAVIOR_A)
        config_json = behavior_client.save_draft.call_args.args[1]
        assert [b["uuid"] for b in config_json["behaviors"]["all_match"]] == [BEHAVIOR_B]
        assert result == {"draft_saved": True, "deleted": BEHAVIOR_A}

    async def test_delete_default_rejected(self, behavior_client):
        with pytest.raises(ValueError, match="default"):
            await behavior_client.delete_behavior(SERVICE_ID, DEFAULT_ID)
        behavior_client.save_draft.assert_not_called()

    async def test_unknown_behavior_not_found(self, behavior_client):
        with pytest.raises(ValueError, match="not found"):
            await behavior_client.get_behavior(SERVICE_ID, "nope")
