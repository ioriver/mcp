from unittest.mock import AsyncMock

import httpx
import pytest

from ioriver import IoRiverClient

SERVICE_ID = "svc-1"
BASE = f"/api/v1/events/waf/tuning/{SERVICE_ID}"


def _suggestion(suggestion_id: int, decision: str = "NONE", title: str = "/admin") -> dict:
    return {"id": suggestion_id, "service_id": SERVICE_ID, "decision": decision, "event_type": "url",
            "event_title": title, "description": "sample", "severity": "High", "count": 10 - suggestion_id}


@pytest.fixture(name="client")
def client_fixture():
    client = IoRiverClient("Bearer tok")
    client._get = AsyncMock(return_value=[
        _suggestion(1), _suggestion(2, "benign", "/health"), _suggestion(3, "malicious", "/evil"),
    ])
    client._put = AsyncMock(return_value={})
    return client


def _status_error(status: int) -> httpx.HTTPStatusError:
    request = httpx.Request("PUT", "http://x")
    return httpx.HTTPStatusError(f"{status} Error", request=request, response=httpx.Response(status, request=request))


class TestReads:
    async def test_learning_level_path(self, client):
        client._get.return_value = {"learning_level": "HighSchool"}
        assert await client.get_waf_learning_level(SERVICE_ID) == {"learning_level": "HighSchool"}
        client._get.assert_called_once_with(f"{BASE}/learning-level")

    async def test_list_suggestions_returns_only_pending(self, client):
        result = await client.list_waf_tuning_suggestions(SERVICE_ID)
        assert [s["id"] for s in result["suggestions"]] == [1]
        client._get.assert_called_once_with(f"{BASE}/suggestions")

    async def test_list_decisions_uses_legit_wording(self, client):
        result = await client.list_waf_tuning_decisions(SERVICE_ID)
        assert [(d["id"], d["decision"]) for d in result["decisions"]] == [(2, "legit"), (3, "malicious")]

    async def test_null_response_is_empty(self, client):
        client._get.return_value = None
        assert await client.list_waf_tuning_suggestions(SERVICE_ID) == {"suggestions": []}
        assert await client.list_waf_tuning_decisions(SERVICE_ID) == {"decisions": []}


class TestDecide:
    @pytest.mark.parametrize("decision,sent", [("legit", "benign"), ("malicious", "malicious")])
    async def test_sends_api_value_to_suggestion_path(self, client, decision, sent):
        result = await client.decide_waf_tuning_suggestion(SERVICE_ID, 1, decision)
        client._put.assert_called_once_with(f"{BASE}/suggestions/1", {"decision": sent})
        assert result["decided"] is True
        assert result["suggestion"]["decision"] == decision

    @pytest.mark.parametrize("decision", ["benign", "NONE", "", "maybe"])
    async def test_rejects_invalid_decision_without_any_call(self, client, decision):
        with pytest.raises(ValueError, match="decision must be one of"):
            await client.decide_waf_tuning_suggestion(SERVICE_ID, 1, decision)
        client._get.assert_not_called()
        client._put.assert_not_called()

    async def test_rejects_suggestion_not_in_this_service(self, client):
        with pytest.raises(ValueError, match="Suggestion 99 not found"):
            await client.decide_waf_tuning_suggestion(SERVICE_ID, 99, "legit")
        client._put.assert_not_called()

    async def test_rejects_already_decided_suggestion(self, client):
        with pytest.raises(ValueError, match="already decided as 'legit'"):
            await client.decide_waf_tuning_suggestion(SERVICE_ID, 2, "malicious")
        client._put.assert_not_called()

    async def test_server_error_warns_decision_may_be_stored(self, client):
        client._put.side_effect = _status_error(500)
        with pytest.raises(RuntimeError, match="may have been stored"):
            await client.decide_waf_tuning_suggestion(SERVICE_ID, 1, "legit")

    async def test_client_error_is_reraised_unchanged(self, client):
        client._put.side_effect = _status_error(403)
        with pytest.raises(httpx.HTTPStatusError):
            await client.decide_waf_tuning_suggestion(SERVICE_ID, 1, "legit")


class TestUndo:
    async def test_sends_none(self, client):
        result = await client.undo_waf_tuning_decision(SERVICE_ID, 3)
        client._put.assert_called_once_with(f"{BASE}/suggestions/3", {"decision": "NONE"})
        assert result["undone"] is True
        assert result["suggestion"]["decision"] == "NONE"

    async def test_rejects_pending_suggestion(self, client):
        with pytest.raises(ValueError, match="has no decision to undo"):
            await client.undo_waf_tuning_decision(SERVICE_ID, 1)
        client._put.assert_not_called()

    async def test_rejects_unknown_suggestion(self, client):
        with pytest.raises(ValueError, match="not found"):
            await client.undo_waf_tuning_decision(SERVICE_ID, 99)
        client._put.assert_not_called()

    async def test_server_error_warns_change_may_be_stored(self, client):
        client._put.side_effect = _status_error(502)
        with pytest.raises(RuntimeError, match="list_waf_tuning_decisions"):
            await client.undo_waf_tuning_decision(SERVICE_ID, 2)
