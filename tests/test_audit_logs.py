# pylint: disable=too-many-positional-arguments
import json
from unittest.mock import AsyncMock

import pytest

from audit_logs import MAX_CHANGES_PER_ENTRY, MAX_VALUE_CHARS, diff_values, shorten, summarize_entry
from ioriver import IoRiverClient

SERVICE_ID = "svc-1"


def _entry(before, after, **extra) -> dict:
    return {
        "id": "a1", "created": "2026-12-10T10:00:00Z", "type": "ServiceConfig", "scope": "my-service",
        "name": "bob@example.com",
        "before": json.dumps(before) if before is not None else "",
        "after": json.dumps(after) if after is not None else "",
        **extra,
    }


class TestDiff:
    def test_scalar_and_nested_changes(self):
        changes = diff_values("", {"a": 1, "b": {"c": 1, "d": 2}}, {"a": 2, "b": {"c": 1, "d": 3}})
        assert changes == [
            {"path": "a", "change": "changed", "before": 1, "after": 2},
            {"path": "b.d", "change": "changed", "before": 2, "after": 3},
        ]

    def test_added_and_removed_keys(self):
        changes = diff_values("", {"gone": 1}, {"new": 2})
        assert changes == [
            {"path": "gone", "change": "removed", "before": 1},
            {"path": "new", "change": "added", "after": 2},
        ]

    def test_null_value_is_a_change_not_a_missing_key(self):
        assert diff_values("", {"a": None}, {"a": 1}) == [{"path": "a", "change": "changed", "before": None, "after": 1}]

    def test_uuid_lists_are_matched_by_uuid_and_labelled_by_name(self):
        before = {"origins": [{"uuid": "1", "name": "a", "host": "x"}, {"uuid": "2", "name": "b", "host": "y"}]}
        after = {"origins": [{"uuid": "1", "name": "a", "host": "z"}, {"uuid": "3", "name": "c", "host": "w"}]}
        changes = diff_values("", before, after)
        assert {"path": "origins[a].host", "change": "changed", "before": "x", "after": "z"} in changes
        assert {"path": "origins[c]", "change": "added", "after": {"uuid": "3", "name": "c", "host": "w"}} in changes
        assert any(c["path"] == "origins[b]" and c["change"] == "removed" for c in changes)

    def test_domains_are_labelled_by_domain_name(self):
        changes = diff_values("", {"domains": [{"uuid": "1", "domain": "a.com", "aliases": []}]},
                              {"domains": [{"uuid": "1", "domain": "a.com", "aliases": ["www.a.com"]}]})
        assert changes[0]["path"] == "domains[a.com].aliases"

    def test_reordered_uuid_list_is_reported(self):
        items = [{"uuid": "1", "name": "a"}, {"uuid": "2", "name": "b"}]
        changes = diff_values("", {"rules": items}, {"rules": list(reversed(items))})
        assert changes == [{"path": "rules (order)", "change": "changed", "before": None, "after": None}]

    def test_plain_lists_are_compared_whole(self):
        assert diff_values("", {"x": [1, 2]}, {"x": [1, 3]}) == [
            {"path": "x", "change": "changed", "before": [1, 2], "after": [1, 3]}
        ]
        assert not diff_values("", {"x": [1, 2]}, {"x": [1, 2]})

    def test_long_values_are_shortened(self):
        value = "x" * (MAX_VALUE_CHARS + 50)
        shortened = shorten(value)
        assert shortened.endswith(f"(truncated, {len(value)} chars)")
        assert shorten("short") == "short"


class TestSummarizeEntry:
    def test_update(self):
        result = summarize_entry(_entry({"name": "a"}, {"name": "b"}))
        assert result["action"] == "updated"
        assert result["actor"] == "bob@example.com"
        assert result["scope"] == "my-service"
        assert result["time"] == "2026-12-10T10:00:00Z"
        assert result["changes"] == [{"path": "name", "change": "changed", "before": "a", "after": "b"}]
        assert "before" not in result

    def test_create_lists_fields_as_added(self):
        result = summarize_entry(_entry(None, {"domain": "a.com"}))
        assert result["action"] == "created"
        assert result["changes"] == [{"path": "domain", "change": "added", "after": "a.com"}]

    def test_delete_lists_fields_as_removed(self):
        result = summarize_entry(_entry({"domain": "a.com"}, None))
        assert result["action"] == "deleted"
        assert result["changes"] == [{"path": "domain", "change": "removed", "before": "a.com"}]

    def test_login_event_has_no_changes(self):
        result = summarize_entry(_entry(None, None, type="Login"))
        assert result["action"] == "event"
        assert result["changes"] == []

    def test_changes_are_capped_and_flagged(self):
        after = {f"k{i}": i for i in range(MAX_CHANGES_PER_ENTRY + 5)}
        result = summarize_entry(_entry({}, after))
        assert len(result["changes"]) == MAX_CHANGES_PER_ENTRY
        assert result["total_changes"] == MAX_CHANGES_PER_ENTRY + 5
        assert result["truncated"] is True

    def test_unparseable_json_is_returned_as_text(self):
        result = summarize_entry({"id": "1", "type": "X", "before": "not json", "after": "{broken"})
        assert result["changes"] == []
        assert result["unparsed"] == {"before": "not json", "after": "{broken"}

    def test_include_raw_adds_parsed_objects(self):
        result = summarize_entry(_entry({"a": 1}, {"a": 2}), include_raw=True)
        assert result["before"] == {"a": 1}
        assert result["after"] == {"a": 2}


@pytest.fixture(name="client")
def client_fixture():
    client = IoRiverClient("Bearer tok")
    client._get = AsyncMock(return_value={
        "list": [_entry({"a": 1}, {"a": 2})], "count": 25, "limit": 10,
        "types": ["Service"], "emails": ["bob@example.com"], "names": ["bob@example.com", "ci-token"],
        "scopes": ["Account", "my-service"],
    })
    return client


class TestListAuditLogs:
    async def test_request_params(self, client):
        await client.list_audit_logs(1000, 2000)
        client._get.assert_called_once_with(
            "/api/v1/auth/account/audit-logs/",
            params=[("startTime", 1000), ("endTime", 2000), ("page", 1), ("desc", "true")],
        )

    async def test_filters_are_comma_joined_and_empty_ones_omitted(self, client):
        await client.list_audit_logs(
            1000, 2000, types=["Service", "Origin"], names=["ci-token"], scopes=[], page=2, newest_first=False)
        params = client._get.call_args.kwargs["params"]
        assert params == [
            ("startTime", 1000), ("endTime", 2000), ("page", 2), ("desc", "false"),
            ("types", "Service,Origin"), ("names", "ci-token"),
        ]

    async def test_result_shape_and_paging(self, client):
        result = await client.list_audit_logs(1000, 2000)
        assert (result["count"], result["page"], result["page_size"], result["has_more"]) == (25, 1, 10, True)
        assert result["entries"][0]["action"] == "updated"
        assert result["filter_options"] == {
            "types": ["Service"], "names": ["bob@example.com", "ci-token"], "scopes": ["Account", "my-service"],
        }

    async def test_last_page_has_no_more(self, client):
        assert (await client.list_audit_logs(1000, 2000, page=3))["has_more"] is False

    async def test_empty_response(self, client):
        client._get.return_value = {}
        result = await client.list_audit_logs(1000, 2000)
        assert result["entries"] == [] and result["count"] == 0 and result["has_more"] is False

    @pytest.mark.parametrize("start,end,page,message", [
        (2000, 1000, 1, "start must be before end"),
        (1000, 1000, 1, "start must be before end"),
        (1000, 2000, 0, "page must be 1 or greater"),
    ])
    async def test_invalid_arguments_make_no_request(self, client, start, end, page, message):
        with pytest.raises(ValueError, match=message):
            await client.list_audit_logs(start, end, page=page)
        client._get.assert_not_called()
