import copy
import uuid
from unittest.mock import AsyncMock

import pytest

from ioriver import IoRiverClient

SERVICE_ID = "svc-1"
LIST_KEYS = ("domains", "origins", "origin_sets", "origin_probes", "log_destinations")

O1, O2, O3, O4 = (f"00000000-0000-0000-0000-00000000000{i}" for i in range(1, 5))
S1, S2 = "10000000-0000-0000-0000-000000000001", "10000000-0000-0000-0000-000000000002"
P1 = "20000000-0000-0000-0000-000000000001"
D1, D2 = "30000000-0000-0000-0000-000000000001", "30000000-0000-0000-0000-000000000002"
R1, R2 = "40000000-0000-0000-0000-000000000001", "40000000-0000-0000-0000-000000000002"
L1 = "50000000-0000-0000-0000-000000000001"
G1, G2, G3 = (f"60000000-0000-0000-0000-00000000000{i}" for i in range(1, 4))
C1 = "70000000-0000-0000-0000-000000000001"
CONDITION = {"or": [{"and": [{"field": "http.request.path", "operator": "begins_with", "value": "/admin"}]}]}


def _custom_origin(origin_id: str, host: str) -> dict:
    return {"uuid": origin_id, "custom_origin": {"host": host, "protocol": "HTTPS"}}


def _config() -> dict:
    return {
        "name": "svc",
        "behaviors": {
            "default": {"uuid": "d", "action": {}},
            "all_match": [{
                "uuid": "b1", "name": "to-o3", "condition": {"or": []},
                "action": {"override_origin": {"type": "origin", "target_id": O3},
                           "logs_streaming": {"destination": G1}},
            }],
        },
        "log_destinations": [
            {"uuid": G1, "name": "traffic-logs", "type": "S3", "source": "TRAFFIC"},
            {"uuid": G2, "name": "security-logs", "type": "S3", "source": "SECURITY"},
            {"uuid": G3, "name": "unused", "type": "HTTPS", "source": "TRAFFIC"},
        ],
        "compute": {"enabled": True, "user_compute": [
            {"uuid": C1, "name": "redirect-fn", "routes": ["example.com/old/*"], "viewer_request": "code"},
        ]},
        "geo_restriction": {"mode": "deny", "countries": ["CN"]},
        "protocol": {"http2_enabled": True, "http3_enabled": False, "ipv6_enabled": True, "enable_websockets": False},
        "origins": [_custom_origin(O1, "a.example.com"), _custom_origin(O2, "b.example.com"),
                    _custom_origin(O3, "c.example.com"), _custom_origin(O4, "d.example.com")],
        "origin_probes": [{"uuid": P1, "name": "probe", "path": "/health"}],
        "origin_sets": [
            {"uuid": S1, "name": "primary", "origin_ids": [O1, O2], "probe_id": P1},
            {"uuid": S2, "name": "spare", "origin_ids": [O4]},
        ],
        "domains": [
            {"uuid": D1, "domain": "example.com", "aliases": [],
             "mappings": [{"uuid": "m1", "target_type": "origin_set", "target_id": S1}]},
            {"uuid": D2, "domain": "other.com", "aliases": [],
             "mappings": [{"uuid": "m2", "target_type": "origin", "target_id": O3}]},
        ],
        "waf": {
            "enabled": True,
            "logs_shipping": {"destination": G2},
            "custom": [
                {"uuid": R1, "name": "block-admin", "condition": CONDITION, "action": "block", "enabled": True},
                {"uuid": R2, "name": "allow-office", "condition": CONDITION, "action": "allow", "enabled": True},
            ],
            "rate_limit": [
                {"uuid": L1, "name": "login", "condition": CONDITION, "num_of_requests": 10,
                 "time_window_seconds": 60, "block_duration_seconds": 300, "action": "block", "enabled": True},
            ],
        },
    }


@pytest.fixture(name="client")
def client_fixture():
    """Client whose draft/current config calls are served by a fake that assigns UUIDs on save."""
    client = IoRiverClient("Bearer tok")
    client.get_draft_service_config = AsyncMock(return_value=None)
    client.get_current_service_config = AsyncMock(
        return_value={"version": 7, "parent_version": 6, "config_json": _config()}
    )

    async def fake_save(_service_id, config_json, _parent_version):
        saved = copy.deepcopy(config_json)
        lists = [saved.get(key) or [] for key in LIST_KEYS]
        lists += [(saved.get("waf") or {}).get(key) or [] for key in ("custom", "rate_limit")]
        lists.append((saved.get("compute") or {}).get("user_compute") or [])
        for items in lists:
            for item in items:
                item.setdefault("uuid", str(uuid.uuid4()))
        return {"config_json": saved}

    client.save_draft = AsyncMock(side_effect=fake_save)
    return client


def _saved_config(client: IoRiverClient) -> dict:
    return client.save_draft.call_args.args[1]


class TestReads:
    async def test_list_returns_key_and_is_draft(self, client):
        result = await client.list_origins(SERVICE_ID)
        assert result["is_draft"] is False
        assert [o["uuid"] for o in result["origins"]] == [O1, O2, O3, O4]

    async def test_get_returns_item(self, client):
        result = await client.get_origin_set(SERVICE_ID, S1)
        assert result["origin_set"]["name"] == "primary"

    async def test_get_unknown_not_found(self, client):
        with pytest.raises(ValueError, match="origin_probe nope not found"):
            await client.get_origin_probe(SERVICE_ID, "nope")

    async def test_draft_is_used_as_base(self, client):
        draft_config = _config()
        draft_config["domains"].pop()
        client.get_draft_service_config.return_value = {
            "version": 8, "parent_version": 7, "config_json": draft_config
        }
        result = await client.list_domains(SERVICE_ID)
        assert result["is_draft"] is True
        assert [d["domain"] for d in result["domains"]] == ["example.com"]
        client.get_current_service_config.assert_not_called()


class TestDomains:
    async def test_create_returns_new_uuid_and_saves_with_active_version(self, client):
        result = await client.create_domain(SERVICE_ID, {"domain": "new.com", "uuid": "ignored"})
        assert client.save_draft.call_args.args[2] == 7
        created = result["domain"]
        assert created["domain"] == "new.com"
        assert created["uuid"] not in ("ignored", D1, D2)
        assert result["draft_saved"] is True

    async def test_create_rejects_duplicate_domain_case_insensitively(self, client):
        with pytest.raises(ValueError, match="already exists"):
            await client.create_domain(SERVICE_ID, {"domain": "EXAMPLE.com"})
        client.save_draft.assert_not_called()

    async def test_create_requires_domain(self, client):
        with pytest.raises(ValueError, match="missing required fields: domain"):
            await client.create_domain(SERVICE_ID, {"aliases": []})

    async def test_update_replaces_and_keeps_uuid(self, client):
        result = await client.update_domain(SERVICE_ID, D1, {"domain": "example.com", "aliases": ["www.example.com"]})
        assert result["domain"]["uuid"] == D1
        assert result["domain"]["aliases"] == ["www.example.com"]
        assert result["domain"].get("mappings") is None

    async def test_update_rejects_name_of_other_domain(self, client):
        with pytest.raises(ValueError, match="already exists"):
            await client.update_domain(SERVICE_ID, D1, {"domain": "other.com"})

    async def test_delete_removes_domain(self, client):
        result = await client.delete_domain(SERVICE_ID, D2)
        assert [d["uuid"] for d in _saved_config(client)["domains"]] == [D1]
        assert result == {"draft_saved": True, "deleted": D2}


class TestOrigins:
    async def test_create_returns_new_uuid(self, client):
        result = await client.create_origin(SERVICE_ID, {"custom_origin": {"host": "new.example.com"}})
        assert result["origin"]["uuid"] not in (O1, O2, O3, O4)
        assert len(_saved_config(client)["origins"]) == 5

    @pytest.mark.parametrize("data", [
        {"path": "/"},
        {"custom_origin": {"host": "a"}, "s3_origin": {"host": "b"}},
    ])
    async def test_create_requires_exactly_one_origin_type(self, client, data):
        with pytest.raises(ValueError, match="exactly one of"):
            await client.create_origin(SERVICE_ID, data)
        client.save_draft.assert_not_called()

    async def test_update_keeps_uuid(self, client):
        result = await client.update_origin(SERVICE_ID, O4, {"s3_origin": {"host": "bucket.s3.amazonaws.com"}})
        assert result["origin"]["uuid"] == O4
        assert "custom_origin" not in result["origin"]

    async def test_delete_unused_origin(self, client):
        # O4 is only in the 'spare' set, so remove it from there first
        config = _config()
        config["origin_sets"][1]["origin_ids"] = []
        client.get_current_service_config.return_value = {"version": 7, "config_json": config}
        await client.delete_origin(SERVICE_ID, O4)
        assert O4 not in [o["uuid"] for o in _saved_config(client)["origins"]]

    async def test_delete_refused_lists_mapping_and_behavior_referrers(self, client):
        with pytest.raises(ValueError) as exc:
            await client.delete_origin(SERVICE_ID, O3)
        message = str(exc.value)
        assert "domain 'other.com' mapping" in message
        assert "behavior 'to-o3'" in message
        client.save_draft.assert_not_called()

    async def test_delete_refused_lists_origin_set_referrer(self, client):
        with pytest.raises(ValueError, match="origin set 'primary'"):
            await client.delete_origin(SERVICE_ID, O1)


class TestOriginSets:
    async def test_create_returns_new_uuid(self, client):
        result = await client.create_origin_set(SERVICE_ID, {"name": "new", "origin_ids": [O3]})
        assert result["origin_set"]["uuid"] not in (S1, S2)

    async def test_create_requires_name(self, client):
        with pytest.raises(ValueError, match="missing required fields: name"):
            await client.create_origin_set(SERVICE_ID, {"origin_ids": [O1]})

    async def test_update_keeps_uuid_and_replaces_origin_ids(self, client):
        result = await client.update_origin_set(SERVICE_ID, S2, {"name": "spare", "origin_ids": [O3, O4]})
        assert result["origin_set"]["uuid"] == S2
        assert result["origin_set"]["origin_ids"] == [O3, O4]

    async def test_delete_refused_when_used_by_domain_mapping(self, client):
        with pytest.raises(ValueError, match="domain 'example.com' mapping"):
            await client.delete_origin_set(SERVICE_ID, S1)

    async def test_delete_refused_when_used_by_behavior(self, client):
        config = _config()
        config["behaviors"]["default"]["action"]["override_origin"] = {"type": "origin_set", "target_id": S2}
        client.get_current_service_config.return_value = {"version": 7, "config_json": config}
        with pytest.raises(ValueError, match="the default behavior"):
            await client.delete_origin_set(SERVICE_ID, S2)

    async def test_delete_unused_set(self, client):
        await client.delete_origin_set(SERVICE_ID, S2)
        assert [s["uuid"] for s in _saved_config(client)["origin_sets"]] == [S1]


class TestOriginProbes:
    async def test_create_requires_name_and_path(self, client):
        with pytest.raises(ValueError, match="missing required fields: path"):
            await client.create_origin_probe(SERVICE_ID, {"name": "p"})

    async def test_create_returns_new_uuid(self, client):
        result = await client.create_origin_probe(SERVICE_ID, {"name": "p2", "path": "/ping"})
        assert result["origin_probe"]["uuid"] != P1

    async def test_delete_refused_when_used_by_origin_set(self, client):
        with pytest.raises(ValueError, match="origin set 'primary'"):
            await client.delete_origin_probe(SERVICE_ID, P1)
        client.save_draft.assert_not_called()

    async def test_delete_unused_probe(self, client):
        config = _config()
        config["origin_sets"][0].pop("probe_id")
        client.get_current_service_config.return_value = {"version": 7, "config_json": config}
        await client.delete_origin_probe(SERVICE_ID, P1)
        assert _saved_config(client)["origin_probes"] == []


class TestMissingLists:
    async def test_create_when_list_missing_or_null(self, client):
        client.get_current_service_config.return_value = {
            "version": 7, "config_json": {"name": "svc", "origin_probes": None}
        }
        result = await client.create_origin_probe(SERVICE_ID, {"name": "p", "path": "/"})
        assert len(_saved_config(client)["origin_probes"]) == 1
        assert result["origin_probe"]["name"] == "p"


SECTION_CONFIG = {
    "name": "svc",
    "geo_restriction": {"mode": "deny", "countries": ["CN"]},
    "log_destinations": [{"uuid": "l1", "name": "logs"}],
    "compute": {"user_compute": [{"uuid": "c1", "name": "fn", "routes": ["example.com/*"]}]},
    "protocol": {"http2_enabled": True, "http3_enabled": False},
    "signed_urls_keys": [{"uuid": "k1", "name": "key", "public_key": "pk"}],
}

SECTION_CASES = [
    ("list_geo_restrictions", "geo_restriction", SECTION_CONFIG["geo_restriction"], None),
    ("list_log_destinations", "log_destinations", SECTION_CONFIG["log_destinations"], []),
    ("list_edge_compute_functions", "user_compute", SECTION_CONFIG["compute"]["user_compute"], []),
    ("list_protocol_configs", "protocol", SECTION_CONFIG["protocol"], None),
    ("list_url_signing_keys", "signed_urls_keys", SECTION_CONFIG["signed_urls_keys"], []),
]


class TestConfigSections:
    @pytest.mark.parametrize("method,name,expected,_empty", SECTION_CASES)
    async def test_reads_live_config(self, client, method, name, expected, _empty):
        client.get_current_service_config.return_value = {"version": 7, "config_json": SECTION_CONFIG}
        result = await getattr(client, method)(SERVICE_ID)
        assert result == {"is_draft": False, name: expected}

    @pytest.mark.parametrize("method,_name,_expected,_empty", SECTION_CASES)
    async def test_prefers_draft(self, client, method, _name, _expected, _empty):
        draft_config = {"name": "svc", "geo_restriction": None, "log_destinations": [], "compute": {},
                        "protocol": {"http2_enabled": False}, "signed_urls_keys": []}
        client.get_draft_service_config.return_value = {"version": 8, "parent_version": 7, "config_json": draft_config}
        result = await getattr(client, method)(SERVICE_ID)
        assert result["is_draft"] is True
        client.get_current_service_config.assert_not_called()

    @pytest.mark.parametrize("method,name,_expected,empty", SECTION_CASES)
    async def test_missing_section_returns_empty(self, client, method, name, _expected, empty):
        client.get_current_service_config.return_value = {"version": 7, "config_json": {"name": "svc"}}
        result = await getattr(client, method)(SERVICE_ID)
        assert result == {"is_draft": False, name: empty}


def _names(config: dict, key: str) -> list[str]:
    return [rule["name"] for rule in config["waf"][key]]


class TestWafRules:
    async def test_list_returns_rules_in_order_with_waf_enabled(self, client):
        result = await client.list_waf_custom_rules(SERVICE_ID)
        assert result["is_draft"] is False
        assert result["waf_enabled"] is True
        assert [r["name"] for r in result["waf_custom_rules"]] == ["block-admin", "allow-office"]

    async def test_list_without_waf_section(self, client):
        client.get_current_service_config.return_value = {"version": 7, "config_json": {"name": "svc"}}
        assert await client.list_waf_rate_limit_rules(SERVICE_ID) == {
            "is_draft": False, "waf_enabled": False, "waf_rate_limit_rules": []
        }

    async def test_list_prefers_draft(self, client):
        draft_config = _config()
        draft_config["waf"]["custom"].pop()
        client.get_draft_service_config.return_value = {"version": 8, "parent_version": 7, "config_json": draft_config}
        result = await client.list_waf_custom_rules(SERVICE_ID)
        assert result["is_draft"] is True
        assert len(result["waf_custom_rules"]) == 1
        client.get_current_service_config.assert_not_called()

    async def test_get_rule(self, client):
        result = await client.get_waf_rate_limit_rule(SERVICE_ID, L1)
        assert result["waf_rate_limit_rule"]["name"] == "login"
        with pytest.raises(ValueError, match="waf_custom_rule nope not found"):
            await client.get_waf_custom_rule(SERVICE_ID, "nope")

    async def test_create_appends_by_default_and_returns_uuid(self, client):
        result = await client.create_waf_custom_rule(SERVICE_ID, {"name": "new", "condition": CONDITION})
        assert _names(_saved_config(client), "custom") == ["block-admin", "allow-office", "new"]
        assert result["waf_custom_rule"]["uuid"] not in (R1, R2)
        assert client.save_draft.call_args.args[2] == 7

    async def test_create_at_position(self, client):
        await client.create_waf_custom_rule(SERVICE_ID, {"name": "first", "condition": CONDITION}, position=0)
        assert _names(_saved_config(client), "custom")[0] == "first"
        await client.create_waf_rate_limit_rule(SERVICE_ID, _rate_limit("mid"), position=1)
        assert len(_saved_config(client)["waf"]["rate_limit"]) == 2

    async def test_create_rejects_bad_position(self, client):
        with pytest.raises(ValueError, match="position must be between 0 and 2"):
            await client.create_waf_custom_rule(SERVICE_ID, {"name": "x", "condition": CONDITION}, position=3)
        client.save_draft.assert_not_called()

    async def test_create_builds_missing_waf_section(self, client):
        client.get_current_service_config.return_value = {"version": 7, "config_json": {"name": "svc", "waf": None}}
        result = await client.create_waf_custom_rule(SERVICE_ID, {"name": "r", "condition": CONDITION})
        assert _names(_saved_config(client), "custom") == ["r"]
        assert result["waf_custom_rule"]["name"] == "r"

    async def test_names_are_unique_and_case_sensitive(self, client):
        with pytest.raises(ValueError, match="already exists"):
            await client.create_waf_custom_rule(SERVICE_ID, {"name": "block-admin", "condition": CONDITION})
        await client.create_waf_custom_rule(SERVICE_ID, {"name": "BLOCK-ADMIN", "condition": CONDITION})
        client.save_draft.assert_called_once()

    async def test_same_name_allowed_across_rule_types(self, client):
        await client.create_waf_rate_limit_rule(SERVICE_ID, _rate_limit("block-admin"))
        client.save_draft.assert_called_once()

    @pytest.mark.parametrize("rule,message", [
        ({"condition": CONDITION}, "missing required fields: name"),
        ({"name": "x"}, "missing required fields: condition"),
        ({"name": "x", "condition": CONDITION, "action": "ignore"}, "ignore_params must be set"),
        ({"name": "x", "condition": CONDITION, "ignore_params": {"ignore_type": "header", "value": "x"}},
         "ignore_params must be empty"),
        ({"name": "x", "condition": CONDITION, "action": "block",
          "ignore_params": {"ignore_type": "header", "value": "x"}}, "ignore_params must be empty"),
    ])
    async def test_custom_rule_validation(self, client, rule, message):
        with pytest.raises(ValueError, match=message):
            await client.create_waf_custom_rule(SERVICE_ID, rule)
        client.save_draft.assert_not_called()

    async def test_ignore_rule_with_params_is_accepted(self, client):
        rule = {"name": "x", "condition": CONDITION, "action": "ignore",
                "ignore_params": {"ignore_type": "header", "value": "x-skip"}}
        await client.create_waf_custom_rule(SERVICE_ID, rule)
        client.save_draft.assert_called_once()

    async def test_rate_limit_requires_numeric_fields(self, client):
        rule = _rate_limit("x")
        del rule["time_window_seconds"]
        with pytest.raises(ValueError, match="missing required fields: time_window_seconds"):
            await client.create_waf_rate_limit_rule(SERVICE_ID, rule)

    async def test_update_keeps_uuid_and_position(self, client):
        rule = {"name": "block-admin", "condition": CONDITION, "action": "log"}
        result = await client.update_waf_custom_rule(SERVICE_ID, R1, rule)
        assert result["waf_custom_rule"]["uuid"] == R1
        assert _saved_config(client)["waf"]["custom"][0]["action"] == "log"

    async def test_update_rejects_name_of_other_rule(self, client):
        with pytest.raises(ValueError, match="already exists"):
            await client.update_waf_custom_rule(SERVICE_ID, R1, {"name": "allow-office", "condition": CONDITION})

    async def test_update_validates_ignore_params(self, client):
        with pytest.raises(ValueError, match="ignore_params must be set"):
            await client.update_waf_custom_rule(
                SERVICE_ID, R1, {"name": "block-admin", "condition": CONDITION, "action": "ignore"})

    async def test_delete_removes_rule(self, client):
        result = await client.delete_waf_custom_rule(SERVICE_ID, R1)
        assert _names(_saved_config(client), "custom") == ["allow-office"]
        assert result == {"draft_saved": True, "deleted": R1}

    async def test_delete_rate_limit_rule(self, client):
        await client.delete_waf_rate_limit_rule(SERVICE_ID, L1)
        assert _saved_config(client)["waf"]["rate_limit"] == []

    async def test_delete_unknown_rule(self, client):
        with pytest.raises(ValueError, match="not found"):
            await client.delete_waf_rate_limit_rule(SERVICE_ID, R1)
        client.save_draft.assert_not_called()


def _rate_limit(name: str) -> dict:
    return {"name": name, "condition": CONDITION, "num_of_requests": 5,
            "time_window_seconds": 10, "block_duration_seconds": 60}


class TestLogDestinations:
    async def test_create_returns_new_uuid_and_keeps_credentials_in_request(self, client):
        data = {"name": "new", "type": "S3", "credentials": "secret", "uuid": "ignored"}
        result = await client.create_log_destination(SERVICE_ID, data)
        created = result["log_destination"]
        assert created["uuid"] not in ("ignored", G1, G2, G3)
        assert _saved_config(client)["log_destinations"][-1]["credentials"] == "secret"

    @pytest.mark.parametrize("data,message", [
        ({"type": "S3"}, "missing required fields: name"),
        ({"name": "x"}, "missing required fields: type"),
        ({"name": "traffic-logs", "type": "S3"}, "already exists"),
    ])
    async def test_create_validation(self, client, data, message):
        with pytest.raises(ValueError, match=message):
            await client.create_log_destination(SERVICE_ID, data)
        client.save_draft.assert_not_called()

    async def test_names_are_case_sensitive(self, client):
        await client.create_log_destination(SERVICE_ID, {"name": "TRAFFIC-LOGS", "type": "S3"})
        client.save_draft.assert_called_once()

    async def test_update_without_credentials_keeps_uuid(self, client):
        result = await client.update_log_destination(
            SERVICE_ID, G3, {"name": "unused", "type": "HTTPS", "source": "TRAFFIC", "anonymize_ip": True})
        assert result["log_destination"]["uuid"] == G3
        assert "credentials" not in result["log_destination"]

    async def test_update_rejects_name_of_other_destination(self, client):
        with pytest.raises(ValueError, match="already exists"):
            await client.update_log_destination(SERVICE_ID, G3, {"name": "traffic-logs", "type": "HTTPS"})

    async def test_delete_unused_destination(self, client):
        result = await client.delete_log_destination(SERVICE_ID, G3)
        assert [d["uuid"] for d in _saved_config(client)["log_destinations"]] == [G1, G2]
        assert result == {"draft_saved": True, "deleted": G3}

    async def test_delete_refused_when_used_by_behavior(self, client):
        with pytest.raises(ValueError, match=r"behavior 'to-o3' \(logs_streaming\)"):
            await client.delete_log_destination(SERVICE_ID, G1)
        client.save_draft.assert_not_called()

    async def test_delete_refused_when_used_by_waf_log_shipping(self, client):
        with pytest.raises(ValueError, match="WAF security log shipping"):
            await client.delete_log_destination(SERVICE_ID, G2)

    async def test_delete_refused_when_used_by_default_behavior(self, client):
        config = _config()
        config["behaviors"]["default"]["action"]["logs_streaming"] = {"destination": G3}
        client.get_current_service_config.return_value = {"version": 7, "config_json": config}
        with pytest.raises(ValueError, match="the default behavior"):
            await client.delete_log_destination(SERVICE_ID, G3)


class TestEdgeComputeFunctions:
    async def test_list_and_get(self, client):
        listing = await client.list_edge_compute_functions(SERVICE_ID)
        assert [f["uuid"] for f in listing["user_compute"]] == [C1]
        assert (await client.get_edge_compute_function(SERVICE_ID, C1))["edge_compute_function"]["name"] == "redirect-fn"

    async def test_create_keeps_compute_enabled_flag_and_returns_uuid(self, client):
        result = await client.create_edge_compute_function(SERVICE_ID, {"name": "fn2", "routes": ["a.com/*"]})
        assert result["edge_compute_function"]["uuid"] != C1
        saved = _saved_config(client)["compute"]
        assert saved["enabled"] is True
        assert len(saved["user_compute"]) == 2

    async def test_create_builds_missing_compute_section(self, client):
        client.get_current_service_config.return_value = {"version": 7, "config_json": {"name": "svc"}}
        await client.create_edge_compute_function(SERVICE_ID, {"name": "fn"})
        assert [f["name"] for f in _saved_config(client)["compute"]["user_compute"]] == ["fn"]

    async def test_create_requires_name(self, client):
        with pytest.raises(ValueError, match="missing required fields: name"):
            await client.create_edge_compute_function(SERVICE_ID, {"routes": []})

    async def test_update_replaces_function_and_keeps_uuid(self, client):
        result = await client.update_edge_compute_function(
            SERVICE_ID, C1, {"name": "redirect-fn", "routes": ["example.com/new/*"]})
        assert result["edge_compute_function"]["uuid"] == C1
        assert "viewer_request" not in result["edge_compute_function"]

    async def test_delete_function(self, client):
        await client.delete_edge_compute_function(SERVICE_ID, C1)
        assert _saved_config(client)["compute"]["user_compute"] == []
        assert _saved_config(client)["compute"]["enabled"] is True

    async def test_delete_unknown_function(self, client):
        with pytest.raises(ValueError, match="edge_compute_function nope not found"):
            await client.delete_edge_compute_function(SERVICE_ID, "nope")


class TestGeoRestriction:
    async def test_set_normalises_countries_and_replaces_existing(self, client):
        result = await client.set_geo_restriction(SERVICE_ID, "allow", ["us", " il ", "US"])
        assert _saved_config(client)["geo_restriction"] == {"mode": "allow", "countries": ["US", "IL"]}
        assert result["draft_saved"] is True
        assert client.save_draft.call_args.args[2] == 7

    @pytest.mark.parametrize("mode,countries,message", [
        ("block", ["US"], "mode must be one of"),
        ("deny", [], "at least one"),
        ("deny", ["USA"], "alpha-2"),
        ("deny", ["U1"], "alpha-2"),
        ("deny", [f"{a}{b}" for a in "ABCD" for b in "ABCDEF"][:21], "at most 20"),
    ])
    async def test_set_validation(self, client, mode, countries, message):
        with pytest.raises(ValueError, match=message):
            await client.set_geo_restriction(SERVICE_ID, mode, countries)
        client.save_draft.assert_not_called()

    async def test_remove_sets_null(self, client):
        result = await client.remove_geo_restriction(SERVICE_ID)
        assert _saved_config(client)["geo_restriction"] is None
        assert result == {"draft_saved": True, "geo_restriction": None}

    async def test_uses_draft_as_base(self, client):
        draft_config = _config()
        draft_config["domains"] = []
        client.get_draft_service_config.return_value = {"version": 8, "parent_version": 7, "config_json": draft_config}
        await client.set_geo_restriction(SERVICE_ID, "deny", ["CN"])
        client.get_current_service_config.assert_not_called()
        assert _saved_config(client)["domains"] == []


class TestProtocolConfig:
    async def test_partial_update_keeps_other_fields(self, client):
        result = await client.update_protocol_config(SERVICE_ID, {"http3_enabled": True})
        assert _saved_config(client)["protocol"] == {
            "http2_enabled": True, "http3_enabled": True, "ipv6_enabled": True, "enable_websockets": False,
        }
        assert result["protocol"]["http3_enabled"] is True

    async def test_update_when_protocol_missing(self, client):
        client.get_current_service_config.return_value = {"version": 7, "config_json": {"name": "svc"}}
        await client.update_protocol_config(SERVICE_ID, {"http2_enabled": False})
        assert _saved_config(client)["protocol"] == {"http2_enabled": False}

    async def test_viewer_mtls_truststore_is_a_string_field(self, client):
        await client.update_protocol_config(SERVICE_ID, {"enable_viewer_mtls": True, "viewer_mtls_truststore_id": "ts-1"})
        assert _saved_config(client)["protocol"]["viewer_mtls_truststore_id"] == "ts-1"

    @pytest.mark.parametrize("changes,message", [
        ({}, "at least one"),
        ({"http4_enabled": True}, "Unknown protocol fields: http4_enabled"),
        ({"http3_enabled": "yes"}, "http3_enabled must be true or false"),
    ])
    async def test_validation(self, client, changes, message):
        with pytest.raises(ValueError, match=message):
            await client.update_protocol_config(SERVICE_ID, changes)
        client.save_draft.assert_not_called()
