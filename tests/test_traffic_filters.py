# pylint: disable=too-many-positional-arguments,duplicate-code
import time
from unittest.mock import AsyncMock

import pytest

from ioriver import IoRiverClient
from traffic_filters import (
    FILTER_FIELDS,
    TOP_FIELDS,
    build_traffic_filter_params,
    validate_overtime_points,
)

SERVICE_ID = "svc-1"
HOUR_MS = 3_600_000


def _one(field, value, operator=None):
    item = {"field": field, "value": value}
    if operator:
        item["operator"] = operator
    return build_traffic_filter_params([item])


class TestFields:
    @pytest.mark.parametrize("field", [
        "client_ip", "operating_system", "response_source", "subdivision", "protocol", "response_bytes",
        "query_string", "x_forwarded_for", "cmcd_buffer_length", "cmcd_object_type",
    ])
    def test_backend_fields_accepted(self, field):
        assert field in FILTER_FIELDS

    @pytest.mark.parametrize("field", ["ip", "os", "cache_status", "continent", "nope"])
    def test_old_or_unknown_names_rejected_with_valid_list(self, field):
        with pytest.raises(ValueError, match="Unknown filter field.*client_ip"):
            _one(field, "x")

    def test_default_operator_is_eq_and_repeated_fields_are_kept(self):
        params = build_traffic_filter_params([
            {"field": "country", "value": "US"},
            {"field": "status_code", "operator": "gte", "value": "500"},
            {"field": "status_code", "operator": "lte", "value": "599"},
        ])
        assert params == [("country", "eq:US"), ("status_code", "gte:500"), ("status_code", "lte:599")]

    def test_list_values_are_comma_joined(self):
        assert _one("country", ["US", "SG"], "in") == [("country", "in:US,SG")]


class TestOperatorRules:
    @pytest.mark.parametrize("field", ["host", "path", "query_string", "referer", "client_ip", "user_agent"])
    @pytest.mark.parametrize("operator", ["contains", "!starts", "ends"])
    def test_text_fields_accept_text_operators(self, field, operator):
        assert _one(field, "x", operator)

    @pytest.mark.parametrize("field", ["country", "method", "provider", "device_type", "response_source", "cmcd_startup"])
    @pytest.mark.parametrize("operator", ["contains", "starts", "gte"])
    def test_enum_fields_reject_text_and_comparison_operators(self, field, operator):
        with pytest.raises(ValueError, match="only supports operators"):
            _one(field, "x", operator)

    @pytest.mark.parametrize("field", ["status_code", "response_bytes"])
    def test_numeric_fields_accept_comparisons(self, field):
        assert _one(field, "100", "gte") and _one(field, "100", "lte")

    def test_asn_rejects_comparisons(self):
        with pytest.raises(ValueError, match="only supports operators"):
            _one("asn", "100", "gte")

    def test_status_code_rejects_text_operators(self):
        with pytest.raises(ValueError, match="only supports operators"):
            _one("status_code", "5", "contains")


class TestValueRules:
    @pytest.mark.parametrize("field", ["status_code", "asn", "response_bytes"])
    def test_integer_fields(self, field):
        assert _one(field, "100") == [(field, "eq:100")]
        assert _one(field, "none") == [(field, "eq:none")]
        with pytest.raises(ValueError, match="requires integer values"):
            _one(field, "abc")

    def test_integer_in_list_checks_every_item(self):
        assert _one("status_code", "500,502,none", "in")
        with pytest.raises(ValueError, match="got '5xx'"):
            _one("status_code", "500,5xx", "in")


class TestCmcdFields:
    def test_number_allows_comparisons(self):
        assert _one("cmcd_buffer_length", "5000", "gte") == [("cmcd_buffer_length", "gte:5000")]

    def test_group_label_with_set_operators(self):
        assert _one("cmcd_buffer_length", "very_short", "eq")
        assert _one("cmcd_deadline", "good,bad", "in")
        assert _one("cmcd_object_duration", "less_than_2s")

    @pytest.mark.parametrize("label", ["missing", "not_reported", "unknown_category"])
    def test_common_labels_accepted_for_every_cmcd_field(self, label):
        assert _one("cmcd_top_bitrate", label)

    def test_label_must_belong_to_the_field(self):
        with pytest.raises(ValueError, match="takes a number or one of"):
            _one("cmcd_buffer_length", "very_high")
        with pytest.raises(ValueError, match="takes a number or one of"):
            _one("cmcd_deadline", "medium")

    def test_numbers_and_labels_cannot_be_mixed(self):
        with pytest.raises(ValueError, match="cannot mix numbers and group labels"):
            _one("cmcd_buffer_length", "5000,short", "in")

    def test_comparison_with_a_label_is_rejected(self):
        with pytest.raises(ValueError, match="only supports gte/lte with numeric values"):
            _one("cmcd_buffer_length", "short", "gte")

    def test_text_operators_are_rejected(self):
        with pytest.raises(ValueError, match="only supports operators"):
            _one("cmcd_buffer_length", "short", "contains")


class TestRequestLimits:
    def test_points_within_limit(self):
        validate_overtime_points(0, 2000 * HOUR_MS, "hour")

    def test_too_many_points(self):
        with pytest.raises(ValueError, match="2001 data points.*maximum is 2000"):
            validate_overtime_points(0, 2001 * HOUR_MS, "hour")

    def test_end_defaults_to_now(self):
        now_ms = int(time.time() * 1000)
        validate_overtime_points(now_ms - 24 * HOUR_MS, None, "hour")
        with pytest.raises(ValueError, match="data points"):
            validate_overtime_points(now_ms - 31 * 24 * 3_600_000, None, "minute")

    def test_top_fields_include_provider_and_cmcd(self):
        assert {"provider", "path", "asn", "cmcd_deadline"} <= set(TOP_FIELDS)
        assert "ip" not in TOP_FIELDS


@pytest.fixture(name="client")
def client_fixture():
    client = IoRiverClient("Bearer tok")
    client._get = AsyncMock(return_value={})
    return client


def _path_and_params(client):
    return client._get.call_args.args[0], client._get.call_args.kwargs["params"]


class TestRequests:
    async def test_overtime_sends_granularity_measure_type_tz_and_filters(self, client):
        await client.get_traffic_analytics_overtime(
            SERVICE_ID, 1000, 2000, "hour", "bytes", 3_600_000, [{"field": "country", "operator": "in", "value": "US,SG"}])
        path, params = _path_and_params(client)
        assert path == f"/api/v1/advanced_stats/{SERVICE_ID}/traffic-overtime"
        assert params == [
            ("start", 1000), ("end", 2000), ("granularity", "hour"), ("measureType", "bytes"),
            ("country", "in:US,SG"), ("tz_offset", 3_600_000),
        ]

    async def test_overtime_omits_end_and_tz_when_not_given(self, client):
        now_ms = int(time.time() * 1000)
        await client.get_traffic_analytics_overtime(SERVICE_ID, now_ms - HOUR_MS, None, "minute", "requests", None, [])
        assert _path_and_params(client)[1] == [
            ("start", now_ms - HOUR_MS), ("granularity", "minute"), ("measureType", "requests"),
        ]

    @pytest.mark.parametrize("granularity,measure_type,message", [
        ("month", "requests", "granularity must be one of"),
        ("hour", "samples", "measure_type must be one of"),
    ])
    async def test_overtime_rejects_invalid_arguments(self, client, granularity, measure_type, message):
        with pytest.raises(ValueError, match=message):
            await client.get_traffic_analytics_overtime(SERVICE_ID, 0, HOUR_MS, granularity, measure_type, None, [])
        client._get.assert_not_called()

    async def test_overtime_rejects_too_many_points(self, client):
        with pytest.raises(ValueError, match="data points"):
            await client.get_traffic_analytics_overtime(SERVICE_ID, 0, 3000 * HOUR_MS, "hour", "requests", None, [])
        client._get.assert_not_called()

    async def test_top_stats_does_not_send_granularity(self, client):
        await client.get_traffic_analytics_top_stats(SERVICE_ID, 1000, 2000, "requests", [])
        path, params = _path_and_params(client)
        assert path == f"/api/v1/advanced_stats/{SERVICE_ID}/top-stats"
        assert params == [("start", 1000), ("end", 2000), ("measureType", "requests")]

    async def test_sampled_logs_sends_neither_granularity_nor_measure_type(self, client):
        await client.get_traffic_analytics_sampled_logs(SERVICE_ID, 1000, None, [{"field": "path", "value": "/a"}])
        path, params = _path_and_params(client)
        assert path == f"/api/v1/advanced_stats/{SERVICE_ID}/sampled-logs"
        assert params == [("start", 1000), ("path", "eq:/a")]

    async def test_filter_errors_make_no_request(self, client):
        with pytest.raises(ValueError, match="Unknown filter field 'ip'"):
            await client.get_traffic_analytics_sampled_logs(SERVICE_ID, 1000, 2000, [{"field": "ip", "value": "1.1.1.1"}])
        client._get.assert_not_called()


class TestNewTools:
    async def test_top_values_request(self, client):
        await client.get_traffic_top_values(
            SERVICE_ID, 1000, 2000, "path", 50, "bytes", [{"field": "status_code", "operator": "gte", "value": "500"}])
        path, params = _path_and_params(client)
        assert path == f"/api/v1/advanced_stats/{SERVICE_ID}/specific-top-stats"
        assert params == [
            ("start", 1000), ("end", 2000), ("measureType", "bytes"), ("status_code", "gte:500"),
            ("topField", "path"), ("numTops", 50),
        ]

    @pytest.mark.parametrize("top_field,num_tops,measure_type,message", [
        ("ip", 10, "requests", "Unknown top_field 'ip'"),
        ("path", 0, "requests", "num_tops must be between 1 and 100"),
        ("path", 101, "requests", "num_tops must be between 1 and 100"),
        ("path", 10, "samples", "measure_type must be one of"),
    ])
    async def test_top_values_validation(self, client, top_field, num_tops, measure_type, message):
        with pytest.raises(ValueError, match=message):
            await client.get_traffic_top_values(SERVICE_ID, 1000, 2000, top_field, num_tops, measure_type, [])
        client._get.assert_not_called()

    async def test_by_country_request(self, client):
        await client.get_traffic_by_country(SERVICE_ID, 1000, None, "requests", [{"field": "provider", "value": "fastly"}])
        path, params = _path_and_params(client)
        assert path == f"/api/v1/advanced_stats/{SERVICE_ID}/traffic-by-country"
        assert params == [("start", 1000), ("measureType", "requests"), ("provider", "eq:fastly")]

    async def test_by_country_rejects_invalid_measure_type(self, client):
        with pytest.raises(ValueError, match="measure_type must be one of"):
            await client.get_traffic_by_country(SERVICE_ID, 1000, 2000, "bytez", [])
