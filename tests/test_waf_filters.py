import pytest

from waf_filters import FILTER_FIELDS, build_filter_params

UUID = "3f2b8a64-5c1e-4d7a-9b0e-1a2b3c4d5e6f"


def _one(field, value, operator=None):
    item = {"field": field, "value": value}
    if operator:
        item["operator"] = operator
    return build_filter_params([item])


class TestFields:
    @pytest.mark.parametrize("field", [
        "client_ip", "operating_system", "mitigation_source", "ja4", "subdivision", "managed_action",
        "custom_rule_id", "rate_limit_rules", "aggregated_severity", "waf_matched_parameter",
        "waf_cp_raw_incident_type", "bot_classification", "bot_name", "bot_category", "tuning_suggestion_path",
    ])
    def test_backend_fields_accepted(self, field):
        assert field in FILTER_FIELDS

    @pytest.mark.parametrize("field", ["ip", "os", "mitigation_type", "custom_rule", "rate_limiting_rule", "nope"])
    def test_old_or_unknown_names_rejected_with_valid_list(self, field):
        with pytest.raises(ValueError, match="Unknown filter field.*client_ip"):
            _one(field, "x")

    def test_unknown_operator_rejected(self):
        with pytest.raises(ValueError, match="Unknown filter operator 'like'"):
            _one("host", "x", "like")

    @pytest.mark.parametrize("item", [{"field": "host"}, {"value": "x"}])
    def test_field_and_value_required(self, item):
        with pytest.raises(ValueError, match="requires 'field' and 'value'"):
            build_filter_params([item])


class TestValueRules:
    @pytest.mark.parametrize("field", ["request_id", "custom_rule_id", "rate_limit_rule_id", "custom_rules"])
    def test_uuid_fields(self, field):
        assert _one(field, UUID) == [(field, f"eq:{UUID}")]
        with pytest.raises(ValueError, match="requires UUID values"):
            _one(field, "not-a-uuid")

    def test_uuid_list_checks_every_item(self):
        assert _one("request_id", f"{UUID},{UUID}", "in")
        with pytest.raises(ValueError, match="requires UUID values, got 'bad'"):
            _one("request_id", f"{UUID}, bad", "in")

    @pytest.mark.parametrize("field,value", [("asn", "abc"), ("status_code", "4xx")])
    def test_integer_fields(self, field, value):
        with pytest.raises(ValueError, match="requires integer values"):
            _one(field, value)

    def test_integer_fields_accept_numbers_and_in_lists(self):
        assert _one("asn", "1001") == [("asn", "eq:1001")]
        assert _one("status_code", "400,404", "in") == [("status_code", "in:400,404")]

    def test_status_code_accepts_none_but_asn_does_not(self):
        assert _one("status_code", "none") == [("status_code", "eq:none")]
        with pytest.raises(ValueError, match="requires integer values"):
            _one("asn", "none")


class TestOperatorRules:
    @pytest.mark.parametrize("field", ["custom_rules", "rate_limit_rules"])
    @pytest.mark.parametrize("operator", ["contains", "starts", "gte"])
    def test_array_fields_reject_text_and_numeric_operators(self, field, operator):
        with pytest.raises(ValueError, match="only supports operators"):
            _one(field, UUID, operator)

    @pytest.mark.parametrize("operator", ["eq", "neq", "in", "!in"])
    def test_array_fields_accept_set_operators(self, operator):
        assert _one("custom_rules", UUID, operator)

    def test_tuning_fields_are_eq_only_except_severity(self):
        assert _one("tuning_suggestion_path", "/admin") == [("tuning_suggestion_path", "eq:/admin")]
        with pytest.raises(ValueError, match="only supports the eq operator"):
            _one("tuning_suggestion_path", "/admin", "neq")
        assert _one("tuning_suggestion_severity", "high,critical", "in")
        with pytest.raises(ValueError, match="only supports operators"):
            _one("tuning_suggestion_severity", "high", "contains")
