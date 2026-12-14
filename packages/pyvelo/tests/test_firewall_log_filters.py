import json
from pathlib import Path

import pytest
from pyvelo.client import FilterError
from pyvelo.client.filters.spec import FilterSpec
from pyvelo.client.filters.translate import split
from pyvelo.client.filters.wire import SearchWire
from pyvelo.client.schemas.firewall_log import FirewallLogEntry
from pyvelo.client.schemas.firewall_log_filter_spec import (
    HIT_REPLY_SPEC,
    ROW_REPLY_SPEC,
    firewall_log_spec,
)
from pyvelo.client.schemas.search import SearchRow
from pyvelo.core.filters import F, Filter, S

SPECS = pytest.mark.parametrize("spec", [HIT_REPLY_SPEC, ROW_REPLY_SPEC])

_HIT_ROW = SearchRow.model_validate(
    json.loads(
        (
            Path(__file__).parent / "fixtures/firewall_search/hit_reply_page.json"
        ).read_text(encoding="utf-8")
    )["data"][0]
)


def _server(filter_: Filter, spec: FilterSpec[dict[str, str]]) -> dict[str, str] | None:
    return split(filter_, spec, None).server


def test_a_text_equality_on_hit_replies_is_sent_and_tested_again() -> None:
    plan = split(F.source_ip == "10.0.0.1", HIT_REPLY_SPEC, None)
    assert plan.server == {"SOURCE_IP": '{"IS":"10.0.0.1"}'}
    assert plan.report.sent == (F.source_ip == "10.0.0.1",)
    assert plan.report.local == (F.source_ip == "10.0.0.1",)


def test_a_hit_reply_contains_is_sent_and_tested_again_ignoring_case() -> None:
    entry = FirewallLogEntry.of(_HIT_ROW, "hit")
    plan = split(F.edge_name.contains("EDGE"), HIT_REPLY_SPEC, None)
    assert plan.server == {"EDGE_NAME": '{"CONTAINS":"EDGE"}'}
    assert plan.client is not None
    assert plan.client(entry)
    missing = split(F.edge_name.contains("other"), HIT_REPLY_SPEC, None).client
    assert missing is not None
    assert not missing(entry)


def test_a_free_text_contains_on_row_replies_is_tested_by_pyvelo() -> None:
    plan = split(F.edge_name.contains("Br"), ROW_REPLY_SPEC, None)
    assert plan.server is None
    assert plan.report.local == (F.edge_name.contains("Br"),)


@SPECS
@pytest.mark.parametrize(
    ("label", "code"),
    [("CRITICAL", 11), ("MAJOR", 12), ("MINOR", 13), ("INFORMATIONAL", 14)],
)
def test_severity_is_sent_as_its_query_code_number(
    spec: FilterSpec[dict[str, str]], label: str, code: int
) -> None:
    assert _server(F.severity == label, spec) == {"SEVERITY": f'{{"IS":{code}}}'}


@SPECS
@pytest.mark.parametrize(
    ("band", "low", "high"),
    [
        ("HIGH", 1, 20),
        ("SUSPICIOUS", 21, 40),
        ("MEDIUM", 41, 60),
        ("LOW", 61, 80),
        ("TRUSTWORTHY", 81, 100),
    ],
)
def test_a_reputation_band_is_sent_as_its_score_range(
    spec: FilterSpec[dict[str, str]], band: str, low: int, high: int
) -> None:
    assert _server(F.url_reputation == band, spec) == {
        "URL_REPUTATION": f'{{"BETWEEN":[{low},{high}]}}'
    }


@SPECS
def test_unrated_has_no_score_range_so_pyvelo_tests_it(
    spec: FilterSpec[dict[str, str]],
) -> None:
    plan = split(F.url_reputation == "UNRATED", spec, None)
    assert plan.server is None
    assert plan.report.local == (F.url_reputation == "UNRATED",)


@SPECS
@pytest.mark.parametrize(
    ("field", "parameter"),
    [
        ("url_category_action", "URL_CATF_ACTION"),
        ("url_reputation_action", "URL_REPF_ACTION"),
        ("malicious_ip_action", "MALICIOUS_IP_ACTION"),
    ],
)
@pytest.mark.parametrize(
    ("label", "code"), [("ALLOW", "0"), ("MONITOR", "1"), ("DENY", "2")]
)
def test_a_filtering_action_is_sent_as_its_code_text(
    spec: FilterSpec[dict[str, str]],
    field: str,
    parameter: str,
    label: str,
    code: str,
) -> None:
    assert _server(getattr(F, field) == label, spec) == {
        parameter: f'{{"IS":"{code}"}}'
    }


@SPECS
def test_an_integer_equality_is_sent_as_a_number(
    spec: FilterSpec[dict[str, str]],
) -> None:
    assert _server(F.destination_port == 443, spec) == {
        "DESTINATION_PORT": '{"IS":443}'
    }


@SPECS
def test_engine_types_are_sent_as_their_codes_and_an_any_merges(
    spec: FilterSpec[dict[str, str]],
) -> None:
    either = F.engine_types.in_(["IDPS"]) | F.engine_types.in_(["MALICIOUS_IP"])
    assert _server(either, spec) == {"SECURITY_ENGINE_TYPE": '{"IN":[2,5]}'}


@SPECS
def test_an_any_of_one_list_value_is_sent_as_in(
    spec: FilterSpec[dict[str, str]],
) -> None:
    either = F.engine_types.in_(["IDPS"]) | F.engine_types.in_(["IDPS"])
    assert _server(either, spec) == {"SECURITY_ENGINE_TYPE": '{"IN":[2]}'}


@SPECS
def test_categories_are_sent_as_a_list(spec: FilterSpec[dict[str, str]]) -> None:
    assert _server(F.url_categories.in_([11, 12]), spec) == {
        "URL_CATEGORIES": '{"IN":[11,12]}'
    }
    assert _server(F.ip_categories.in_([3]), spec) == {"IP_CATEGORIES": '{"IN":[3]}'}


@SPECS
def test_a_list_field_condition_the_search_api_cannot_take_is_refused(
    spec: FilterSpec[dict[str, str]],
) -> None:
    with pytest.raises(FilterError):
        _ = split(
            F.engine_types.in_(["IDPS"]) | (F.destination_port == 443), spec, None
        )


@SPECS
def test_an_or_across_fields_is_tested_by_pyvelo_whole(
    spec: FilterSpec[dict[str, str]],
) -> None:
    either = (F.source_ip == "a") | (F.destination_port == 443)
    plan = split(either, spec, None)
    assert plan.server is None
    assert plan.report.local == (either,)


@SPECS
def test_an_or_across_fields_beside_a_sendable_condition_splits(
    spec: FilterSpec[dict[str, str]],
) -> None:
    either = (F.source_ip == "a") | (F.destination_port == 443)
    plan = split(either & (F.protocol == 6), spec, None)
    assert plan.server == {"PROTOCOL": '{"IS":6}'}
    assert plan.report.sent == (F.protocol == 6,)
    assert plan.report.local == (either,)
    assert plan.client is not None
    entry = FirewallLogEntry.of(_HIT_ROW, "hit")
    assert plan.client(entry) == (
        entry.source_ip == "a" or entry.destination_port == 443
    )


@SPECS
def test_conditions_on_different_fields_are_one_parameter_each(
    spec: FilterSpec[dict[str, str]],
) -> None:
    assert _server((F.protocol == 6) & (F.severity == "MINOR"), spec) == {
        "PROTOCOL": '{"IS":6}',
        "SEVERITY": '{"IS":13}',
    }


@SPECS
def test_a_second_condition_on_a_field_is_tested_by_pyvelo(
    spec: FilterSpec[dict[str, str]],
) -> None:
    plan = split((F.protocol == 6) & (F.protocol == 17), spec, None)
    assert plan.server == {"PROTOCOL": '{"IS":6}'}
    assert plan.report.local == (F.protocol == 17,)


@SPECS
@pytest.mark.parametrize(
    "filter_",
    [
        F.destination_port.between(1, 1024),
        F.destination_port >= 1024,
        F.destination_port != 443,
        F.source_ip.in_(["192.0.2.1", "192.0.2.2"]),
        F.severity != "MINOR",
        F.url_reputation.in_(["HIGH", "LOW"]),
    ],
)
def test_ranges_scalar_lists_and_label_negations_are_tested_by_pyvelo(
    spec: FilterSpec[dict[str, str]], filter_: Filter
) -> None:
    plan = split(filter_, spec, None)
    assert plan.server is None
    assert plan.report.local == (filter_,)


@pytest.mark.parametrize(
    "filter_",
    [
        F.domain_name != "a.example",
        F.domain_name.not_contains("a"),
        F.domain_name.starts_with("a"),
        F.domain_name.ends_with("a"),
        F.source_ip.is_null(),
        F.source_ip.is_not_null(),
        F.action_taken != "DENY",
    ],
)
def test_hit_replies_send_no_operator_they_would_drop(filter_: Filter) -> None:
    plan = split(filter_, HIT_REPLY_SPEC, None)
    assert plan.server is None
    assert plan.report.local == (filter_,)


def test_hit_replies_send_only_what_they_honour() -> None:
    for field_ in HIT_REPLY_SPEC.fields:
        assert field_.server_ops is not None or field_.vco_only, field_.name
        assert set(field_.server_ops or {"in"}) <= {"==", "contains", "in"}


@pytest.mark.parametrize(
    ("filter_", "sent"),
    [
        (F.source_ip != "192.0.2.1", {"SOURCE_IP": '{"IS_NOT":"192.0.2.1"}'}),
        (F.source_ip.starts_with("192."), {"SOURCE_IP": '{"STARTS_WITH":"192."}'}),
        (
            F.destination_ip.not_ends_with(".1"),
            {"DESTINATION_IP": '{"NOT_ENDS_WITH":".1"}'},
        ),
        (F.source_ip.contains("0.2"), {"SOURCE_IP": '{"CONTAINS":"0.2"}'}),
        (F.edge_logical_id.is_null(), {"EDGE_LOGICAL_ID": '{"IS_NULL":""}'}),
        (F.rule_id.is_not_null(), {"RULE_ID": '{"IS_NOT_NULL":""}'}),
        (F.segment_logical_id != "s", {"SEGMENT_LOGICAL_ID": '{"IS_NOT":"s"}'}),
        (F.action_taken == "DENY", {"ACTION_TAKEN": '{"IS":"DENY"}'}),
        (F.action_taken != "DENY", {"ACTION_TAKEN": '{"IS_NOT":"DENY"}'}),
    ],
)
def test_row_replies_send_caseless_text_with_the_matching_operator(
    filter_: Filter, sent: dict[str, str]
) -> None:
    plan = split(filter_, ROW_REPLY_SPEC, None)
    assert plan.server == sent
    assert plan.report.local == ()


@pytest.mark.parametrize(
    "filter_",
    [
        F.edge_logical_id.contains("0000"),
        F.rule_id.starts_with("r"),
        F.edge_name == "Branch",
        F.domain_name.is_null(),
        F.verdict == "allowed",
    ],
)
def test_row_replies_leave_logical_id_patterns_and_free_text_to_pyvelo(
    filter_: Filter,
) -> None:
    plan = split(filter_, ROW_REPLY_SPEC, None)
    assert plan.server is None
    assert plan.report.local == (filter_,)


@SPECS
def test_a_sort_is_refused(spec: FilterSpec[dict[str, str]]) -> None:
    with pytest.raises(FilterError, match="not sortable"):
        _ = split(None, spec, None, sort=[S.destination_port.desc()])


@SPECS
def test_a_quick_search_is_refused(spec: FilterSpec[dict[str, str]]) -> None:
    with pytest.raises(FilterError, match="no quick search"):
        _ = split(None, spec, None, quick_search="x")


@SPECS
def test_text_equality_ignores_case(spec: FilterSpec[dict[str, str]]) -> None:
    entry = FirewallLogEntry.of(_HIT_ROW, "hit")
    test = split(F.edge_name == "EDGE-A", spec, None).client
    assert test is not None
    assert test(entry)


def test_each_form_has_its_spec_over_the_same_fields() -> None:
    assert firewall_log_spec("hit") is HIT_REPLY_SPEC
    assert firewall_log_spec("row") is ROW_REPLY_SPEC
    names = [field_.name for field_ in HIT_REPLY_SPEC.fields]
    assert [field_.name for field_ in ROW_REPLY_SPEC.fields] == names
    assert {"rule_version", "firewall_log_version"}.isdisjoint(names)


def test_the_search_wire_refuses_a_lowercase_operator() -> None:
    with pytest.raises(FilterError, match="uppercase"):
        _ = SearchWire({"==": "is"})


def test_the_search_wire_sends_in_only_on_a_list_parameter() -> None:
    wire = SearchWire({"==": "IS", "in": "IN"}, lists=frozenset({"L"}))
    assert wire.carries(F.L.in_([1]))
    assert not wire.carries(F.S.in_([1]))
    assert not wire.carries(F.L == 1)


def test_the_search_wire_refuses_a_repeated_parameter() -> None:
    wire = SearchWire({"==": "IS"})
    assert not wire.carries((F.P == 1) & (F.P == 2))
    with pytest.raises(FilterError, match="'P'"):
        _ = wire.encode((F.P == 1) & (F.P == 2))


def test_the_search_wire_refuses_a_bool() -> None:
    assert not SearchWire({"==": "IS"}).carries(F.P == True)  # noqa: E712
