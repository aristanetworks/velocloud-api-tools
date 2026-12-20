import pytest
from pydantic import ValidationError
from pyvelo.client import FilterError
from pyvelo.client.enums import IpVersion
from pyvelo.client.filters.report import Reported
from pyvelo.client.filters.translate import split
from pyvelo.client.schemas.enterprise import (
    EnterpriseRouteTableResult,
    GetEnterpriseRouteTable,
)
from pyvelo.core.filters import F, Filter
from pyvelo.testing import MockVcoClientFactory

from ._type_support import JsonObject, JsonValue, json_list, json_object, recorder

SPEC = GetEnterpriseRouteTable.filterable
EVERY: JsonObject = {"field": "ipVersion", "op": "is", "values": ["IPv4", "IPv6"]}
WIDENED = (F.ip_version.in_([IpVersion.IPV4, IpVersion.IPV6]),)


def _rules(filter_: Filter | None) -> list[JsonValue] | None:
    request = split(filter_, SPEC, None).request(GetEnterpriseRouteTable())
    sent = json_object(request.model_dump(mode="json", by_alias=True))
    return json_list(json_object(sent["filter"])["rules"]) if "filter" in sent else None


@pytest.mark.parametrize(
    ("filter_", "rule"),
    [
        (F.subnet == "10.0.0.0/24", ("subnet", "is", ["10.0.0.0/24"])),
        (F.subnet.contains("10.1"), ("subnet", "contains", ["10.1"])),
        (F.subnet.not_contains("10.1"), ("subnet", "notContains", ["10.1"])),
        (F.subnet.starts_with("10."), ("subnet", "startsWith", ["10."])),
        (F.subnet.ends_with("/24"), ("subnet", "endsWith", ["/24"])),
        (F.segment_id == 0, ("segmentId", "is", ["0"])),
        (F.segment_id.in_([0, 1]), ("segmentId", "is", ["0", "1"])),
        ((F.segment_id == 0) | (F.segment_id == 1), ("segmentId", "is", ["0", "1"])),
    ],
)
def test_a_vco_condition_is_sent_with_every_ip_version(
    filter_: Filter, rule: tuple[str, str, list[str]]
) -> None:
    field, op, values = rule
    assert _rules(filter_) == [{"field": field, "op": op, "values": values}, EVERY]
    report = split(filter_, SPEC, None).report
    assert (report.sent, report.widened) == ((filter_,), WIDENED)


@pytest.mark.parametrize(
    ("filter_", "values"),
    [
        (F.ip_version == IpVersion.IPV6, ["IPv6"]),
        (F.ip_version.in_([IpVersion.IPV4, IpVersion.IPV6]), ["IPv4", "IPv6"]),
        (
            (F.ip_version == IpVersion.IPV4) | (F.ip_version == IpVersion.IPV6),
            ["IPv4", "IPv6"],
        ),
    ],
)
def test_an_ip_version_condition_replaces_the_widening(
    filter_: Filter, values: list[str]
) -> None:
    assert _rules(filter_) == [{"field": "ipVersion", "op": "is", "values": values}]
    assert split(filter_, SPEC, None).report.widened == ()


def test_an_any_on_ip_version_beside_a_subnet_test_replaces_the_widening() -> None:
    either = (F.ip_version == IpVersion.IPV4) | (F.ip_version == IpVersion.IPV6)
    plan = split(F.subnet.starts_with("10.") & either, SPEC, None)
    assert _rules(F.subnet.starts_with("10.") & either) == [
        {"field": "subnet", "op": "startsWith", "values": ["10."]},
        EVERY,
    ]
    assert plan.report.widened == ()


def test_a_second_subnet_test_is_left_to_pyvelo() -> None:
    both = F.subnet.starts_with("10.") & F.subnet.contains(".1")
    plan = split(both, SPEC, None)
    assert _rules(both) == [
        {"field": "subnet", "op": "startsWith", "values": ["10."]},
        EVERY,
    ]
    assert plan.report.sent == (F.subnet.starts_with("10."),)
    assert plan.report.local == (F.subnet.contains(".1"),)


def test_conditions_on_two_fields_go_in_one_list() -> None:
    assert _rules(F.subnet.starts_with("10.") & (F.segment_id == 1)) == [
        {"field": "subnet", "op": "startsWith", "values": ["10."]},
        {"field": "segmentId", "op": "is", "values": ["1"]},
        EVERY,
    ]


@pytest.mark.parametrize(
    "filter_",
    [
        F.subnet.in_(["10.0.0.0/24", "10.0.1.0/24"]),
        (F.subnet == "10.0.0.0/24") | (F.subnet == "10.0.1.0/24"),
        F.subnet != "10.0.0.0/24",
        F.subnet.not_in(["10.0.0.0/24"]),
        F.subnet.not_starts_with("10."),
        F.subnet.not_ends_with("/24"),
        F.subnet == "",
        F.segment_id != 0,
        F.ip_version != IpVersion.IPV4,
        F.ip_version.not_in([IpVersion.IPV4]),
    ],
)
def test_tests_the_vco_answers_wrongly_are_left_to_pyvelo(filter_: Filter) -> None:
    plan = split(filter_, SPEC, None)
    assert plan.server is None
    assert plan.client is not None
    assert plan.report.local == (filter_,)
    assert plan.report.widened == ()
    assert _rules(filter_) is None


def test_no_filter_sends_no_filter_object() -> None:
    assert _rules(None) is None


@pytest.mark.parametrize("filter_", [F.subnet.is_null(), F.subnet.is_not_null()])
def test_subnet_refuses_null_tests(filter_: Filter) -> None:
    with pytest.raises(FilterError, match="does not take"):
        _ = split(filter_, SPEC, None)


@pytest.mark.parametrize(
    ("filter_", "rule"),
    [
        (
            F.route_type.in_(["STATIC", "LEARNED"]),
            ("routeType", "is", ["STATIC", "LEARNED"]),
        ),
        (
            (F.route_type == "STATIC") | (F.route_type == "LEARNED"),
            ("routeType", "is", ["STATIC", "LEARNED"]),
        ),
        (F.route_protocol == "BGP", ("routeProtocol", "is", ["BGP"])),
        (F.route_state == "REACHABLE", ("routeState", "is", ["REACHABLE"])),
        (F.route_type == "", ("routeType", "is", [""])),
        (
            F.preferred_exit_name.contains("e1"),
            ("preferredExitName", "contains", ["e1"]),
        ),
        (
            F.preferred_exit_name.starts_with("e"),
            ("preferredExitName", "startsWith", ["e"]),
        ),
    ],
)
def test_an_exit_condition_is_sent_to_the_vco(
    filter_: Filter, rule: tuple[str, str, list[str]]
) -> None:
    field, op, values = rule
    assert _rules(filter_) == [{"field": field, "op": op, "values": values}, EVERY]


@pytest.mark.parametrize(
    ("filter_", "allowed"),
    [
        (F.route_type != "STATIC", "'==', 'in'"),
        (F.route_state.not_in(["REACHABLE"]), "'==', 'in'"),
        (F.preferred_exit_name.not_in(["e1"]), "'==', 'in', 'contains', 'starts_with'"),
        (F.preferred_exit_name.ends_with("1"), "'==', 'in', 'contains', 'starts_with'"),
    ],
)
def test_an_exit_field_refuses_operators_it_does_not_take(
    filter_: Filter, allowed: str
) -> None:
    with pytest.raises(FilterError, match=f"Allowed: {allowed}$"):
        _ = split(filter_, SPEC, None)


@pytest.mark.parametrize(
    "filter_",
    [
        (F.route_type == "STATIC") | (F.subnet != "10.0.0.0/24"),
        (F.route_type == "STATIC") | (F.subnet == "10.0.0.0/24"),
    ],
)
def test_an_exit_condition_the_vco_cannot_take_is_refused(filter_: Filter) -> None:
    with pytest.raises(FilterError, match="pyvelo cannot test 'route_type'"):
        _ = split(filter_, SPEC, None)


@pytest.mark.parametrize(
    "filter_",
    [
        (F.route_type == "STATIC") & (F.route_type == "LEARNED"),
        (F.route_type == "STATIC") & (F.segment_id == 0) & (F.route_type == "x"),
        F.preferred_exit_name.contains("e") & F.preferred_exit_name.starts_with("e"),
    ],
)
def test_a_second_test_of_an_exit_field_is_refused(filter_: Filter) -> None:
    with pytest.raises(FilterError, match=r"has a second test.*Test the field once"):
        _ = split(filter_, SPEC, None)


def _entry(subnet: str, ip_version: str = "IPv4") -> JsonObject:
    return {
        "subnet": f"{subnet}:0",
        "ipVersion": ip_version,
        "preferredExits": [],
        "eligableExits": [],
    }


TABLE: JsonObject = {
    "profiles": [{"id": 1, "name": "p", "description": ""}],
    "subnets": [
        _entry("10.0.0.0/24"),
        _entry("10.0.1.0/24"),
        _entry("fd00::/64", "IPv6"),
    ],
}


def _subnets(read: Reported[EnterpriseRouteTableResult]) -> list[str]:
    return [entry.subnet.subnet for entry in read.result.subnets]


async def test_a_filter_pyvelo_tests_sends_no_filter_and_keeps_ipv6(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    client = await mock_vco_client(recorder(sent, TABLE))
    read = await client.enterprise.get_enterprise_route_table(
        GetEnterpriseRouteTable(enterprise_id=1, profiles=[1]),
        filters=F.subnet != "10.0.0.0/24",
    )
    assert sent == [{"enterpriseId": 1, "profiles": [1]}]
    assert _subnets(read) == ["10.0.1.0/24", "fd00::/64"]
    assert [p.name for p in read.result.profiles] == ["p"]
    assert read.filter_report is not None
    assert read.filter_report.local == (F.subnet != "10.0.0.0/24",)


async def test_a_vco_filter_is_sent_with_every_ip_version_and_reported(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    client = await mock_vco_client(recorder(sent, TABLE))
    read = await client.enterprise.get_enterprise_route_table(
        GetEnterpriseRouteTable(enterprise_id=1), filters=F.subnet.starts_with("10.")
    )
    assert sent[0]["filter"] == {
        "rules": [
            {"field": "subnet", "op": "startsWith", "values": ["10."]},
            EVERY,
        ]
    }
    assert len(read.result.subnets) == 3
    assert read.filter_report is not None
    assert read.filter_report.sent == (F.subnet.starts_with("10."),)
    assert read.filter_report.widened == WIDENED


async def test_no_filter_sends_none_and_reports_none(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    client = await mock_vco_client(recorder(sent, TABLE))
    read = await client.enterprise.get_enterprise_route_table(GetEnterpriseRouteTable())
    assert sent == [{}]
    assert len(read.result.subnets) == 3
    assert read.filter_report is None


async def test_an_empty_result_keeps_its_report(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(recorder([], None))
    read = await client.enterprise.get_enterprise_route_table(
        GetEnterpriseRouteTable(), filters=F.segment_id == 0
    )
    assert read.result.subnets == []
    assert read.filter_report is not None
    assert read.filter_report.sent == (F.segment_id == 0,)
    assert read.filter_report.widened == WIDENED


@pytest.mark.parametrize(
    "raw", [{"rules": [{"field": "subnet", "op": "is", "values": ["x"]}]}, {}]
)
def test_the_request_refuses_a_raw_filter(raw: JsonObject) -> None:
    with pytest.raises(ValidationError, match="Pass the filter"):
        _ = GetEnterpriseRouteTable.model_validate({"filter": raw})


def test_an_ipv6_exit_prefix_reads() -> None:
    exit_ = {"cost": 0, "exitType": "EDGE", "order": 0, "type": "CONNECTED"}
    entry = {
        "eligableExits": [{**exit_, "cidrIp": "2001:db8::", "cidrPrefix": 64}],
        "ipVersion": "IPv6",
        "preferredExits": [],
        "subnet": "2001:db8::/64:0",
    }
    result = EnterpriseRouteTableResult.model_validate({"subnets": [entry]})
    assert result.subnets[0].eligable_exits[0].cidr_prefix == 64
