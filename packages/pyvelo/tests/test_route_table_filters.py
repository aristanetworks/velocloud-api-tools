import pytest
from pyvelo.client import FilterError
from pyvelo.client.enums import IpVersion
from pyvelo.client.filters.translate import split
from pyvelo.client.schemas.enterprise import GetEnterpriseRouteTable
from pyvelo.core.filters import F, Filter

SPEC = GetEnterpriseRouteTable.filterable
EVERY = {"field": "ipVersion", "op": "is", "values": ["IPv4", "IPv6"]}


def _rules(filter_: Filter | None) -> list[object] | None:
    request = split(filter_, SPEC, None).request(GetEnterpriseRouteTable())
    sent = request.model_dump(by_alias=True)
    return sent["filter"]["rules"] if "filter" in sent else None


@pytest.mark.parametrize(
    ("filter_", "rule"),
    [
        (F.subnet == "10.0.0.0/24", ("subnet", "is", ["10.0.0.0/24"])),
        (F.subnet.contains("10.1"), ("subnet", "contains", ["10.1"])),
        (F.subnet.not_contains("10.1"), ("subnet", "notContains", ["10.1"])),
        (F.subnet.starts_with("10."), ("subnet", "startsWith", ["10."])),
        (F.subnet.ends_with("/24"), ("subnet", "endsWith", ["/24"])),
        (F.segment_id == 0, ("segmentId", "is", ["0"])),
    ],
)
def test_a_vco_condition_is_sent_with_every_ip_version(
    filter_: Filter, rule: tuple[str, str, list[str]]
) -> None:
    field, op, values = rule
    assert _rules(filter_) == [{"field": field, "op": op, "values": values}, EVERY]
    assert split(filter_, SPEC, None).report.sent == (filter_,)


@pytest.mark.parametrize(
    ("filter_", "values"),
    [
        (F.ip_version == IpVersion.IPV6, ["IPv6"]),
        (F.ip_version.in_([IpVersion.IPV4, IpVersion.IPV6]), ["IPv4", "IPv6"]),
    ],
)
def test_an_ip_version_condition_replaces_the_widening(
    filter_: Filter, values: list[str]
) -> None:
    assert _rules(filter_) == [{"field": "ipVersion", "op": "is", "values": values}]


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
        F.segment_id.in_([0, 1]),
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
    assert _rules(filter_) is None


def test_no_filter_sends_no_filter_object() -> None:
    assert _rules(None) is None


@pytest.mark.parametrize("filter_", [F.subnet.is_null(), F.subnet.is_not_null()])
def test_subnet_refuses_null_tests(filter_: Filter) -> None:
    with pytest.raises(FilterError, match="does not take"):
        _ = split(filter_, SPEC, None)


@pytest.mark.parametrize(
    "filter_", [F.route_type == "STATIC", F.preferred_exit_name.not_in(["e1"])]
)
def test_undeclared_fields_are_refused_naming_the_declared(filter_: Filter) -> None:
    with pytest.raises(FilterError, match="'subnet', 'segment_id', 'ip_version'"):
        _ = split(filter_, SPEC, None)
