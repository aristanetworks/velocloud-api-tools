import copy
from collections.abc import Callable
from ipaddress import IPv4Address, IPv4Network
from typing import Any, Final

import pytest
from lab_stages import STAGES, Change, edge_at, edited, readable, snapshot
from pyvelo.manage.bindings.base import Names, Read, Unrepresentable
from pyvelo.manage.bindings.bgp_get import BGP
from pyvelo.manage.load import load_documents
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.edge import Bgp, FilterRule, Neighbor
from pyvelo.manage.snapshot import EdgeWire
from schedule_helpers import HUB_AND_SPOKES

STAGE: Final = "05-hub-edge-ge4-bgp"
HUB: Final = "ut1-hub-1"


def bgp_of(modules: Any) -> Any:
    return modules["deviceSettings"]["data"]["segments"][0]["bgp"]


def changed(change: Change) -> tuple[EdgeWire, Names]:
    wire, names = edge_at(STAGE, HUB)
    return edited(wire, lambda m: change(bgp_of(m))), names


def read(wire_names: tuple[EdgeWire, Names]) -> Read[Bgp | None]:
    return readable(BGP.get(*wire_names)).get(GLOBAL_SEGMENT)


def test_the_hub_edge_reads_the_bgp_the_files_state() -> None:
    expected = (
        load_documents(HUB_AND_SPOKES).edges["ut1-hub-1"].segments[GLOBAL_SEGMENT].bgp
    )
    assert expected is not None
    assert read(edge_at(STAGE, HUB)) == expected


def test_the_hub_edge_reads_its_neighbor_and_filter_in_full() -> None:
    assert read(edge_at(STAGE, HUB)) == Bgp(
        local_as=65000,
        neighbors={
            IPv4Address("192.0.2.1"): Neighbor(remote_as=65100, inbound=("allow-dc",))
        },
        filters={
            "allow-dc": (
                FilterRule(prefix=IPv4Network("10.0.0.0/8"), action="permit"),
                FilterRule(prefix=IPv4Network("0.0.0.0/0"), action="deny"),
            )
        },
    )


def test_a_provisioned_edge_has_no_bgp() -> None:
    assert read(edge_at("04-hub-edge-provisioned", HUB)) is None


def test_no_edge_in_any_stage_has_unreadable_bgp() -> None:
    for stage in STAGES:
        found = snapshot(stage)
        names = Names.of(found)
        for wire in found.edges.values():
            assert not any(
                isinstance(read, Unrepresentable)
                for read in readable(BGP.get(wire, names)).values()
            ), stage


def test_no_profile_enables_bgp_in_any_stage() -> None:
    for stage in STAGES:
        for name, profile in snapshot(stage).profiles.items():
            data: Any = profile.modules.get("deviceSettings", {}).get("data", {})
            for entry in data.get("segments", []):
                assert not (entry.get("bgp") or {}).get("enabled"), (stage, name)


def test_bgp_enabled_without_the_edge_override_is_unrepresentable() -> None:
    def clear(bgp: Any) -> None:
        bgp["override"] = False

    assert read(changed(clear)) == Unrepresentable(
        "BGP: enabled is true but override is false; the edge does not own this BGP"
    )


def test_an_edge_on_a_profile_with_bgp_on_is_unrepresentable() -> None:
    found = snapshot("20-spoke1-css-automation")
    data: Any = found.profiles["ut1-spoke"].modules["deviceSettings"]["data"]
    data["segments"][0]["bgp"]["enabled"] = True
    assert BGP.get(found.edges["ut1-spoke-1"], Names.of(found)) == {
        GLOBAL_SEGMENT: Unrepresentable(
            "BGP comes from the profile; profile BGP is not supported yet"
        )
    }


def test_disabled_bgp_is_none() -> None:
    def disable(bgp: Any) -> None:
        bgp["enabled"] = False

    assert read(changed(disable)) is None


def test_neighbor_with_two_hops_is_unrepresentable() -> None:
    def hops(bgp: Any) -> None:
        bgp["neighbors"][0]["maxHop"] = "2"

    assert read(changed(hops)) == Unrepresentable(
        'neighbor 192.0.2.1: maxHop is "2", not "1"'
    )


def test_filter_rule_setting_a_community_is_unrepresentable() -> None:
    def community(bgp: Any) -> None:
        bgp["filters"][0]["rules"][0]["action"]["values"] = [
            {"type": "COMMUNITY", "value": "65000:1"}
        ]

    found = read(changed(community))
    assert isinstance(found, Unrepresentable)
    assert found.reason.startswith("filter 'allow-dc' rule 1: action.values is")


def test_conflicting_as_keys_are_unrepresentable() -> None:
    def conflict(bgp: Any) -> None:
        bgp["ASN"] = "65000"
        bgp["asn"] = 65001

    assert read(changed(conflict)) == Unrepresentable('ASN is "65000" but asn is 65001')


def test_a_matching_lower_case_asn_is_accepted() -> None:
    def both(bgp: Any) -> None:
        bgp["asn"] = 65000

    found = read(changed(both))
    assert isinstance(found, Bgp)
    assert found.local_as == 65000


@pytest.mark.parametrize("upper", ["absent", None])
def test_a_lower_case_asn_reads_as_the_as_when_asn_is_unset(upper: object) -> None:
    def lower_only(bgp: Any) -> None:
        if upper == "absent":
            del bgp["ASN"]
        else:
            bgp["ASN"] = upper
        bgp["asn"] = 65001

    found = read(changed(lower_only))
    assert isinstance(found, Bgp)
    assert found.local_as == 65001


@pytest.mark.parametrize("value", [" 65000", "65_000", "-65000"])
def test_an_asn_not_in_digits_is_unrepresentable(value: str) -> None:
    def spelled(bgp: Any) -> None:
        bgp["ASN"] = value

    assert read(changed(spelled)) == Unrepresentable(f'ASN is "{value}", not a number')


def test_a_lower_case_asn_not_in_digits_names_its_key() -> None:
    def lower_only(bgp: Any) -> None:
        del bgp["ASN"]
        bgp["asn"] = "65_000"

    assert read(changed(lower_only)) == Unrepresentable('asn is "65_000", not a number')


def test_a_neighbor_filter_with_no_such_filter_is_unrepresentable() -> None:
    def dangling(bgp: Any) -> None:
        bgp["neighbors"][0]["outboundFilter"]["ids"] = ["missing"]

    assert read(changed(dangling)) == Unrepresentable(
        "neighbor 192.0.2.1: outboundFilter names no filter with id 'missing'"
    )


def test_a_match_on_a_community_is_unrepresentable() -> None:
    def match(bgp: Any) -> None:
        bgp["filters"][0]["rules"][1]["match"]["type"] = "COMMUNITY"

    found = read(changed(match))
    assert isinstance(found, Unrepresentable)
    assert found.reason.startswith("filter 'allow-dc' rule 2: match: type is")


def test_an_exact_match_reads_as_exact() -> None:
    def exact(bgp: Any) -> None:
        bgp["filters"][0]["rules"][0]["match"]["exactMatch"] = True

    found = read(changed(exact))
    assert isinstance(found, Bgp)
    assert found.filters["allow-dc"][0].exact is True


def test_a_neighbor_listed_twice_is_unrepresentable() -> None:
    def twice(bgp: Any) -> None:
        bgp["neighbors"].append(copy.deepcopy(bgp["neighbors"][0]))

    assert read(changed(twice)) == Unrepresentable("neighbor 192.0.2.1: listed twice")


@pytest.mark.parametrize(
    "at",
    [
        ("holdtime",),
        ("keepalive",),
        ("connectedRoutes",),
        ("aggregation",),
        ("networks",),
        ("enableGracefulRestart",),
        ("defaultRoute",),
        ("defaultRoute", "enabled"),
        ("defaultRoute", "defaultRouteFilterIds"),
        ("ospf",),
        ("ospf", "enabled"),
    ],
)
def test_an_absent_typical_key_reads_as_its_typical_value(at: tuple[str, ...]) -> None:
    def absent(bgp: Any) -> None:
        *parents, key = at
        for parent in parents:
            bgp = bgp[parent]
        del bgp[key]

    assert read(changed(absent)) == read(edge_at(STAGE, HUB))


@pytest.mark.parametrize("key", ["defaultRoute", "ospf"])
@pytest.mark.parametrize("value", [None, []])
def test_a_sub_block_that_is_no_object_is_unrepresentable(
    key: str, value: object
) -> None:
    def replaced(bgp: Any) -> None:
        bgp[key] = value

    found = read(changed(replaced))
    assert isinstance(found, Unrepresentable)
    assert found.reason.startswith(f"BGP: {key} is")
    assert found.reason.endswith("not an object")


@pytest.mark.parametrize("key", ["defaultRoute", "ospf"])
def test_a_sub_block_turned_on_is_unrepresentable(key: str) -> None:
    def turned_on(bgp: Any) -> None:
        bgp[key]["enabled"] = True

    found = read(changed(turned_on))
    assert isinstance(found, Unrepresentable)
    assert found.reason.startswith(f"BGP {key}: enabled is")


@pytest.mark.parametrize("key", ["holdtime", "keepalive"])
def test_a_changed_timer_is_unrepresentable(key: str) -> None:
    def timer(bgp: Any) -> None:
        bgp[key] = "5"

    found = read(changed(timer))
    assert isinstance(found, Unrepresentable)
    assert found.reason.startswith(f"BGP: {key} is")


@pytest.mark.parametrize(
    ("label", "key", "at"),
    [
        ("BGP", "neighbors", lambda bgp: bgp),
        ("BGP", "filters", lambda bgp: bgp),
        ("filter 'allow-dc'", "rules", lambda bgp: bgp["filters"][0]),
        (
            "neighbor 192.0.2.1 inboundFilter",
            "ids",
            lambda bgp: bgp["neighbors"][0]["inboundFilter"],
        ),
    ],
)
def test_a_list_that_is_no_list_is_unrepresentable(
    label: str, key: str, at: Callable[[Any], Any]
) -> None:
    def scalar(bgp: Any) -> None:
        at(bgp)[key] = "x"

    assert read(changed(scalar)) == Unrepresentable(
        f'{label}: {key} is "x", not a list'
    )


@pytest.mark.parametrize(
    ("key", "reason"),
    [
        ("inboundFilter", "inboundFilter: Input should be a valid dictionary"),
        ("neighborAS", "neighborAS: Input should be a valid string"),
    ],
)
def test_a_neighbor_of_another_shape_is_unrepresentable(key: str, reason: str) -> None:
    def null(bgp: Any) -> None:
        bgp["neighbors"][0][key] = None

    assert read(changed(null)) == Unrepresentable(f"neighbor 192.0.2.1: {reason}")


def test_a_filter_rule_with_an_unknown_key_is_unrepresentable() -> None:
    def extra(bgp: Any) -> None:
        bgp["filters"][0]["rules"][0]["id"] = "x"

    assert read(changed(extra)) == Unrepresentable(
        "filter 'allow-dc' rule 1: has key id"
    )


def test_a_repeated_profile_segment_holds_the_edge_bgp_as_repeated() -> None:
    found = snapshot("20-spoke1-css-automation")
    data: Any = found.profiles["ut1-spoke"].modules["deviceSettings"]["data"]
    data["segments"].append(copy.deepcopy(data["segments"][0]))
    assert BGP.get(found.edges["ut1-spoke-1"], Names.of(found)) == {
        GLOBAL_SEGMENT: Unrepresentable(
            "segment 'Global Segment': listed twice in device settings"
        )
    }


def test_a_neighbor_reads_a_numeric_address() -> None:
    def numeric(bgp: Any) -> None:
        bgp["neighbors"][0]["neighborIp"] = int(IPv4Address("192.0.2.1"))

    assert read(changed(numeric)) == read(edge_at(STAGE, HUB))


def test_a_filter_no_neighbor_names_reads_whatever_id_it_has() -> None:
    def unnamed(bgp: Any) -> None:
        bgp["neighbors"][0]["inboundFilter"]["ids"] = []
        bgp["filters"][0]["id"] = 7

    found = read(changed(unnamed))
    assert isinstance(found, Bgp)
    assert list(found.filters) == ["allow-dc"]
