from typing import Any, Final

import pytest
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.emit import SaveStep
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json
from pyvelo.engine.objects import ObjectPlan
from pyvelo.engine.records import Context
from pyvelo.engine.save import ConfigurationPart, plan_save
from pyvelo.engine.schedule import Plan
from segment_helpers import (
    GLOBAL,
    GUEST,
    descriptor,
    firewall_entry,
    qos_entry,
    qos_rule,
)

DS: Final = "deviceSettings"
FW: Final = "firewall"
QOS: Final = "QOS"
EDGE: Final = 20
PROFILE: Final = 10
RULE: Final = {
    "name": "test",
    "match": {"sInterface": "GE1"},
    "action": {"allow_or_deny": "allow"},
}


def _units(
    *, naming: bool, overlay: str = "DISABLED", segment: int = 0, disabled: bool = False
) -> dict[str, Unit]:
    global_rules = firewall_entry(GLOBAL)
    guest_rules = firewall_entry(GUEST)
    if naming:
        guest_rules["outbound"] = [RULE, *guest_rules["outbound"]]
    row: dict[str, Json] = {"name": "GE1", "segmentId": segment, "wanOverlay": overlay}
    if disabled:
        row["disabled"] = True
    settings: Json = {
        "routedInterfaces": [row],
        "segments": [{"segment": descriptor(GLOBAL)}, {"segment": descriptor(GUEST)}],
    }
    return {
        DS: Unit(DS, 1, 1, settings, {}),
        FW: Unit(FW, 2, 1, {"segments": [global_rules, guest_rules]}, {}),
    }


def _add_rule() -> Json:
    rule: dict[str, Json] = {
        "_op": "add",
        "match": {"sInterface": "GE1"},
        "action": {"allow_or_deny": "allow"},
    }
    return {"segments": {GUEST[1]: {"outbound": {"test": rule}}}}


def test_a_rule_naming_an_interface_on_a_different_segment_is_refused() -> None:
    plan = plan_configuration(
        "edge",
        EDGE,
        _units(naming=False),
        {FW: _add_rule()},
        Facts(),
        Context(),
    )
    (found,) = refusals(plan.findings)
    assert found.rule == "reference_wrong_segment"
    assert found.data["segment"] == GUEST[0]


def test_a_guest_rule_naming_an_unbound_interface_without_overlay_is_wrong_segment() -> (  # noqa: E501 (a test's name)
    None
):
    units = _units(naming=False, segment=-1)
    plan = plan_configuration(
        "edge", EDGE, units, {FW: _add_rule()}, Facts(), Context()
    )
    (found,) = refusals(plan.findings)
    assert found.rule == "reference_wrong_segment"
    assert found.data["interface_segments"] == [0]


def test_a_stored_cross_segment_selector_is_a_warning() -> None:
    plan = plan_configuration(
        "edge",
        EDGE,
        _units(naming=True),
        {},
        Facts(),
        Context(),
    )
    (found,) = (f for f in plan.findings if f.rule == "reference_wrong_segment")
    assert found.severity == "warning"


def _profile_plan(overlay: str) -> Plan[SaveStep]:
    units = _units(naming=False, overlay=overlay)
    profile_data: Json = {
        "segments": [{"segment": descriptor(GLOBAL)}, {"segment": descriptor(GUEST)}],
        "models": {
            "edge6X0": {
                "routedInterfaces": [
                    {"name": "GE1", "segmentId": GLOBAL[0], "wanOverlay": overlay},
                ]
            }
        },
    }
    profile = ConfigurationPart(
        "profile",
        PROFILE,
        {DS: Unit(DS, 3, 1, profile_data, {}), FW: units[FW]},
        {FW: _add_rule()},
    )
    edge = ConfigurationPart(
        "edge", EDGE, units, {}, profile={DS: profile_data}, name="west"
    )
    return plan_save(
        [profile, edge],
        ObjectPlan({}, ()),
        Facts(edge_profiles={EDGE: PROFILE}, models={EDGE: "edge6X0"}),
        Context(),
    )


def _west_refusals(overlay: str, rule: str) -> None:
    plan = _profile_plan(overlay)
    broken = [f for f in refusals(plan.findings) if f.rule == rule]
    assert len(broken) == 1, plan.findings
    (found,) = broken
    assert found.data["edge"] == "west"


def test_a_profile_rule_is_judged_per_loaded_edge() -> None:
    _west_refusals("DISABLED", "reference_wrong_segment")


def test_a_profile_rule_naming_a_wan_overlay_interface_is_judged_per_loaded_edge() -> (
    None
):
    _west_refusals("AUTO_DISCOVERED", "wan_overlay_interface_global_only")


def test_moving_a_profile_port_to_another_segment_refuses_the_edge_rule() -> None:
    units = _units(naming=True)
    settings: Json = {
        "segments": [{"segment": descriptor(GLOBAL)}, {"segment": descriptor(GUEST)}],
        "models": {
            "edge6X0": {
                "routedInterfaces": [
                    {
                        "name": "GE1",
                        "segmentId": GUEST[0],
                        "wanOverlay": "DISABLED",
                    },
                ]
            }
        },
    }
    change: Json = {
        "models": {
            "edge6X0": {
                "routed_interfaces": {
                    "GE1": {"segment_id": GLOBAL[0]},
                }
            }
        }
    }
    profile = ConfigurationPart(
        "profile", PROFILE, {DS: Unit(DS, 3, 1, settings, {})}, {DS: change}
    )
    edge = ConfigurationPart(
        "edge", EDGE, units, {}, profile={DS: settings}, name="west"
    )
    facts = Facts(edge_profiles={EDGE: PROFILE}, models={EDGE: "edge6X0"})
    result = plan_save([profile, edge], ObjectPlan({}, ()), facts, Context())
    broken = [
        f for f in refusals(result.findings) if f.rule == "reference_wrong_segment"
    ]
    assert len(broken) == 1, result.findings
    assert broken[0].data["edge"] == "west"


@pytest.mark.parametrize("segment", [0, -1])
def test_a_guest_rule_naming_a_wan_overlay_interface_is_refused(segment: int) -> None:
    units = _units(naming=False, overlay="AUTO_DISCOVERED", segment=segment)
    plan = plan_configuration(
        "edge", EDGE, units, {FW: _add_rule()}, Facts(), Context()
    )
    (found,) = refusals(plan.findings)
    assert found.rule == "wan_overlay_interface_global_only"
    assert found.data["segment"] == GUEST[0]
    assert found.data["value"] == "GE1"
    assert all(f.rule != "reference_wrong_segment" for f in plan.findings)


@pytest.mark.parametrize("segment", [0, -1])
def test_a_stored_guest_rule_naming_a_wan_overlay_interface_is_a_warning(
    segment: int,
) -> None:
    units = _units(naming=True, overlay="AUTO_DISCOVERED", segment=segment)
    plan = plan_configuration("edge", EDGE, units, {}, Facts(), Context())
    assert [
        (f.rule, f.severity)
        for f in plan.findings
        if "segment" in f.rule or "overlay" in f.rule
    ] == [("wan_overlay_interface_global_only", "warning")]


def test_a_global_rule_naming_a_wan_overlay_interface_is_accepted() -> None:
    units = _units(naming=False, overlay="AUTO_DISCOVERED")
    rule: Json = {
        "_op": "add",
        "match": {"sInterface": "GE1"},
        "action": {"allow_or_deny": "allow"},
    }
    edits: Json = {FW: {"segments": {GLOBAL[1]: {"outbound": {"test": rule}}}}}
    plan = plan_configuration("edge", EDGE, units, edits, Facts(), Context())
    assert plan.findings == ()


def test_a_guest_qos_route_action_on_a_wan_overlay_interface_is_refused() -> None:
    edit: Json = {"action": {"edge2CloudRouteAction": {"interface": "GE1"}}}
    edits: Json = {QOS: {"segments": {GUEST[1]: {"rules": {"rule-0": edit}}}}}
    units = _units(naming=False, overlay="AUTO_DISCOVERED")
    qos: dict[str, Any] = {
        "segments": [qos_entry(GLOBAL), qos_entry(GUEST, rules=[qos_rule(0)])]
    }
    units[QOS] = Unit(QOS, 3, 1, qos, {})
    plan = plan_configuration("edge", EDGE, units, edits, Facts(), Context())
    (found,) = refusals(plan.findings)
    assert found.rule == "wan_overlay_interface_global_only"


def _port_forward_refusals(overlay: str, segment: int) -> list[str]:
    units = _units(naming=False, overlay=overlay, segment=segment)
    firewall: Json = {
        "segments": [firewall_entry(GLOBAL), firewall_entry(GUEST)],
        "inbound": [],
    }
    rule: Json = {
        "_op": "add",
        "match": {"dport_low": 443, "dport_high": 443, "proto": 6},
        "action": {
            "type": "port_forwarding",
            "interface": "GE1",
            "segmentId": GUEST[0],
            "nat": {"lan_ip": "192.0.2.20", "lan_port": 443},
        },
    }
    units[FW] = Unit(FW, 2, 1, firewall, {})
    edits: Json = {FW: {"inbound": {"https": rule}}}
    plan = plan_configuration("edge", EDGE, units, edits, Facts(), Context())
    return [f.rule for f in refusals(plan.findings)]


@pytest.mark.parametrize("segment", [0, -1])
def test_a_port_forward_through_a_wan_overlay_interface_into_a_segment_is_accepted(
    segment: int,
) -> None:
    assert _port_forward_refusals("AUTO_DISCOVERED", segment) == []


@pytest.mark.parametrize("segment", [0, -1])
def test_a_port_forward_through_an_interface_without_overlay_into_a_segment_is_wrong_segment(  # noqa: E501 (a test's name)
    segment: int,
) -> None:
    assert _port_forward_refusals("DISABLED", segment) == ["reference_wrong_segment"]


def test_a_guest_rule_naming_a_disabled_wan_overlay_interface_is_wrong_segment() -> (
    None
):
    units = _units(naming=False, overlay="AUTO_DISCOVERED", disabled=True)
    plan = plan_configuration(
        "edge", EDGE, units, {FW: _add_rule()}, Facts(), Context()
    )
    (found,) = refusals(plan.findings)
    assert found.rule == "reference_wrong_segment"


def test_a_guest_static_route_through_a_wan_overlay_interface_is_wrong_segment() -> (
    None
):
    route: Json = {
        "destination": "10.7.0.0",
        "netmask": "255.255.0.0",
        "cidrPrefix": "16",
        "gateway": "10.0.0.1",
        "wanInterface": "GE1",
        "subinterfaceId": -1,
    }
    settings: Json = {
        "routedInterfaces": [
            {"name": "GE1", "segmentId": 0, "wanOverlay": "AUTO_DISCOVERED"}
        ],
        "segments": [
            {"segment": descriptor(GLOBAL)},
            {"segment": descriptor(GUEST), "routes": {"static": [route]}},
        ],
    }
    units = {DS: Unit(DS, 1, 1, settings, {})}
    plan = plan_configuration("edge", EDGE, units, {}, Facts(), Context())
    assert [f.rule for f in plan.findings] == ["reference_wrong_segment"]
