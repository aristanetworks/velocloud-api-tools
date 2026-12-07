from typing import Final

from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json
from pyvelo.engine.objects import ObjectPlan
from pyvelo.engine.records import Context
from pyvelo.engine.save import ConfigurationPart, plan_save
from segment_helpers import GLOBAL, GUEST, descriptor, firewall_entry

DS: Final = "deviceSettings"
FW: Final = "firewall"
EDGE: Final = 20
PROFILE: Final = 10
RULE: Final = {
    "name": "test",
    "match": {"sInterface": "GE1"},
    "action": {"allow_or_deny": "allow"},
}


def _units(
    *, naming: bool, overlay: str | None = None, segment: int = 0
) -> dict[str, Unit]:
    global_rules = firewall_entry(GLOBAL)
    guest_rules = firewall_entry(GUEST)
    if naming:
        guest_rules["outbound"] = [RULE, *guest_rules["outbound"]]
    row: dict[str, Json] = {"name": "GE1", "segmentId": segment}
    if overlay is not None:
        row["wanOverlay"] = overlay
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
        _units(naming=False, overlay="AUTO_DISCOVERED"),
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
    units = _units(naming=False, overlay="DISABLED", segment=-1)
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
        _units(naming=True, overlay="AUTO_DISCOVERED"),
        {},
        Facts(),
        Context(),
    )
    (found,) = (f for f in plan.findings if f.rule == "reference_wrong_segment")
    assert found.severity == "warning"


def test_a_profile_rule_is_judged_per_loaded_edge() -> None:
    units = _units(naming=False, overlay="AUTO_DISCOVERED")
    profile_data: Json = {
        "segments": [{"segment": descriptor(GLOBAL)}, {"segment": descriptor(GUEST)}],
        "models": {
            "edge6X0": {
                "routedInterfaces": [
                    {
                        "name": "GE1",
                        "segmentId": GLOBAL[0],
                        "wanOverlay": "AUTO_DISCOVERED",
                    },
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
    plan = plan_save(
        [profile, edge],
        ObjectPlan({}, ()),
        Facts(edge_profiles={EDGE: PROFILE}, models={EDGE: "edge6X0"}),
        Context(),
    )
    broken = [f for f in refusals(plan.findings) if f.rule == "reference_wrong_segment"]
    assert len(broken) == 1, plan.findings
    (found,) = broken
    assert found.data["edge"] == "west"


def test_moving_a_profile_port_to_another_segment_refuses_the_edge_rule() -> None:
    units = _units(naming=True, overlay="AUTO_DISCOVERED")
    settings: Json = {
        "segments": [{"segment": descriptor(GLOBAL)}, {"segment": descriptor(GUEST)}],
        "models": {
            "edge6X0": {
                "routedInterfaces": [
                    {
                        "name": "GE1",
                        "segmentId": GUEST[0],
                        "wanOverlay": "AUTO_DISCOVERED",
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
