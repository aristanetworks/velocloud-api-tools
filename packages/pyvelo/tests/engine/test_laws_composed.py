from typing import Any, Final, cast

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pyvelo.client.models.configuration.device_settings.families import block_key
from pyvelo.engine.change import three_way
from pyvelo.engine.configuration import (
    Prepared,
    Unit,
    edge_profile,
    prepare_configuration,
)
from pyvelo.engine.diff import Locator, diff
from pyvelo.engine.document import Context, document, target
from pyvelo.engine.effective import effective
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, copy_json
from pyvelo.engine.normalize import default_of
from pyvelo.engine.objects import ObjectPlan
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.save import ConfigurationPart, plan_save
from pyvelo.engine.stated import stated

from .ds_typical import DS, MODULE
from .laws import judged
from .strategies import (
    PROPERTY_SETTINGS,
    ComposedEdge,
    composed_edges,
    fills_its_layer_defaults,
    follows_section_transition,
)

EDGE: Final = 20
PROFILE: Final = 10
EDGE_SCOPE = Scope("edge", MODULE)
NTP_DEFAULT = cast(
    "dict[str, Any]", default_of(DS.field("ntp"), Scope("profile", MODULE))
)


def _wanted_ntp(case: ComposedEdge) -> dict[str, Any]:
    return {**case.edge.get("ntp", NTP_DEFAULT), **case.document["ntp"]}


def _ctx(case: ComposedEdge, profile: Json) -> Context:
    return Context(EDGE_SCOPE, profile=edge_profile(MODULE, profile, case.model))


def _running(case: ComposedEdge, edge: Json, profile: Json) -> dict[str, Any]:
    return cast("dict[str, Any]", effective(DS, edge, profile, case.model).value)


def _units(case: ComposedEdge) -> dict[str, Unit]:
    return {
        MODULE: Unit(MODULE, 1, 1, case.edge, {}),
        "firewall": Unit("firewall", 2, 1, case.firewall, {}),
    }


def _facts(case: ComposedEdge) -> Facts:
    return Facts(edge_profiles={EDGE: PROFILE}, models={EDGE: case.model})


def _prepare(case: ComposedEdge, profile: Json) -> Prepared:
    ready = prepare_configuration(
        "edge",
        EDGE,
        _units(case),
        {MODULE: case.document},
        _facts(case),
        Context(),
        profile={MODULE: profile},
    )
    assert isinstance(ready, Prepared), ready.findings
    return ready


@PROPERTY_SETTINGS
@given(composed_edges())
def test_c2_composed_edits_are_held(case: ComposedEdge) -> None:
    complete = case.edge
    ctx = _ctx(case, case.profile)
    ready = _prepare(case, case.profile)
    held = stated(DS, case.document, case.edge, EDGE_SCOPE)
    saved = ready.ends[MODULE]
    edits = diff(DS, complete, saved, EDGE_SCOPE)
    assert edits
    before_state = Locator(DS, complete, EDGE_SCOPE)
    after_state = Locator(DS, saved, EDGE_SCOPE)
    assert [
        edit
        for edit in held.unheld(edits)
        if not fills_its_layer_defaults(DS, held, edit, EDGE_SCOPE)
        and not follows_section_transition(held, edit, before_state, after_state, ctx)
    ] == []
    before = _running(case, case.edge, case.profile)
    after = _running(case, saved, case.profile)
    desired = {k: v for k, v in _wanted_ntp(case).items() if k != "override"}
    if "networks" in complete["lan"]:
        assert after["lan"]["networks"][0]["interfaces"] == [
            case.edge["ha"]["interface"]
        ]
    assert before["ntp"] != desired
    expected = _running(case, complete, case.profile)
    assert diff(DS, {**expected, "ntp": desired}, after, EDGE_SCOPE) == ()
    judged()


@PROPERTY_SETTINGS
@given(composed_edges())
def test_c9_composed_writer_rereads_to_the_same_running_value(
    case: ComposedEdge,
) -> None:
    expected = {**case.edge, "ntp": _wanted_ntp(case)}
    edits = diff(DS, case.edge, expected, EDGE_SCOPE)
    assert edits
    written = document(DS, edits, case.edge, EDGE_SCOPE)
    saved = target(DS, written, case.edge, ctx=_ctx(case, case.profile))
    before = _running(case, case.edge, case.profile)
    wanted = _running(case, expected, case.profile)
    assert diff(DS, before, wanted, EDGE_SCOPE)
    judged()
    assert diff(DS, wanted, _running(case, saved, case.profile), EDGE_SCOPE) == ()


@PROPERTY_SETTINGS
@given(composed_edges())
def test_t4_composed_three_way_preserves_unrelated_drift(case: ComposedEdge) -> None:
    before: dict[str, Json] = {"ha": {"vmacoverride": False}}
    after: dict[str, Json] = {**before, **case.document}
    now = {**case.edge, "ha": {**case.edge["ha"], "vmacoverride": True}}
    final_profile = copy_json(case.profile)
    final_profile["models"][block_key(case.model)]["routedInterfaces"][0][
        "wanOverlay"
    ] = "USER_DEFINED"
    ctx = _ctx(case, final_profile)
    change = three_way(DS, before, after, now, ctx=ctx, enforce=False)
    assert change.intent
    assert change.drift
    assert not change.clashes
    ran = _running(case, change.payload, final_profile)
    assert ran["ntp"] == {k: v for k, v in _wanted_ntp(case).items() if k != "override"}
    assert ran["ha"]["vmacoverride"] is True
    assert ran["routedInterfaces"][0]["wanOverlay"] == "USER_DEFINED"
    replay = three_way(DS, after, after, change.payload, ctx=ctx, enforce=False)
    assert not replay.intent
    assert not replay.clashes
    assert _running(case, replay.payload, final_profile) == ran
    judged()


_COMPOSED_RULES = {
    "ha_on_switched_access_port",
    "segment_edge_needs_wan_overlay",
    "one_to_one_nat_needs_wan_overlay",
    "bfd_local_address_owned",
    "static_route_interface_needed",
    "ospf_area_known",
    "reference_wrong_segment",
    "subinterface_needs_segment",
    "secondary_ip_follows_parent",
    "wan_overlay_interface_global_only",
    "edge_nat_needs_profile_nat",
}


def _exercised(case: ComposedEdge, ran: dict[str, Any]) -> None:
    wan, guest_port = ran["routedInterfaces"]
    (access,) = ran["lan"]["interfaces"]
    network = ran["lan"]["networks"][0]
    global_entry, guest = ran["segments"]
    (nat,) = case.firewall["inbound"]
    (selector,) = case.firewall["segments"][1]["outbound"]
    assert ran["ha"]["enabled"]
    assert ran["ha"]["interface"] == access["name"]
    assert access["portMode"] == "access"
    assert network["interfaces"] == [access["name"]]
    assert wan["wanOverlay"] == "AUTO_DISCOVERED"
    assert nat["action"] == {"type": "one_to_one_nat", "interface": wan["name"]}
    assert global_entry["bfd"]["enabled"]
    assert not global_entry["bfd"]["rules"][0]["multiHop"]
    assert global_entry["bfd"]["rules"][0]["localAddress"] == network["cidrIp"]
    (route,) = global_entry["routes"]["static"]
    assert route["gateway"] == "192.0.2.1"
    assert not route["wanInterface"]
    assert wan["ospf"]["enabled"]
    assert wan["ospf"]["area"] == [global_entry["ospf"]["areas"][0]["id"]]
    assert selector["match"]["sInterface"] == guest_port["name"]
    assert guest_port["segmentId"] == guest["segment"]["segmentId"]


@PROPERTY_SETTINGS
@given(composed_edges())
def test_v1_generated_composed_documents_agree_with_running_rules(
    case: ComposedEdge,
) -> None:
    ready = _prepare(case, case.profile)
    _exercised(case, _running(case, ready.ends[MODULE], case.profile))
    assert not [f for f in ready.findings if f.rule in _COMPOSED_RULES]
    family = block_key(case.model)
    guest = case.edge["segments"][1]["segment"]
    port = case.firewall["segments"][1]["outbound"][0]["match"]["sInterface"]
    changed = copy_json(case.profile)
    changed["models"][family]["routedInterfaces"][1]["segmentId"] = 0
    path = Path(
        (
            FieldStep("segments"),
            ItemStep(guest["name"]),
            FieldStep("outbound"),
            ItemStep("guest"),
            FieldStep("match"),
            FieldStep("sInterface"),
        )
    )
    (warning,) = [
        f
        for f in _prepare(case, changed).findings
        if f.rule == "reference_wrong_segment"
    ]
    assert (warning.unit, warning.path, warning.severity) == (
        Path((FieldStep("firewall"),)),
        path,
        "warning",
    )
    change: Json = {
        "models": {family: {"routed_interfaces": {port: {"segment_id": 0}}}}
    }
    profile = ConfigurationPart(
        "profile",
        PROFILE,
        {MODULE: Unit(MODULE, 3, 1, case.profile, {})},
        {MODULE: change},
    )
    name = f"branch-{guest['segmentId']}"
    edge = ConfigurationPart(
        "edge",
        EDGE,
        _units(case),
        {MODULE: case.document},
        profile={MODULE: case.profile},
        name=name,
    )
    plan = plan_save([profile, edge], ObjectPlan({}, ()), _facts(case), Context())
    (found,) = refusals(plan.findings)
    assert (found.rule, found.path, found.data["edge"]) == (
        "reference_wrong_segment",
        path,
        name,
    )
    assert found.unit == Path((FieldStep(f"configurations[{PROFILE}].firewall"),))
    assert found.data["segment"] == guest["segmentId"]
    assert found.data["value"] == port
    judged()


@pytest.mark.parametrize("local", [False, True])
@PROPERTY_SETTINGS
@given(data=st.data())
def test_generator_exercises_model_block_and_local_or_inherited_ntp(
    *, local: bool, data: st.DataObject
) -> None:
    case = data.draw(composed_edges(local_ntp=local))
    ran = _running(case, case.edge, case.profile)
    assert ran["routedInterfaces"][0]["wanOverlay"] == "AUTO_DISCOVERED"
    assert "wanOverlay" not in case.edge["routedInterfaces"][0]
    assert ran["ntp"]["servers"] == [
        {"server": "edge.example" if local else "profile.example"}
    ]
    assert ran["ntp"]["enabled"] != _wanted_ntp(case)["enabled"]
    assert [n["name"] for n in ran["lan"]["networks"]] == (
        ["branch-local"] if local else ["branch", "profile-only"]
    )
