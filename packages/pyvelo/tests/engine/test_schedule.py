import asyncio
import copy
import time
import uuid
from collections.abc import Mapping
from typing import Any, Final, Literal

import pytest
from hub_helpers import (
    HUB_A,
    HUB_B,
    Hub,
    backhaul_entry,
    backhaul_rule,
    ds_with_vpn,
    hub_entry,
)
from positional_module import NONE, SHIFTED, ShiftedData, shifted, with_shifted_module
from pyvelo.client import hub_reads
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.client.operations.edge import EdgeMixin
from pyvelo.client.operations.enterprise import EnterpriseMixin
from pyvelo.config import hub_calls, hub_steps
from pyvelo.engine.annotations import AlsoChanges, HubRole
from pyvelo.engine.contracts import (
    CallStep,
    ModuleStep,
    placeholder,
    role_call,
)
from pyvelo.engine.diff import Edit, Replace, diff
from pyvelo.engine.emit import Exclusive
from pyvelo.engine.facts import EdgeFact, Facts, SegmentFact
from pyvelo.engine.findings import Finding, refusals
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.requires import changes, role_modules
from pyvelo.engine.roles import ROLE_UNIT, RoleEdit, RoleKey, role_edits, role_places
from pyvelo.engine.schedule import (
    Plan,
    SimState,
    schedule,
)
from pyvelo.engine.schema import (
    ENGINE_ALSO_CHANGES,
    ENGINE_HUB_ROLES,
    MODULE_ROOTS,
    schema_of,
)
from pyvelo.engine.validate import violations
from segment_helpers import GLOBAL, GUEST, Segment, firewall_entry, qos_entry
from tracked_pointers import states_of, tracked_and_read

CONFIG: Final = 100
OTHER: Final = 200
IDS: Final = {"deviceSettings": 10, "QOS": 11, "firewall": 12}
SERVICE: Final = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
FW_RULE: Final = "99999999-9999-4999-8999-999999999999"
EDGE_HUB_REF: Final = "deviceSettings:vpn:edgeHub"
FACTS: Final = Facts(
    segments={
        GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2]),
        GUEST[0]: SegmentFact(GUEST[3], GUEST[1], GUEST[2]),
    },
    edges={
        HUB_A.logical_id: EdgeFact(HUB_A.id, HUB_A.name, profile=OTHER),
        HUB_B.logical_id: EdgeFact(HUB_B.id, HUB_B.name, profile=OTHER),
    },
    profile_segments={OTHER: frozenset({GLOBAL[0], GUEST[0]})},
)


def key(
    hub: Hub, role: Literal["hub", "bridge", "backhaul"], segment: Segment = GLOBAL
) -> RoleKey:
    return RoleKey(hub.logical_id, CONFIG, segment[0], role)


def entry(hub: Hub, role: str, segment: Segment = GLOBAL) -> dict[str, Json]:
    return {
        "hub": hub.logical_id,
        "kind": hub.kind,
        "name": hub.name,
        "configurationId": CONFIG,
        "segmentId": segment[0],
        "segmentObjectId": segment[3],
        "role": role,
        "targetId": hub.id,
    }


def unit(module: str, data: Json, refs: Json = None) -> Json:
    held: dict[str, Json] = {
        "id": IDS[module],
        "version": 5,
        "configurationId": CONFIG,
        "data": data,
    }
    if refs is not None:
        held["refs"] = refs
    return held


def edits(module: str, before: Json, after: Json) -> tuple[Edit, ...]:
    root = schema_of(MODULE_ROOTS[module])
    return diff(root, before, after, Scope("profile", module))


def segments(*entries: Json) -> Json:
    return {"segments": list(entries)}


def fw(segment: Segment) -> dict[str, Any]:
    return firewall_entry(segment, rule_logical_id=FW_RULE)


def plan_of(
    stored: Mapping[str, Json],
    wanted: Mapping[str, Json],
    roles: tuple[RoleEdit, ...] = (),
    *,
    held: Mapping[RoleKey, Json] | None = None,
    refs: Mapping[str, Json] | None = None,
) -> Plan:
    pending = {
        module: found
        for module in wanted
        if (found := edits(module, stored[module], wanted[module]))
    }
    units = {
        module: unit(module, data, (refs or {}).get(module))
        for module, data in stored.items()
    }
    return schedule(pending, roles, SimState(units, held or {}, FACTS, "profile"))


def modules_of(step_round: tuple[Any, ...]) -> list[str]:
    return [
        step.module if isinstance(step, ModuleStep) else step.method
        for step in step_round
    ]


def rule_path(name: str) -> Path:
    return Path(
        (FieldStep("segments"), ItemStep(GLOBAL[1]), FieldStep("rules"), ItemStep(name))
    )


def answer(step: int, role_key: RoleKey) -> Json:
    return placeholder(
        "answer",
        step,
        "hub_roles",
        role_key.hub,
        role_key.configuration_id,
        role_key.segment_id,
        role_key.role,
    )


def hub_row(object_id: Json, segment: Segment) -> Json:
    return {
        "configurationId": CONFIG,
        "moduleId": IDS["deviceSettings"],
        "enterpriseObjectId": object_id,
        "ref": EDGE_HUB_REF,
        "segmentObjectId": segment[3],
    }


def unbound(role_key: RoleKey) -> Json:
    return {
        "_placeholder": [
            "answer",
            "hub_roles",
            role_key.hub,
            role_key.configuration_id,
            role_key.segment_id,
            role_key.role,
        ]
    }


def test_a_save_with_no_roles_is_one_round() -> None:
    stored = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL)),
        "QOS": segments(qos_entry(GLOBAL)),
    }
    wanted = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL, enabled=False)),
        "QOS": segments(qos_entry(GLOBAL, rules=[backhaul_rule("Plain")])),
    }
    plan = plan_of(stored, wanted)
    assert plan.findings == ()
    (only,) = plan.rounds
    assert modules_of(only) == ["deviceSettings", "QOS"]
    ds_step, qos_step = only
    assert isinstance(ds_step, ModuleStep)
    assert isinstance(qos_step, ModuleStep)
    assert ds_step == ModuleStep(
        "deviceSettings", 10, 5, wanted["deviceSettings"], None, insert=False
    )
    assert qos_step.data == wanted["QOS"]


def test_the_other_modules_follow_device_settings_in_read_order() -> None:
    stored = {
        "firewall": segments(fw(GLOBAL)),
        "QOS": segments(qos_entry(GLOBAL)),
        "deviceSettings": segments(ds_with_vpn(GLOBAL)),
    }
    wanted = {
        "QOS": segments(qos_entry(GLOBAL), qos_entry(GUEST)),
        "deviceSettings": segments(ds_with_vpn(GLOBAL), ds_with_vpn(GUEST)),
        "firewall": segments(fw(GLOBAL), fw(GUEST)),
    }
    (only,) = plan_of(stored, wanted).rounds
    assert modules_of(only) == ["deviceSettings", "firewall", "QOS"]


def three_round_case(*, stored_ds: bool = True) -> Plan:
    stored = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL)),
        "QOS": segments(qos_entry(GLOBAL)),
        "firewall": segments(fw(GLOBAL)),
    }
    wanted = {
        "deviceSettings": segments(
            ds_with_vpn(GLOBAL), ds_with_vpn(GUEST, hubs=(HUB_A,))
        ),
        "QOS": segments(qos_entry(GLOBAL), qos_entry(GUEST)),
        "firewall": segments(fw(GLOBAL), fw(GUEST)),
    }
    role_key = key(HUB_A, "hub", GUEST)
    refs: dict[str, Json] = {
        "deviceSettings": {EDGE_HUB_REF: [hub_row(unbound(role_key), GUEST)]}
    }
    roles = (RoleEdit(role_key, None, entry(HUB_A, "hub", GUEST)),)
    if stored_ds:
        return plan_of(stored, wanted, roles, refs=refs)
    return new_ds_plan(stored, wanted, roles, refs=refs)


def new_ds_plan(
    stored: Mapping[str, Json],
    wanted: Mapping[str, Json],
    roles: tuple[RoleEdit, ...],
    *,
    refs: Mapping[str, Json],
) -> Plan:
    pending = {
        module: edits(module, stored[module], wanted[module]) for module in wanted
    }
    units = {
        module: unit(module, data, refs.get(module)) for module, data in stored.items()
    }
    ds = units["deviceSettings"]
    assert isinstance(ds, dict)
    del ds["id"]
    return schedule(pending, roles, SimState(units, {}, FACTS, "profile"))


def test_a_unit_inserted_by_the_plan_is_named_by_the_inserts_answer() -> None:
    first, (call,), (ds_third,) = three_round_case(stored_ds=False).rounds
    ds_first = first[0]
    assert isinstance(ds_first, ModuleStep)
    assert isinstance(call, CallStep)
    assert isinstance(ds_third, ModuleStep)
    assert (ds_first.id, ds_first.insert) == (None, True)
    inserted = placeholder("answer", 0, "id")
    assert isinstance(call.params, dict)
    assert call.params["moduleId"] == inserted
    assert (ds_third.id, ds_third.insert) == (inserted, False)


def test_a_new_segment_with_a_hub_takes_three_rounds() -> None:
    plan = three_round_case()
    role_key = key(HUB_A, "hub", GUEST)
    assert plan.findings == ()
    first, second, third = plan.rounds
    assert modules_of(first) == ["deviceSettings", "QOS", "firewall"]
    ds_first, qos_first, fw_first = first
    assert isinstance(ds_first, ModuleStep)
    assert isinstance(qos_first, ModuleStep)
    assert isinstance(fw_first, ModuleStep)
    assert ds_first.version == 5
    assert qos_first.version == placeholder("version", 0)
    assert fw_first.version == placeholder("version", 0)
    assert ds_first.data == segments(
        ds_with_vpn(GLOBAL), ds_with_vpn(GUEST, hub_list_enabled=True)
    )
    assert ds_first.refs == {EDGE_HUB_REF: []}
    assert second == (
        CallStep(
            "edge/enableEdgeForEdgeHub",
            {
                "id": HUB_A.id,
                "configurationId": CONFIG,
                "moduleId": IDS["deviceSettings"],
                "segmentObjectId": GUEST[3],
            },
            role_key,
            enable=True,
        ),
    )
    (ds_third,) = third
    assert isinstance(ds_third, ModuleStep)
    assert ds_third.data == segments(
        ds_with_vpn(GLOBAL), ds_with_vpn(GUEST, hubs=(HUB_A,))
    )
    assert ds_third.refs == {EDGE_HUB_REF: [hub_row(answer(3, role_key), GUEST)]}
    assert ds_third.version == placeholder("version", 0)


def test_a_second_write_uses_the_first_writes_version() -> None:
    gone = backhaul_rule("Gone", backhaul_entry(HUB_A, SERVICE))
    new = backhaul_rule("New", backhaul_entry(HUB_B, SERVICE))
    new["ruleLogicalId"] = "88888888-8888-4888-8888-888888888888"
    stored = {
        "deviceSettings": segments(
            ds_with_vpn(GLOBAL, hubs=(HUB_A,), backhaul=(HUB_B,))
        ),
        "QOS": segments(qos_entry(GLOBAL, rules=[gone])),
    }
    wanted = {
        "deviceSettings": segments(
            ds_with_vpn(GLOBAL, hubs=(HUB_B,), backhaul=(HUB_B,))
        ),
        "QOS": segments(qos_entry(GLOBAL, rules=[new])),
    }
    held = {key(HUB_A, "hub"): entry(HUB_A, "hub")}
    roles = (
        RoleEdit(key(HUB_A, "hub"), held[key(HUB_A, "hub")], None),
        RoleEdit(key(HUB_B, "hub"), None, entry(HUB_B, "hub")),
    )
    plan = plan_of(stored, wanted, roles, held=held)
    assert plan.findings == ()
    flat = [step for step_round in plan.rounds for step in step_round]
    qos_steps = [
        (index, step)
        for index, step in enumerate(flat)
        if isinstance(step, ModuleStep) and step.module == "QOS"
    ]
    (first, first_step), (_, second_step) = qos_steps
    assert first_step.version == 5
    assert second_step.version == placeholder("version", first)
    assert (first_step.insert, second_step.insert) == (False, False)


def test_a_write_after_a_propagating_step_names_that_step() -> None:
    same_round = plan_of(
        {
            "deviceSettings": segments(ds_with_vpn(GLOBAL)),
            "QOS": segments(qos_entry(GLOBAL)),
        },
        {
            "deviceSettings": segments(ds_with_vpn(GLOBAL, enabled=False)),
            "QOS": segments(qos_entry(GLOBAL, rules=[backhaul_rule("Plain")])),
        },
    )
    ((ds_first, qos_after),) = same_round.rounds
    assert isinstance(ds_first, ModuleStep)
    assert isinstance(qos_after, ModuleStep)
    assert ds_first.version == 5
    assert qos_after.version == placeholder("version", 0)


def hub_in_use_case(*, released: bool) -> Plan:
    rule = backhaul_rule("Backhaul", backhaul_entry(HUB_A, SERVICE))
    stored = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL, hubs=(HUB_A,))),
        "QOS": segments(qos_entry(GLOBAL, rules=[rule])),
    }
    wanted = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL)),
        "QOS": segments(qos_entry(GLOBAL, rules=[] if released else [rule])),
    }
    role_key = key(HUB_A, "hub")
    held = {role_key: entry(HUB_A, "hub")}
    return plan_of(
        stored, wanted, (RoleEdit(role_key, held[role_key], None),), held=held
    )


DISABLE_HUB: Final = CallStep(
    "edge/disableEdgeForEdgeHub",
    {
        "id": HUB_A.id,
        "configurationId": CONFIG,
        "moduleId": IDS["deviceSettings"],
        "segmentObjectId": GLOBAL[3],
    },
    RoleKey(HUB_A.logical_id, CONFIG, GLOBAL[0], "hub"),
    enable=False,
)
RULE_HUB: Final = (
    'segments["Global Segment"].rules[Backhaul].action.edge_to_edge_route_action'
    f".route_cfg.backhaul_edges[{HUB_A.logical_id}].edge_logical_id"
)


def test_a_hub_still_used_by_a_rule_is_refused_or_released_first() -> None:
    refused = hub_in_use_case(released=False)
    assert refused.rounds == ()
    role_unit = Path((FieldStep("hub_roles"),))
    role_path = Path((ItemStep((HUB_A.logical_id, CONFIG, GLOBAL[0], "hub")),))
    assert (
        Finding(
            role_unit,
            role_path,
            "cycle",
            "refusal",
            {"waits_on": [{"referred_by": {"unit": "QOS", "path": RULE_HUB}}]},
        )
        in refused.findings
    )
    assert {f.rule for f in refused.findings} == {"cycle"}
    assert all(f.unit != role_unit or f.path == role_path for f in refused.findings)
    released = hub_in_use_case(released=True)
    assert released.findings == ()
    assert [modules_of(r) for r in released.rounds] == [
        ["QOS"],
        ["edge/disableEdgeForEdgeHub"],
        ["deviceSettings"],
    ]


def test_a_removal_releases_before_the_role_is_disabled() -> None:
    plan = hub_in_use_case(released=True)
    qos_round, call_round, ds_round = plan.rounds
    assert call_round == (DISABLE_HUB,)
    (ds_step,) = ds_round
    assert isinstance(ds_step, ModuleStep)
    assert ds_step.data == segments(ds_with_vpn(GLOBAL))
    assert ds_step.version == 5
    (qos_step,) = qos_round
    assert isinstance(qos_step, ModuleStep)
    assert qos_step.data == segments(qos_entry(GLOBAL, rules=[]))


def provider_case(
    *, released: bool, role: Literal["bridge", "backhaul"] = "backhaul"
) -> Plan:
    rule = backhaul_rule("Backhaul", backhaul_entry(HUB_A, SERVICE))
    bridges = (HUB_A,) if role == "bridge" else ()
    backhaul = (HUB_A,) if role == "backhaul" else ()
    held_ds = ds_with_vpn(GLOBAL, hubs=(HUB_A,), bridges=bridges, backhaul=backhaul)
    stored = {
        "deviceSettings": segments(held_ds),
        "QOS": segments(qos_entry(GLOBAL, rules=[rule])),
    }
    wanted = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL, hubs=(HUB_A,))),
        "QOS": segments(qos_entry(GLOBAL, rules=[] if released else [rule])),
    }
    held = {
        key(HUB_A, "hub"): entry(HUB_A, "hub"),
        key(HUB_A, role): entry(HUB_A, role),
    }
    gone = key(HUB_A, role)
    return plan_of(stored, wanted, (RoleEdit(gone, held[gone], None),), held=held)


@pytest.mark.parametrize(
    ("role", "method"),
    [
        ("hub", "edge/disableEdgeForEdgeHub"),
        ("backhaul", "edge/disableEdgeForBackHaul"),
    ],
)
def test_a_disable_waits_for_the_rules_that_use_the_hub(
    role: Literal["hub", "backhaul"], method: str
) -> None:
    released = (
        hub_in_use_case(released=True)
        if role == "hub"
        else provider_case(released=True, role=role)
    )
    assert released.findings == ()
    assert [modules_of(r) for r in released.rounds] == [
        ["QOS"],
        [method],
        ["deviceSettings"],
    ]


def test_a_bridge_drop_does_not_wait_on_rules_that_use_the_hub() -> None:
    plan = provider_case(released=False, role="bridge")
    assert plan.findings == ()
    assert [modules_of(r) for r in plan.rounds] == [
        ["edge/disableEdgeForEdgeToEdgeBridge"],
        ["deviceSettings"],
    ]


def test_a_provider_still_named_by_a_rule_is_released_first() -> None:
    released = provider_case(released=True)
    assert released.findings == ()
    assert [modules_of(r) for r in released.rounds] == [
        ["QOS"],
        ["edge/disableEdgeForBackHaul"],
        ["deviceSettings"],
    ]
    refused = provider_case(released=False)
    assert refused.rounds == ()
    ds_path = Path(
        (
            FieldStep("segments"),
            ItemStep(GLOBAL[1]),
            FieldStep("vpn"),
            FieldStep("backHaulEdges"),
            ItemStep(HUB_A.logical_id),
        )
    )
    by_rule: Json = {"referred_by": {"unit": "QOS", "path": RULE_HUB}}
    by_role: Json = {
        "referred_by": {
            "unit": "hub_roles",
            "path": f"hub_roles[{HUB_A.logical_id}, {CONFIG}, {GLOBAL[0]}, backhaul]",
        }
    }
    assert refused.findings == (
        Finding(
            Path((FieldStep("hub_roles"),)),
            Path((ItemStep((HUB_A.logical_id, CONFIG, GLOBAL[0], "backhaul")),)),
            "cycle",
            "refusal",
            {"waits_on": [by_rule]},
        ),
        Finding(
            Path((FieldStep("deviceSettings"),)),
            ds_path,
            "cycle",
            "refusal",
            {"waits_on": [by_role, by_rule]},
        ),
    )


def test_a_stuck_save_names_its_cycle() -> None:
    rule = backhaul_rule("New", backhaul_entry(HUB_B, SERVICE))
    stored = {"QOS": segments(qos_entry(GLOBAL))}
    wanted = {"QOS": segments(qos_entry(GLOBAL, rules=[rule]))}
    plan = plan_of(stored, wanted)
    assert plan.rounds == ()
    assert plan.findings == (
        Finding(
            Path((FieldStep("QOS"),)),
            rule_path("New"),
            "cycle",
            "refusal",
            {
                "waits_on": [
                    {"requires": f"hub_roles[{HUB_B.logical_id}, {CONFIG}, 0, hub]"},
                    {"requires": f"backhaul_hub[0, {HUB_B.logical_id}]"},
                ]
            },
        ),
    )


def _vpn_lists(step: Any) -> tuple[list[Json], list[Json]]:
    assert isinstance(step, ModuleStep)
    data: Any = step.data
    (segment,) = data["segments"]
    vpn = segment["vpn"]
    return vpn["edgeToEdgeHub"]["vpnHubs"], vpn["backHaulEdges"]


def test_a_rule_through_a_hub_new_to_the_backhaul_list_waits_for_that_list() -> None:
    rule = backhaul_rule("New", backhaul_entry(HUB_A, SERVICE))
    stored = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL, hubs=(HUB_A,))),
        "QOS": segments(qos_entry(GLOBAL)),
    }
    wanted = {
        "deviceSettings": segments(
            ds_with_vpn(GLOBAL, hubs=(HUB_A, HUB_B), backhaul=(HUB_A,))
        ),
        "QOS": segments(qos_entry(GLOBAL, rules=[rule])),
    }
    held = {key(HUB_A, "hub"): entry(HUB_A, "hub")}
    roles = (
        RoleEdit(key(HUB_B, "hub"), None, entry(HUB_B, "hub")),
        RoleEdit(key(HUB_A, "backhaul"), None, entry(HUB_A, "backhaul")),
    )
    plan = plan_of(stored, wanted, roles, held=held)
    assert plan.findings == ()
    assert [modules_of(r) for r in plan.rounds] == [
        ["edge/enableEdgeForEdgeHub", "edge/enableEdgeForBackHaul"],
        ["deviceSettings"],
        ["QOS"],
    ]
    assert _vpn_lists(plan.rounds[1][0]) == (
        [hub_entry(HUB_A), hub_entry(HUB_B)],
        [hub_entry(HUB_A)],
    )


def hub_changed_in_place_case(*, new_hub: bool) -> Plan:
    stored = {
        "deviceSettings": segments(
            ds_with_vpn(
                GLOBAL, hubs=(HUB_A,) if new_hub else (HUB_A, HUB_B), backhaul=(HUB_A,)
            )
        ),
        "QOS": segments(
            qos_entry(
                GLOBAL, rules=[backhaul_rule("R", backhaul_entry(HUB_A, SERVICE))]
            )
        ),
    }
    wanted = {
        "deviceSettings": segments(
            ds_with_vpn(GLOBAL, hubs=(HUB_A, HUB_B), backhaul=(HUB_B,))
        ),
        "QOS": segments(
            qos_entry(
                GLOBAL, rules=[backhaul_rule("R", backhaul_entry(HUB_B, SERVICE))]
            )
        ),
    }
    held = {
        key(HUB_A, "hub"): entry(HUB_A, "hub"),
        key(HUB_A, "backhaul"): entry(HUB_A, "backhaul"),
    }
    roles = [
        RoleEdit(key(HUB_A, "backhaul"), held[key(HUB_A, "backhaul")], None),
        RoleEdit(key(HUB_B, "backhaul"), None, entry(HUB_B, "backhaul")),
    ]
    if new_hub:
        roles.append(RoleEdit(key(HUB_B, "hub"), None, entry(HUB_B, "hub")))
    else:
        held[key(HUB_B, "hub")] = entry(HUB_B, "hub")
    return plan_of(stored, wanted, tuple(roles), held=held)


def test_a_rule_whose_hub_changes_in_place_waits_for_the_list_naming_the_new_hub() -> (
    None
):
    plan = hub_changed_in_place_case(new_hub=False)
    assert plan.findings == ()
    assert [modules_of(r) for r in plan.rounds] == [
        ["edge/enableEdgeForBackHaul"],
        ["deviceSettings"],
        ["QOS"],
        ["edge/disableEdgeForBackHaul"],
        ["deviceSettings"],
    ]
    assert _vpn_lists(plan.rounds[1][0])[1] == [hub_entry(HUB_B), hub_entry(HUB_A)]
    assert _vpn_lists(plan.rounds[4][0])[1] == [hub_entry(HUB_B)]


def test_a_rule_whose_hub_changes_in_place_to_a_new_hub_waits_for_its_role() -> None:
    plan = hub_changed_in_place_case(new_hub=True)
    assert plan.findings == ()
    assert [modules_of(r) for r in plan.rounds] == [
        ["edge/enableEdgeForEdgeHub", "edge/enableEdgeForBackHaul"],
        ["deviceSettings"],
        ["QOS"],
        ["edge/disableEdgeForBackHaul"],
        ["deviceSettings"],
    ]
    assert _vpn_lists(plan.rounds[1][0]) == (
        [hub_entry(HUB_A), hub_entry(HUB_B)],
        [hub_entry(HUB_B), hub_entry(HUB_A)],
    )


def replaced_hub_plan(*, rename_rule: bool) -> Plan:
    old_rule = backhaul_rule("R", backhaul_entry(HUB_A, SERVICE))
    new_rule = backhaul_rule(
        "R2" if rename_rule else "R", backhaul_entry(HUB_B, SERVICE)
    )
    stored_ds = segments(ds_with_vpn(GLOBAL, hubs=(HUB_A, HUB_B), backhaul=(HUB_A,)))
    wanted_ds = segments(ds_with_vpn(GLOBAL, hubs=(HUB_A, HUB_B), backhaul=(HUB_B,)))
    rules = Path((FieldStep("segments"), ItemStep(GLOBAL[1]), FieldStep("rules")))
    if rename_rule:
        replaced = Replace(rules.child(ItemStep("R")), old_rule, new_rule)
    else:
        backhaul = ("action", "edge2EdgeRouteAction", "routeCfg", "backhaulEdges")
        at = rules.child(ItemStep("R"))
        for wire in backhaul:
            at = at.child(FieldStep(wire))
        replaced = Replace(
            at.child(ItemStep(HUB_A.logical_id)),
            backhaul_entry(HUB_A, SERVICE),
            backhaul_entry(HUB_B, SERVICE),
        )
    held = {
        key(HUB_A, "hub"): entry(HUB_A, "hub"),
        key(HUB_B, "hub"): entry(HUB_B, "hub"),
        key(HUB_A, "backhaul"): entry(HUB_A, "backhaul"),
    }
    roles = (
        RoleEdit(key(HUB_A, "backhaul"), held[key(HUB_A, "backhaul")], None),
        RoleEdit(key(HUB_B, "backhaul"), None, entry(HUB_B, "backhaul")),
    )
    stored = {
        "deviceSettings": stored_ds,
        "QOS": segments(qos_entry(GLOBAL, rules=[old_rule])),
    }
    pending = {
        "deviceSettings": edits("deviceSettings", stored_ds, wanted_ds),
        "QOS": (replaced,),
    }
    units = {module: unit(module, data) for module, data in stored.items()}
    return schedule(pending, roles, SimState(units, held, FACTS, "profile"))


def assert_refused_unordered(plan: Plan) -> None:
    assert plan.rounds == ()
    assert {f.rule for f in plan.findings} == {"reference_unordered"}
    assert (
        Path((FieldStep("QOS"),)),
        "refusal",
        "starts_pointing",
    ) in {(f.unit, f.severity, f.data.get("change")) for f in plan.findings}


def test_a_hub_replaced_under_a_rule_by_a_key_change_is_refused() -> None:
    assert_refused_unordered(replaced_hub_plan(rename_rule=False))


def test_a_rule_replaced_with_a_new_name_and_hub_is_refused() -> None:
    assert_refused_unordered(replaced_hub_plan(rename_rule=True))


def test_a_hub_added_to_a_stored_segment_waits_for_its_role() -> None:
    stored = {"deviceSettings": segments(ds_with_vpn(GLOBAL))}
    wanted = {"deviceSettings": segments(ds_with_vpn(GLOBAL, hubs=(HUB_A,)))}
    role_key = key(HUB_A, "hub")
    plan = plan_of(stored, wanted, (RoleEdit(role_key, None, entry(HUB_A, "hub")),))
    assert plan.findings == ()
    assert [modules_of(r) for r in plan.rounds] == [
        ["edge/enableEdgeForEdgeHub"],
        ["deviceSettings"],
    ]
    ds_step = plan.rounds[1][0]
    assert isinstance(ds_step, ModuleStep)
    assert ds_step.data == wanted["deviceSettings"]


def test_the_order_declarations_are_data() -> None:
    assert dict(ENGINE_HUB_ROLES) == {
        "hub": HubRole("hub", disable_removes=("backhaul", "bridge")),
        "backhaul": HubRole("backhaul", enable_needs="hub"),
        "bridge": HubRole("bridge", enable_needs="hub"),
    }
    assert dict(ENGINE_ALSO_CHANGES) == {
        DeviceSettingsData: AlsoChanges(("QOS", "firewall"))
    }
    assert not changes(ROLE_UNIT) & MODULE_ROOTS.keys()
    assert role_modules() == ("deviceSettings",)


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Json]] = []

    async def portal(self, method: str, request: Any, _model: object) -> None:
        self.calls.append((method, request.model_dump(mode="json", by_alias=True)))


for _mixin in (EdgeMixin, EnterpriseMixin):
    for _name, _value in vars(_mixin).items():
        if _name.startswith(("enable_", "disable_")) and callable(_value):
            setattr(_Recorder, _name, _value)


def old_call(
    step: hub_steps.HubStep, target: int, enterprise_id: int | None
) -> tuple[str, Json]:
    recorder = _Recorder()
    asyncio.run(
        hub_calls.send_step(
            recorder,  # pyright: ignore[reportArgumentType] (records what it is sent)
            step,
            hub_reads.HubServices(),
            configuration_id=CONFIG,
            module_id=IDS["deviceSettings"],
            enterprise_id=enterprise_id,
            target_id=target,
        )
    )
    (found,) = recorder.calls
    return found


ROLES: Final[tuple[Literal["hub", "bridge", "backhaul"], ...]] = (
    "hub",
    "bridge",
    "backhaul",
)


@pytest.mark.parametrize("enterprise_id", [None, 7])
@pytest.mark.parametrize("enable", [True, False])
@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("kind", ["edge", "cluster"])
def test_the_call_shapes_are_todays(
    *,
    enable: bool,
    role: Literal["hub", "bridge", "backhaul"],
    kind: Literal["edge", "cluster"],
    enterprise_id: int | None,
) -> None:
    hub = Hub(kind, 31, HUB_A.logical_id, "Hub")
    held = entry(hub, role)
    role_key = key(hub, role)
    edit = RoleEdit(role_key, None, held) if enable else RoleEdit(role_key, held, None)
    step = hub_steps.HubStep(
        "enable" if enable else "disable",
        role,
        hub_steps.HubRef(
            kind,
            uuid.UUID(hub.logical_id),
            hub.name,
            hub.id if kind == "edge" else None,
            hub.id if kind == "cluster" else None,
        ),
        GLOBAL[1],
        GLOBAL[0],
        GLOBAL[3],
    )
    method, params = old_call(step, hub.id, enterprise_id)
    assert role_call(edit, IDS["deviceSettings"], enterprise_id) == CallStep(
        method, params, role_key, enable=enable
    )


def test_an_operator_save_names_the_enterprise_in_its_calls() -> None:
    stored = segments(ds_with_vpn(GLOBAL))
    wanted = segments(ds_with_vpn(GLOBAL, hubs=(HUB_A,)))
    role_key = key(HUB_A, "hub")
    plan = schedule(
        {"deviceSettings": edits("deviceSettings", stored, wanted)},
        (RoleEdit(role_key, None, entry(HUB_A, "hub")),),
        SimState(
            {"deviceSettings": unit("deviceSettings", stored)}, {}, FACTS, "profile"
        ),
        enterprise_id=7,
    )
    (call,), _ = plan.rounds
    assert isinstance(call, CallStep)
    assert isinstance(call.params, dict)
    assert call.params["enterpriseId"] == 7


type _Role = Literal["hub", "bridge", "backhaul"]

ROLES_IN_ORDER: Final[tuple[_Role, ...]] = ("hub", "backhaul", "bridge")


def _enables(
    *found: tuple[Hub, _Role],
) -> tuple[RoleEdit, ...]:
    return tuple(RoleEdit(key(h, r), None, entry(h, r)) for h, r in found)


def _place(step_round: tuple[Any, ...], hub: Hub, role: _Role) -> int:
    return next(
        at
        for at, step in enumerate(step_round)
        if isinstance(step, CallStep) and step.key == key(hub, role)
    )


def test_a_hub_enable_must_precede_the_same_hubs_backhaul_and_bridge_enables() -> None:
    stored = {"deviceSettings": segments(ds_with_vpn(GLOBAL))}
    wanted = {
        "deviceSettings": segments(
            ds_with_vpn(GLOBAL, hubs=(HUB_A,), bridges=(HUB_A,), backhaul=(HUB_A,))
        )
    }
    roles = _enables((HUB_A, "hub"), (HUB_A, "backhaul"), (HUB_A, "bridge"))
    plan = plan_of(stored, wanted, roles)
    assert plan.findings == ()
    first = plan.rounds[0]
    assert len(first) == 3
    assert all(isinstance(step, CallStep) for step in first)
    hub, backhaul, bridge = (_place(first, HUB_A, r) for r in ROLES_IN_ORDER)
    assert set(plan.must_precede[0]) == {(hub, backhaul), (hub, bridge)}


def test_a_hub_disable_sends_no_disable_for_the_roles_it_removes() -> None:
    held = {key(HUB_A, r): entry(HUB_A, r) for r in ROLES_IN_ORDER}
    assert role_edits(held, {}, held) == (
        RoleEdit(key(HUB_A, "hub"), held[key(HUB_A, "hub")], None),
    )


def test_role_calls_for_different_hubs_share_no_exclusive_and_leave_the_next_write_at_its_stored_version() -> (  # noqa: E501 (a long test name)
    None
):
    stored = {"deviceSettings": segments(ds_with_vpn(GLOBAL))}
    wanted = {"deviceSettings": segments(ds_with_vpn(GLOBAL, hubs=(HUB_A, HUB_B)))}
    plan = plan_of(stored, wanted, _enables((HUB_A, "hub"), (HUB_B, "hub")))
    assert plan.findings == ()
    calls, (ds_step,) = plan.rounds
    assert [modules_of(calls)] == [["edge/enableEdgeForEdgeHub"] * 2]
    assert isinstance(ds_step, ModuleStep)
    assert ds_step.version == 5
    assert plan.must_precede[0] == ()
    assert set(plan.exclusive[0]) == {
        Exclusive(("deviceSettings", HUB_A.logical_id, CONFIG, GLOBAL[0]), (0,)),
        Exclusive(("deviceSettings", HUB_B.logical_id, CONFIG, GLOBAL[0]), (1,)),
    }


def test_role_calls_on_one_hub_place_share_an_exclusive() -> None:
    stored = {"deviceSettings": segments(ds_with_vpn(GLOBAL))}
    wanted = {"deviceSettings": segments(ds_with_vpn(GLOBAL, hubs=(HUB_A,)))}
    held = {key(HUB_B, "hub"): entry(HUB_B, "hub")}
    roles = (
        *_enables((HUB_A, "hub"), (HUB_A, "backhaul")),
        RoleEdit(key(HUB_B, "hub"), held[key(HUB_B, "hub")], None),
    )
    plan = plan_of(stored, wanted, roles, held=held)
    first = plan.rounds[0]
    hub, backhaul = _place(first, HUB_A, "hub"), _place(first, HUB_A, "backhaul")
    other = _place(first, HUB_B, "hub")
    place_a = ("deviceSettings", HUB_A.logical_id, CONFIG, GLOBAL[0])
    place_b = ("deviceSettings", HUB_B.logical_id, CONFIG, GLOBAL[0])
    assert set(plan.exclusive[0]) == {
        Exclusive(place_a, tuple(sorted((hub, backhaul)))),
        Exclusive(place_b, (other,)),
    }


def test_the_device_settings_write_must_precede_the_qos_write_it_also_changes() -> None:
    stored = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL)),
        "QOS": segments(qos_entry(GLOBAL)),
    }
    wanted = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL, enabled=False)),
        "QOS": segments(qos_entry(GLOBAL, rules=[backhaul_rule("Plain")])),
    }
    plan = plan_of(stored, wanted)
    (only,) = plan.rounds
    assert modules_of(only) == ["deviceSettings", "QOS"]
    assert plan.must_precede == (((0, 1),),)
    assert plan.exclusive == (
        (Exclusive(("deviceSettings",), (0,)), Exclusive(("QOS",), (1,))),
    )


def _many_rules(count: int) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for index in range(count):
        rule = copy.deepcopy(backhaul_rule(f"Rule {index}"))
        rule["ruleLogicalId"] = f"00000000-0000-4000-8000-{index:012d}"
        rules.append(rule)
    return rules


@pytest.mark.slow
def test_a_large_profile_schedules_in_seconds() -> None:
    stored = {"QOS": segments(qos_entry(GLOBAL, rules=_many_rules(1000)))}
    changed: Any = copy.deepcopy(stored["QOS"])
    for rule in changed["segments"][0]["rules"]:
        rule["action"]["QoS"]["type"] = "realtime"
    pending = {"QOS": edits("QOS", stored["QOS"], changed)}
    state = SimState({"QOS": unit("QOS", stored["QOS"])}, {}, FACTS, "profile")
    began = time.perf_counter()
    plan = schedule(pending, (), state)
    took = time.perf_counter() - began
    assert plan.findings == ()
    assert took < 3


@pytest.mark.slow
def test_many_segments_and_hubs_schedule_in_seconds() -> None:
    hubs = tuple(
        Hub("edge", 100 + i, f"{i:08x}-0000-4000-8000-000000000000", f"Hub {i}")
        for i in range(20)
    )
    many: list[Segment] = [
        (
            number,
            f"Segment {number}",
            f"{number:08x}-1111-4111-8111-111111111111",
            900 + number,
        )
        for number in range(50)
    ]
    facts = Facts(
        segments={s[0]: SegmentFact(s[3], s[1], s[2]) for s in many},
        edges={h.logical_id: EdgeFact(h.id, h.name, profile=OTHER) for h in hubs},
        profile_segments={OTHER: frozenset(s[0] for s in many)},
    )
    stored = segments(*(ds_with_vpn(s) for s in many))
    wanted = segments(*(ds_with_vpn(s, hubs=hubs) for s in many))
    roles = tuple(
        RoleEdit(key(h, "hub", s), None, entry(h, "hub", s)) for s in many for h in hubs
    )
    pending = {"deviceSettings": edits("deviceSettings", stored, wanted)}
    state = SimState(
        {"deviceSettings": unit("deviceSettings", stored)}, {}, facts, "profile"
    )
    began = time.perf_counter()
    plan = schedule(pending, roles, state)
    took = time.perf_counter() - began
    assert plan.findings == ()
    assert [len(r) for r in plan.rounds] == [1000, 1]
    assert took < 3


@pytest.mark.slow
@pytest.mark.parametrize(("count", "per_segment"), [(400, 1), (50, 20)])
def test_a_long_chain_of_new_segments_schedules_in_seconds(
    count: int, per_segment: int
) -> None:
    hubs = tuple(
        Hub("edge", 100 + i, f"{i:08x}-0000-4000-8000-000000000000", f"Hub {i}")
        for i in range(per_segment)
    )
    many: list[Segment] = [
        (
            number,
            f"Segment {number}",
            f"{number:08x}-1111-4111-8111-111111111111",
            900 + number,
        )
        for number in range(count + 1)
    ]
    facts = Facts(
        segments={s[0]: SegmentFact(s[3], s[1], s[2]) for s in many},
        edges={h.logical_id: EdgeFact(h.id, h.name, profile=OTHER) for h in hubs},
        profile_segments={OTHER: frozenset(s[0] for s in many)},
    )
    stored = segments(ds_with_vpn(many[0]))
    wanted = segments(
        ds_with_vpn(many[0]), *(ds_with_vpn(s, hubs=hubs) for s in many[1:])
    )
    roles = tuple(
        RoleEdit(key(h, "hub", s), None, entry(h, "hub", s))
        for s in many[1:]
        for h in hubs
    )
    pending = {"deviceSettings": edits("deviceSettings", stored, wanted)}
    state = SimState(
        {"deviceSettings": unit("deviceSettings", stored)}, {}, facts, "profile"
    )
    began = time.perf_counter()
    plan = schedule(pending, roles, state)
    took = time.perf_counter() - began
    assert plan.findings == ()
    assert [len(r) for r in plan.rounds] == [1, count * per_segment, 1]
    assert took < 3


@pytest.mark.slow
def test_a_thousand_rules_through_hubs_new_to_the_backhaul_lists_schedule_in_seconds() -> (  # noqa: E501 (a long test name)
    None
):
    hubs = tuple(
        Hub("edge", 100 + i, f"{i:08x}-0000-4000-8000-000000000000", f"Hub {i}")
        for i in range(20)
    )
    many: list[Segment] = [
        (
            number,
            f"Segment {number}",
            f"{number:08x}-1111-4111-8111-111111111111",
            900 + number,
        )
        for number in range(50)
    ]
    facts = Facts(
        segments={s[0]: SegmentFact(s[3], s[1], s[2]) for s in many},
        edges={h.logical_id: EdgeFact(h.id, h.name, profile=OTHER) for h in hubs},
        profile_segments={OTHER: frozenset(s[0] for s in many)},
    )

    def rules(segment: Segment) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        for index, hub in enumerate(hubs):
            rule = backhaul_rule(f"Rule {index}", backhaul_entry(hub, SERVICE))
            rule["ruleLogicalId"] = (
                f"00000000-0000-4000-8000-{segment[0]:04d}{index:08d}"
            )
            found.append(rule)
        return found

    stored = {
        "deviceSettings": segments(*(ds_with_vpn(s, hubs=hubs) for s in many)),
        "QOS": segments(*(qos_entry(s) for s in many)),
    }
    wanted = {
        "deviceSettings": segments(
            *(ds_with_vpn(s, hubs=hubs, backhaul=hubs) for s in many)
        ),
        "QOS": segments(*(qos_entry(s, rules=rules(s)) for s in many)),
    }
    held = {key(h, "hub", s): entry(h, "hub", s) for s in many for h in hubs}
    roles = tuple(
        RoleEdit(key(h, "backhaul", s), None, entry(h, "backhaul", s))
        for s in many
        for h in hubs
    )
    pending = {m: edits(m, stored[m], wanted[m]) for m in wanted}
    units = {m: unit(m, data) for m, data in stored.items()}
    began = time.perf_counter()
    plan = schedule(pending, roles, SimState(units, held, facts, "profile"))
    took = time.perf_counter() - began
    assert plan.findings == ()
    assert [len(r) for r in plan.rounds] == [len(roles), 1, 1]
    assert [modules_of(r) for r in plan.rounds[1:]] == [["deviceSettings"], ["QOS"]]
    assert took < 3


def test_an_insert_sends_no_version() -> None:
    stored = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL)),
        "QOS": segments(qos_entry(GLOBAL)),
    }
    wanted = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL, enabled=False)),
        "QOS": segments(qos_entry(GLOBAL, rules=[backhaul_rule("Plain")])),
    }
    units: dict[str, Json] = {
        "deviceSettings": unit("deviceSettings", stored["deviceSettings"]),
        "QOS": {"configurationId": CONFIG, "data": stored["QOS"]},
    }
    pending = {m: edits(m, stored[m], wanted[m]) for m in wanted}
    ((ds_step, qos_step),) = schedule(
        pending, (), SimState(units, {}, FACTS, "profile")
    ).rounds
    assert isinstance(ds_step, ModuleStep)
    assert qos_step == ModuleStep("QOS", None, None, wanted["QOS"], None, insert=True)


def test_a_touched_module_nothing_edits_is_written_last_at_its_stale_version() -> None:
    stored = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL)),
        "QOS": segments(qos_entry(GLOBAL)),
        "firewall": segments(fw(GLOBAL)),
    }
    wanted = {"deviceSettings": segments(ds_with_vpn(GLOBAL, enabled=False))}
    rows: Json = {"deviceSettings:segment": []}
    pending = {
        "deviceSettings": edits(
            "deviceSettings", stored["deviceSettings"], wanted["deviceSettings"]
        )
    }
    units = {
        module: unit(module, data, rows if module != "deviceSettings" else None)
        for module, data in stored.items()
    }
    plan = schedule(
        pending,
        (),
        SimState(units, {}, FACTS, "profile"),
        touched=("firewall", "deviceSettings", "QOS"),
    )
    assert plan.findings == ()
    (first,), last = plan.rounds
    assert isinstance(first, ModuleStep)
    assert first.module == "deviceSettings"
    assert [
        (s.module, s.version, s.data, s.refs) for s in last if isinstance(s, ModuleStep)
    ] == [
        ("QOS", placeholder("version", 0), stored["QOS"], rows),
        ("firewall", placeholder("version", 0), stored["firewall"], rows),
    ]


def backhaul_path(segment: str) -> Path:
    return Path(
        (
            FieldStep("segments"),
            ItemStep(segment),
            FieldStep("rules"),
            ItemStep("New"),
            FieldStep("action"),
            FieldStep("edge2EdgeRouteAction"),
            FieldStep("routeCfg"),
            FieldStep("backhaulEdges"),
            ItemStep(HUB_A.logical_id),
            FieldStep("edgeLogicalId"),
        )
    )


def test_a_requirement_whose_segment_cannot_be_bound_is_refused() -> None:
    held: Json = {"segment": {"name": "a", "segmentLogicalId": None}, "rules": []}
    rule = backhaul_rule("New", backhaul_entry(HUB_A, SERVICE))
    stored = {"QOS": segments(held)}
    wanted = {"QOS": segments({**held, "rules": [rule]})}
    plan = plan_of(stored, wanted)
    assert plan.rounds == ()
    assert [(f.rule, f.unit, f.path, f.severity, f.data) for f in plan.findings] == [
        (
            "requirement_unbound",
            Path((FieldStep("QOS"),)),
            backhaul_path("a"),
            "refusal",
            {
                "template": "hub_roles[$value, $config, $segment, hub]",
                "unbound": "$segment",
            },
        )
    ]


HUB_EDGE_TEMPLATE: Final = "edges[$item].profile -> device_settings.segments[$segment]"


def test_a_hub_whose_profile_was_not_read_is_refused_as_unbound() -> None:
    unread = Facts(
        segments=FACTS.segments,
        edges={HUB_A.logical_id: EdgeFact(HUB_A.id, HUB_A.name, profile=None)},
    )
    stored = {"deviceSettings": segments(ds_with_vpn(GLOBAL))}
    wanted = {"deviceSettings": segments(ds_with_vpn(GLOBAL, hubs=(HUB_A,)))}
    pending = {
        "deviceSettings": edits(
            "deviceSettings", stored["deviceSettings"], wanted["deviceSettings"]
        )
    }
    units = {"deviceSettings": unit("deviceSettings", stored["deviceSettings"])}
    plan = schedule(pending, (), SimState(units, {}, unread, "profile"))
    assert plan.rounds == ()
    vpn_hubs = (FieldStep("vpn"), FieldStep("edgeToEdgeHub"), FieldStep("vpnHubs"))
    assert [(f.rule, f.unit, f.path, f.severity, f.data) for f in plan.findings] == [
        (
            "requirement_unbound",
            Path((FieldStep("deviceSettings"),)),
            Path(
                (
                    FieldStep("segments"),
                    ItemStep(GLOBAL[1]),
                    *vpn_hubs,
                    ItemStep(HUB_A.logical_id),
                )
            ),
            "refusal",
            {
                "template": HUB_EDGE_TEMPLATE,
                "unbound": "edges[$item].profile",
            },
        )
    ]


def test_an_edit_elsewhere_that_unbinds_a_requirement_is_refused() -> None:
    rule = backhaul_rule("New", backhaul_entry(HUB_A, SERVICE))
    held = qos_entry(GLOBAL, rules=[rule])
    unbound = {**held, "segment": {**held["segment"], "segmentId": None}}
    plan = plan_of({"QOS": segments(held)}, {"QOS": segments(unbound)})
    assert plan.rounds == ()
    assert [(f.rule, f.unit, f.path, f.severity, f.data) for f in plan.findings] == [
        (
            "requirement_unbound",
            Path((FieldStep("QOS"),)),
            backhaul_path(GLOBAL[1]),
            "refusal",
            {
                "template": "hub_roles[$value, $config, $segment, hub]",
                "unbound": "$segment",
            },
        )
    ]


def test_a_rule_naming_a_hub_in_upper_case_still_points_at_its_role() -> None:
    rule = backhaul_rule("Backhaul", backhaul_entry(HUB_A, SERVICE))
    route = rule["action"]["edge2EdgeRouteAction"]["routeCfg"]
    route["backhaulEdges"][0]["edgeLogicalId"] = HUB_A.logical_id.upper()
    stored = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL, hubs=(HUB_A,))),
        "QOS": segments(qos_entry(GLOBAL, rules=[rule])),
    }
    wanted = {"deviceSettings": segments(ds_with_vpn(GLOBAL)), "QOS": stored["QOS"]}
    role_key = key(HUB_A, "hub")
    held = {role_key: entry(HUB_A, "hub")}
    plan = plan_of(
        stored, wanted, (RoleEdit(role_key, held[role_key], None),), held=held
    )
    assert plan.rounds == ()
    upper = RULE_HUB.replace(HUB_A.logical_id, HUB_A.logical_id.upper())
    assert (
        Finding(
            Path((FieldStep("hub_roles"),)),
            Path((ItemStep((HUB_A.logical_id, CONFIG, GLOBAL[0], "hub")),)),
            "cycle",
            "refusal",
            {"waits_on": [{"referred_by": {"unit": "QOS", "path": upper}}]},
        )
        in plan.findings
    )
    assert {f.rule for f in plan.findings} == {"cycle"}


TEN: Final[Segment] = (10, "Ten", "10101010-1010-4010-8010-101010101010", 510)


def test_a_cycle_lists_deleted_facts_in_todays_order() -> None:
    rule = backhaul_rule("Backhaul", backhaul_entry(HUB_A, SERVICE))
    both = (GUEST, TEN)
    held_ds = [ds_with_vpn(s, hubs=(HUB_A,), backhaul=(HUB_A,)) for s in both]
    wanted_ds = [ds_with_vpn(s, hubs=(HUB_A,)) for s in both]
    stored = {
        "deviceSettings": segments(*held_ds),
        "QOS": segments(*(qos_entry(s, rules=[rule]) for s in both)),
    }
    at = Path((FieldStep("segments"),))
    replace = Replace(at, list(held_ds), list(wanted_ds))
    units = {module: unit(module, data) for module, data in stored.items()}
    held = {
        key(HUB_A, role, s): entry(HUB_A, role, s)
        for s in both
        for role in ("hub", "backhaul")
    }
    plan = schedule(
        {"deviceSettings": (replace,)}, (), SimState(units, held, FACTS, "profile")
    )
    assert plan.rounds == ()

    def by_role(segment: Segment) -> Json:
        shown = f"hub_roles[{HUB_A.logical_id}, {CONFIG}, {segment[0]}, backhaul]"
        return {"referred_by": {"unit": "hub_roles", "path": shown}}

    def by_rule(segment: Segment) -> Json:
        shown = RULE_HUB.replace('"Global Segment"', segment[1])
        return {"referred_by": {"unit": "QOS", "path": shown}}

    assert plan.findings == (
        Finding(
            Path((FieldStep("deviceSettings"),)),
            at,
            "cycle",
            "refusal",
            {
                "waits_on": [
                    by_role(TEN),
                    by_role(GUEST),
                    by_rule(TEN),
                    by_rule(GUEST),
                ]
            },
        ),
    )


ROLE_UNIT_PATH: Final = Path((FieldStep("hub_roles"),))
HUB_ROLE_PATH: Final = Path((ItemStep((HUB_A.logical_id, CONFIG, GLOBAL[0], "hub")),))


def test_a_rule_added_through_a_hub_whose_role_is_disabled_is_refused_after_the_rule() -> (  # noqa: E501 (a long test name)
    None
):
    rule = backhaul_rule("Backhaul", backhaul_entry(HUB_A, SERVICE))
    stored = {
        "deviceSettings": segments(
            ds_with_vpn(GLOBAL, hubs=(HUB_A,), backhaul=(HUB_A,))
        ),
        "QOS": segments(qos_entry(GLOBAL)),
    }
    wanted = {"QOS": segments(qos_entry(GLOBAL, rules=[rule]))}
    role_key = key(HUB_A, "hub")
    held = {role_key: entry(HUB_A, "hub")}
    plan = plan_of(
        stored, wanted, (RoleEdit(role_key, held[role_key], None),), held=held
    )
    assert [modules_of(r) for r in plan.rounds] == [["QOS"]]
    assert plan.findings == (
        Finding(
            ROLE_UNIT_PATH,
            HUB_ROLE_PATH,
            "cycle",
            "refusal",
            {"waits_on": [{"referred_by": {"unit": "QOS", "path": RULE_HUB}}]},
        ),
    )


def test_a_role_of_an_unknown_kind_is_refused_and_what_needs_it_waits() -> None:
    stored = {"deviceSettings": segments(ds_with_vpn(GLOBAL))}
    wanted = {"deviceSettings": segments(ds_with_vpn(GLOBAL, hubs=(HUB_A,)))}
    role_key = key(HUB_A, "hub")
    other = {**entry(HUB_A, "hub"), "kind": "other"}
    plan = plan_of(stored, wanted, (RoleEdit(role_key, None, other),))
    assert plan.rounds == ((),)
    hub_path = Path(
        (
            FieldStep("segments"),
            ItemStep(GLOBAL[1]),
            FieldStep("vpn"),
            FieldStep("edgeToEdgeHub"),
            FieldStep("vpnHubs"),
            ItemStep(HUB_A.logical_id),
        )
    )
    assert plan.findings == (
        Finding(
            ROLE_UNIT_PATH,
            HUB_ROLE_PATH,
            "role_kind_unknown",
            "refusal",
            {"hub": HUB_A.logical_id, "role": "hub"},
        ),
        Finding(
            Path((FieldStep("deviceSettings"),)),
            hub_path,
            "cycle",
            "refusal",
            {
                "waits_on": [
                    {"requires": f"hub_roles[{HUB_A.logical_id}, {CONFIG}, 0, hub]"}
                ]
            },
        ),
    )


def test_a_rule_added_before_a_stored_one_is_listed_in_list_order_when_stuck() -> None:
    first = backhaul_rule("First", backhaul_entry(HUB_A, SERVICE))
    first["ruleLogicalId"] = "77777777-7777-4777-8777-777777777777"
    rule = backhaul_rule("Backhaul", backhaul_entry(HUB_A, SERVICE))
    stored = {
        "deviceSettings": segments(
            ds_with_vpn(GLOBAL, hubs=(HUB_A,), backhaul=(HUB_A,))
        ),
        "QOS": segments(qos_entry(GLOBAL, rules=[rule])),
    }
    wanted = {"QOS": segments(qos_entry(GLOBAL, rules=[first, rule]))}
    role_key = key(HUB_A, "hub")
    held = {role_key: entry(HUB_A, "hub")}
    plan = plan_of(
        stored, wanted, (RoleEdit(role_key, held[role_key], None),), held=held
    )
    assert [modules_of(r) for r in plan.rounds] == [["QOS"]]
    by_first: Json = {
        "referred_by": {"unit": "QOS", "path": RULE_HUB.replace("Backhaul", "First")}
    }
    by_rule: Json = {"referred_by": {"unit": "QOS", "path": RULE_HUB}}
    assert plan.findings == (
        Finding(
            ROLE_UNIT_PATH,
            HUB_ROLE_PATH,
            "cycle",
            "refusal",
            {"waits_on": [by_first, by_rule]},
        ),
    )


DS_HUB_PATH: Final = Path(
    (
        FieldStep("segments"),
        ItemStep(GLOBAL[1]),
        FieldStep("vpn"),
        FieldStep("edgeToEdgeHub"),
        FieldStep("vpnHubs"),
        ItemStep(HUB_A.logical_id),
    )
)


def unknown_disable_case(*, hub_kept: bool, rule_kept: bool) -> Plan:
    rule = backhaul_rule("Backhaul", backhaul_entry(HUB_A, SERVICE))
    stored = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL, hubs=(HUB_A,))),
        "QOS": segments(qos_entry(GLOBAL, rules=[rule])),
    }
    wanted = {"QOS": segments(qos_entry(GLOBAL, rules=[rule] if rule_kept else []))}
    if not hub_kept:
        wanted["deviceSettings"] = segments(ds_with_vpn(GLOBAL))
    role_key = key(HUB_A, "hub")
    other = {**entry(HUB_A, "hub"), "kind": "other"}
    return plan_of(
        stored, wanted, (RoleEdit(role_key, other, None),), held={role_key: other}
    )


def by_rule_cycle() -> Finding:
    return Finding(
        ROLE_UNIT_PATH,
        HUB_ROLE_PATH,
        "cycle",
        "refusal",
        {"waits_on": [{"referred_by": {"unit": "QOS", "path": RULE_HUB}}]},
    )


def by_role_cycle() -> Finding:
    shown = f"hub_roles[{HUB_A.logical_id}, {CONFIG}, {GLOBAL[0]}, hub]"
    return Finding(
        Path((FieldStep("deviceSettings"),)),
        DS_HUB_PATH,
        "cycle",
        "refusal",
        {"waits_on": [{"referred_by": {"unit": "hub_roles", "path": shown}}]},
    )


def test_a_disable_of_unknown_kind_waits_on_a_rule_that_uses_the_hub() -> None:
    plan = unknown_disable_case(hub_kept=True, rule_kept=True)
    assert plan.rounds == ()
    assert plan.findings == (by_rule_cycle(),)


def test_a_hub_whose_disable_is_of_unknown_kind_stays_listed_while_a_rule_uses_it() -> (
    None
):
    plan = unknown_disable_case(hub_kept=False, rule_kept=True)
    assert plan.rounds == ()
    assert plan.findings == (by_rule_cycle(), by_role_cycle())


def test_a_disable_of_unknown_kind_is_refused_and_keeps_its_hub_listed() -> None:
    plan = unknown_disable_case(hub_kept=False, rule_kept=False)
    assert [modules_of(r) for r in plan.rounds] == [["QOS"], []]
    assert plan.findings == (
        Finding(
            ROLE_UNIT_PATH,
            HUB_ROLE_PATH,
            "role_kind_unknown",
            "refusal",
            {"hub": HUB_A.logical_id, "role": "hub"},
        ),
        by_role_cycle(),
    )


def _subinterfaces(*items: tuple[int, int]) -> Json:
    subinterfaces: list[Json] = [
        {
            "subinterfaceId": number,
            "segmentId": segment,
            "subinterfaceType": "SUB_INTERFACE",
        }
        for number, segment in items
    ]
    routed: Json = {"name": "GE3", "segmentId": -1, "subinterfaces": subinterfaces}
    return {
        "segments": [{"segment": {"segmentId": 0, "name": "Global Segment"}}],
        "models": {"edge1000qat": {"routedInterfaces": [routed]}},
    }


@pytest.mark.parametrize(
    "wanted",
    [
        pytest.param(_subinterfaces((2, 0)), id="removed ahead"),
        pytest.param(_subinterfaces((2, 0), (1, -1)), id="moved ahead"),
        pytest.param(_subinterfaces((3, -1), (1, -1), (2, 0)), id="added ahead"),
    ],
)
def test_a_keyed_subinterface_naming_a_segment_behind_an_edit_is_planned(
    wanted: Json,
) -> None:
    stored = _subinterfaces((1, -1), (2, 0))
    ds = schema_of(DeviceSettingsData)
    pending = {
        "deviceSettings": diff(ds, stored, wanted, Scope("profile", "deviceSettings"))
    }
    unit: Json = {"id": 11, "version": 1, "configurationId": 100, "data": stored}
    state = SimState(
        {"deviceSettings": unit},
        {},
        Facts(profile_segments={100: frozenset({0})}),
        "profile",
    )
    plan = schedule(pending, (), state)
    assert refusals(plan.findings) == ()
    assert len(plan.rounds) == 1
    pairs = tracked_and_read(pending, (), states_of(state, plan))
    assert pairs
    for tracked, read in pairs:
        assert tracked == read


def _segment_lists(step: ModuleStep, segment: Segment) -> dict[str, set[str]]:
    data: Any = step.data
    (entry_,) = (s for s in data["segments"] if s["segment"]["segmentId"] == segment[0])
    vpn = entry_["vpn"]
    return {
        "hub": {h["logicalId"] for h in vpn["edgeToEdgeHub"]["vpnHubs"]},
        "bridge": {h["logicalId"] for h in vpn["edgeToEdgeDetail"]["vpnHubs"]},
        "backhaul": {h["logicalId"] for h in vpn["backHaulEdges"]},
    }


def _new_segment_with_hub_and_rule(
    role: Literal["backhaul", "bridge"],
) -> tuple[dict[str, Json], dict[str, Json], tuple[RoleEdit, ...]]:
    rule = backhaul_rule("Through-A", backhaul_entry(HUB_A, SERVICE))
    stored = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL)),
        "QOS": segments(qos_entry(GLOBAL)),
        "firewall": segments(fw(GLOBAL)),
    }
    bridged = role == "bridge"
    guest = ds_with_vpn(
        GUEST,
        hubs=(HUB_A,),
        backhaul=(HUB_A,),
        bridges=(HUB_A,) if bridged else (),
        edge_to_edge=bridged,
    )
    wanted = {
        "deviceSettings": segments(ds_with_vpn(GLOBAL), guest),
        "QOS": segments(qos_entry(GLOBAL), qos_entry(GUEST, rules=[rule])),
        "firewall": segments(fw(GLOBAL), fw(GUEST)),
    }
    named = ("hub", "backhaul") if role == "backhaul" else ("hub", "backhaul", role)
    roles = tuple(
        RoleEdit(key(HUB_A, r, GUEST), None, entry(HUB_A, r, GUEST)) for r in named
    )
    return stored, wanted, roles


@pytest.mark.parametrize("role", ["backhaul", "bridge"])
def test_a_backhaul_or_bridge_entry_is_written_only_after_its_role_is_enabled(
    role: Literal["backhaul", "bridge"],
) -> None:
    stored, wanted, roles = _new_segment_with_hub_and_rule(role)
    plan = plan_of(stored, wanted, roles)
    assert refusals(plan.findings) == ()
    enabled: set[tuple[str, str]] = set()
    for step_round in plan.rounds:
        for step in step_round:
            if isinstance(step, ModuleStep) and step.module == "deviceSettings":
                data: Any = step.data
                if len(data["segments"]) < 2:
                    continue
                for listed in _segment_lists(step, GUEST)[role]:
                    assert (listed, role) in enabled
        enabled |= {
            (s.key.hub, s.key.role)
            for s in step_round
            if isinstance(s, CallStep) and s.enable
        }


def test_a_save_stopped_after_its_first_round_enables_the_backhaul_role_again() -> None:
    stored, wanted, roles = _new_segment_with_hub_and_rule("backhaul")
    first = plan_of(stored, wanted, roles).rounds[0]
    written = {
        s.module: s.data
        for s in first
        if isinstance(s, ModuleStep) and s.module in stored
    }
    now = {**stored, **written}
    root = schema_of(DeviceSettingsData)
    listed_now = role_places(root, now["deviceSettings"], CONFIG)
    listed_wanted = role_places(root, wanted["deviceSettings"], CONFIG)
    again = role_edits(
        {k: entry(HUB_A, k.role, GUEST) for k in listed_now},
        {k: entry(HUB_A, k.role, GUEST) for k in listed_wanted},
        {},
    )
    assert {(e.key.role, e.after is not None) for e in again} == {
        ("hub", True),
        ("backhaul", True),
    }


def _replaced_hub_plan() -> Plan:
    old = backhaul_rule("Through", backhaul_entry(HUB_A, SERVICE))
    new = backhaul_rule("Through", backhaul_entry(HUB_B, SERVICE))
    stored = {
        "deviceSettings": segments(
            ds_with_vpn(GLOBAL, hubs=(HUB_A,), backhaul=(HUB_A,))
        ),
        "QOS": segments(qos_entry(GLOBAL, rules=[old])),
    }
    wanted = {
        "deviceSettings": segments(
            ds_with_vpn(GLOBAL, hubs=(HUB_B,), backhaul=(HUB_B,))
        ),
        "QOS": segments(qos_entry(GLOBAL, rules=[new])),
    }
    held = {key(HUB_A, r): entry(HUB_A, r) for r in ("hub", "backhaul")}
    roles = (
        *_enables((HUB_B, "hub"), (HUB_B, "backhaul")),
        RoleEdit(key(HUB_A, "hub"), held[key(HUB_A, "hub")], None),
    )
    return plan_of(stored, wanted, roles, held=held)


@pytest.mark.parametrize(
    "plan",
    [
        pytest.param(_replaced_hub_plan, id="hub replaced under a rule"),
        pytest.param(
            lambda: plan_of(*_new_segment_with_hub_and_rule("backhaul")),
            id="new segment with a hub and a rule",
        ),
    ],
)
def test_no_device_settings_write_lists_a_backhaul_or_bridge_hub_off_the_hub_list(
    plan: Any,
) -> None:
    made: Plan = plan()
    assert refusals(made.findings) == ()
    writes = [
        s
        for r in made.rounds
        for s in r
        if isinstance(s, ModuleStep) and s.module == "deviceSettings"
    ]
    assert writes
    for step in writes:
        data: Any = step.data
        for held in data["segments"]:
            vpn = held["vpn"]
            hubs = {h["logicalId"] for h in vpn["edgeToEdgeHub"]["vpnHubs"]}
            for name in ("backHaulEdges",):
                assert {h["logicalId"] for h in vpn[name]} <= hubs
            assert {h["logicalId"] for h in vpn["edgeToEdgeDetail"]["vpnHubs"]} <= hubs


@pytest.mark.parametrize(
    "wanted",
    [
        pytest.param(shifted(("b", 10)), id="removed ahead"),
        pytest.param(shifted(("b", 10), ("a", NONE)), id="moved ahead"),
        pytest.param(shifted(("c", NONE), ("a", NONE), ("b", 10)), id="added ahead"),
    ],
)
def test_a_positional_item_naming_a_set_member_shifted_by_an_edit_ahead_is_planned(
    wanted: Json,
) -> None:
    stored = shifted(("a", NONE), ("b", 10))
    with with_shifted_module():
        scope = Scope("profile", SHIFTED)
        pending = {SHIFTED: diff(schema_of(ShiftedData), stored, wanted, scope)}
        unit: Json = {"id": 11, "version": 1, "configurationId": 100, "data": stored}
        state = SimState({SHIFTED: unit}, {}, Facts(), "profile")
        plan = schedule(pending, (), state)
        assert refusals(plan.findings) == ()
        assert len(plan.rounds) == 1
        pairs = tracked_and_read(pending, (), states_of(state, plan))
    assert pairs
    for tracked, read in pairs:
        assert tracked == read


def test_disabling_ospf_on_a_routed_interface_is_sent() -> None:
    def stored(*, enabled: bool) -> Json:
        ospf: Json = {"enabled": enabled, "area": [0]}
        routed: Json = {"name": "GE3", "segmentId": -1, "ospf": ospf}
        return {
            "segments": [{"segment": {"segmentId": 0, "name": "Global Segment"}}],
            "models": {"edge610lte": {"routedInterfaces": [routed]}},
        }

    raw = stored(enabled=True)
    pending = {
        "deviceSettings": diff(
            schema_of(DeviceSettingsData),
            raw,
            stored(enabled=False),
            Scope("profile", "deviceSettings"),
        )
    }
    unit: Json = {"id": 11, "version": 1, "configurationId": CONFIG, "data": raw}
    state = SimState(
        {"deviceSettings": unit},
        {},
        Facts(profile_segments={CONFIG: frozenset({0})}),
        "profile",
    )
    plan = schedule(pending, (), state)
    assert plan.findings == ()
    assert len(plan.rounds) == 1


def _with_areas(ospf: Json, areas: list[int]) -> Json:
    segment: Json = {
        "segment": {"segmentId": 0, "name": "Global Segment"},
        "ospf": {"enabled": True, "areas": [{"id": a, "name": f"a{a}"} for a in areas]},
    }
    routed: Json = {"name": "GE3", "segmentId": -1, "ospf": ospf}
    return {
        "segments": [segment],
        "models": {"edge610lte": {"routedInterfaces": [routed]}},
    }


def _case(
    stored: Json, wanted: Json, layer: Literal["profile", "edge"]
) -> tuple[Any, dict[str, tuple[Edit, ...]], SimState]:
    scope = Scope(layer, "deviceSettings")
    pending = {
        "deviceSettings": diff(schema_of(DeviceSettingsData), stored, wanted, scope)
    }
    unit: Json = {"id": 11, "version": 1, "configurationId": CONFIG, "data": stored}
    state = SimState(
        {"deviceSettings": unit},
        {},
        Facts(profile_segments={CONFIG: frozenset({0})}),
        "profile",
    )
    return schedule(pending, (), state), pending, state


def _sent(stored: Json, wanted: Json, layer: Literal["profile", "edge"]) -> None:
    plan, pending, state = _case(stored, wanted, layer)
    assert refusals(plan.findings) == ()
    assert len(plan.rounds) == 1
    pairs = tracked_and_read(pending, (), states_of(state, plan))
    assert pairs
    for tracked, read in pairs:
        assert tracked == read


def test_deleting_an_area_only_a_disabled_interface_still_lists_is_sent() -> None:
    off: Json = {"enabled": False, "area": [1]}
    _sent(_with_areas(off, [0, 1]), _with_areas(off, [0]), "profile")


def test_disabling_ospf_and_deleting_its_area_in_one_save_is_sent() -> None:
    stored = _with_areas({"enabled": True, "area": [1]}, [0, 1])
    wanted = _with_areas({"enabled": False, "area": [1]}, [0])
    _sent(stored, wanted, "profile")


def test_disabling_ospf_alone_is_sent() -> None:
    stored = _with_areas({"enabled": True, "area": [1]}, [0, 1])
    wanted = _with_areas({"enabled": False, "area": [1]}, [0, 1])
    _sent(stored, wanted, "profile")


def test_enabling_ospf_on_an_area_that_is_gone_is_refused() -> None:
    stored = _with_areas({"enabled": False, "area": [1]}, [0])
    wanted = _with_areas({"enabled": True, "area": [1]}, [0])
    scope = Scope("profile", "deviceSettings")
    found = violations(schema_of(DeviceSettingsData), wanted, scope, {}, stored=stored)
    assert [v.rule for v in found] == ["reference_unknown"]


def _lan(*, disabled: bool, vlans: list[int]) -> Json:
    port: Json = {"name": "GE1", "disabled": disabled, "vlanIds": [2]}
    return {
        "segments": [{"segment": {"segmentId": 0, "name": "Global Segment"}}],
        "lan": {
            "interfaces": [port],
            "networks": [{"vlanId": v, "name": f"v{v}", "segmentId": 0} for v in vlans],
        },
    }


def test_disabling_a_port_and_deleting_a_vlan_it_lists_is_sent() -> None:
    stored = _lan(disabled=False, vlans=[1, 2])
    wanted = _lan(disabled=True, vlans=[1])
    _sent(stored, wanted, "edge")


def _lan_and_vlan(*, vlan: int, disabled: bool, hubs: tuple[Hub, ...]) -> Json:
    port: dict[str, Json] = {
        "name": "LAN1",
        "type": "wired",
        "portMode": "trunk",
        "vlanIds": [20],
        "disabled": disabled,
    }
    return {
        "segments": [ds_with_vpn(GLOBAL, hubs=hubs)],
        "routedInterfaces": [{"name": "GE3", "vlanId": vlan}],
        "lan": {"interfaces": [port], "networks": []},
    }


def test_a_delete_never_goes_before_the_write_that_unuses_its_pointer() -> None:
    rule: Json = {
        "name": "Match",
        "match": {"svlan": 30},
        "action": {"allow_or_deny": "allow"},
    }
    matching = fw(GLOBAL)
    matching["outbound"] = [rule, *matching["outbound"]]
    stored = {
        "deviceSettings": _lan_and_vlan(vlan=20, disabled=False, hubs=()),
        "firewall": segments(fw(GLOBAL)),
    }
    wanted = {
        "deviceSettings": _lan_and_vlan(vlan=30, disabled=True, hubs=(HUB_A,)),
        "firewall": segments(matching),
    }
    role = RoleEdit(key(HUB_A, "hub"), None, entry(HUB_A, "hub"))
    plan = plan_of(stored, wanted, (role,))
    assert refusals(plan.findings) == ()
    assert len(plan.rounds) >= 2
    for each in plan.rounds:
        for step in each:
            if isinstance(step, ModuleStep) and step.module == "deviceSettings":
                data: Any = step.data
                (ge3,) = data["routedInterfaces"]
                (lan1,) = data["lan"]["interfaces"]
                assert ge3["vlanId"] == 20 or lan1["disabled"] is True


def hub_added_to_a_stored_segment() -> Plan:
    stored = {"deviceSettings": segments(ds_with_vpn(GLOBAL))}
    wanted = {"deviceSettings": segments(ds_with_vpn(GLOBAL, hubs=(HUB_A,)))}
    role_key = key(HUB_A, "hub")
    return plan_of(stored, wanted, (RoleEdit(role_key, None, entry(HUB_A, "hub")),))


@pytest.mark.parametrize(
    ("planned", "needed"),
    [
        (hub_added_to_a_stored_segment, ()),
        (lambda: hub_in_use_case(released=True), ("QOS",)),
        (three_round_case, ("deviceSettings",)),
    ],
    ids=["hub-add", "hub-removal", "new-segment-with-hub"],
)
def test_a_role_call_is_in_a_round_after_every_write_it_needs(
    planned: Any, needed: tuple[str, ...]
) -> None:
    plan: Plan = planned()
    assert plan.findings == ()
    calls = [
        n for n, each in enumerate(plan.rounds) for s in each if isinstance(s, CallStep)
    ]
    assert calls
    for call_round in calls:
        assert all(isinstance(s, CallStep) for s in plan.rounds[call_round])
        for module in needed:
            assert any(
                isinstance(s, ModuleStep) and s.module == module
                for each in plan.rounds[:call_round]
                for s in each
            )
