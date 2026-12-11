import json
import time
from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Any, Final, get_args

import ui_bases
from engine_save_support import qos_rule
from hub_helpers import HUB_A, HUB_B, NOT_A_HUB, Hub, ds_with_vpn
from hypothesis import event, given
from hypothesis import strategies as st
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import CallStep, ModuleStep, ObjectStep, placeholder
from pyvelo.engine.diff import diff
from pyvelo.engine.emit import SaveStep
from pyvelo.engine.export import named
from pyvelo.engine.facts import EdgeFact, Facts, SegmentFact, ServiceFact
from pyvelo.engine.findings import refusals
from pyvelo.engine.jobs import EditJob
from pyvelo.engine.json import ABSENT, Json
from pyvelo.engine.objects import ROOT as OBJECTS
from pyvelo.engine.objects import ObjectPlan, plan_objects, stored_objects
from pyvelo.engine.order import Job, StillNeeded, Stuck
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import Context
from pyvelo.engine.requires import SegmentNamed, SetMember, jobs_of
from pyvelo.engine.roles import RoleKey
from pyvelo.engine.save import (
    ConfigurationPart,
    _stuck_after_renames,  # pyright: ignore[reportPrivateUsage]
    _touched_after_renames,  # pyright: ignore[reportPrivateUsage]
    plan_save,
)
from pyvelo.engine.schedule import Plan, SimState
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from segment_helpers import GLOBAL, GUEST, ds_entry, firewall_entry, qos_entry

from .strategies import (
    PROPERTY_SETTINGS,
    documents,
    edited,
    paired_profiles,
    strip_secrets,
)
from .test_names import LOOKUP

P1: Final = 100
P2: Final = 200
P3: Final = 300
E3: Final = NOT_A_HUB
ON: Final[Mapping[int, Hub]] = {P1: HUB_A, P2: HUB_B, P3: E3}
CORP: Final = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
BRANCH: Final = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
PRIMARY: Final = "deviceSettings:dns:primaryProvider"
FW_RULE: Final = "99999999-9999-4999-8999-999999999999"
FACTS: Final = Facts(
    segments={
        GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2]),
        GUEST[0]: SegmentFact(GUEST[3], GUEST[1], GUEST[2]),
    },
    services={CORP: ServiceFact(5, "dns"), BRANCH: ServiceFact(6, "dns")},
    edges={
        hub.logical_id: EdgeFact(hub.id, hub.name, profile=config)
        for config, hub in ON.items()
    },
    profile_segments={config: frozenset({GLOBAL[0]}) for config in ON},
)
CTX: Final = Context(route_services=FACTS)
NO_OBJECTS: Final = ObjectPlan({}, ())


def _ids(config: int) -> dict[str, int]:
    return {"deviceSettings": config + 10, "QOS": config + 11, "firewall": config + 12}


def _units(
    config: int,
    ds: list[dict[str, Any]],
    qos: list[dict[str, Any]],
    firewall: list[dict[str, Any]],
) -> dict[str, Unit]:
    stored: dict[str, Json] = {
        "deviceSettings": ui_bases.ui_module("deviceSettings", ds),
        "QOS": ui_bases.ui_module("QOS", qos),
        "firewall": ui_bases.ui_module("firewall", firewall),
    }
    ids = _ids(config)
    return {m: Unit(m, ids[m], 5, data, {}) for m, data in stored.items()}


def _profile(config: int, settings: Json | None = None) -> dict[str, Unit]:
    units = _units(
        config,
        [ds_with_vpn(GLOBAL)],
        [qos_entry(GLOBAL)],
        [firewall_entry(GLOBAL, rule_logical_id=FW_RULE)],
    )
    if settings is not None:
        held = units["deviceSettings"]
        units["deviceSettings"] = Unit(held.module, held.id, held.version, settings, {})
    return units


def _python(entry: dict[str, Any]) -> dict[str, Any]:
    descriptor = entry["segment"]
    return {
        "segment": {
            "segment_id": descriptor["segmentId"],
            "name": descriptor["name"],
            "type": descriptor["type"],
            "segment_logical_id": descriptor["segmentLogicalId"],
        }
    }


def _guest_with_hub(hub: Hub) -> dict[str, Any]:
    hubs = {hub.logical_id: {"_op": "add", "name": hub.name, "type": "edgeHub"}}
    vpn = {"enabled": True, "hub_edges": {"enabled": True, "vpn_hubs": hubs}}
    body = {"_op": "add", **_python(ds_with_vpn(GUEST)), "vpn": vpn}
    return {"deviceSettings": {"segments": {GUEST[1]: body}}}


def _naming(config: int, hub: Hub) -> ConfigurationPart:
    return ConfigurationPart("profile", config, _profile(config), _guest_with_hub(hub))


def _flat(found: Plan[SaveStep]) -> list[Any]:
    return [step for each in found.rounds for step in each]


def _writes(steps: Sequence[Any], module: str) -> list[ModuleStep]:
    return [s for s in steps if isinstance(s, ModuleStep) and s.module == module]


def _index(found: Plan[SaveStep], step: Any) -> int:
    return next(at for at, held in enumerate(_flat(found)) if held is step)


def test_two_profiles_each_using_the_others_edge_as_hub_save_in_three_rounds() -> None:
    parts = [_naming(P1, ON[P2]), _naming(P2, ON[P1])]
    found = plan_save(parts, NO_OBJECTS, FACTS, CTX)
    assert refusals(found.findings) == ()
    first, second, third = found.rounds
    settings = _writes(first, "deviceSettings")
    assert [s.configuration_id for s in settings] == [P1, P2]
    assert all(isinstance(s, CallStep) and s.enable for s in second)
    assert {s.key for s in second if isinstance(s, CallStep)} == {
        RoleKey(ON[P2].logical_id, P1, GUEST[0], "hub"),
        RoleKey(ON[P1].logical_id, P2, GUEST[0], "hub"),
    }
    again = _writes(third, "deviceSettings")
    assert [s.configuration_id for s in again] == [P1, P2]
    for before, after in zip(settings, again, strict=True):
        assert after.version == placeholder("version", _index(found, before))
        assert after.id == before.id


def test_a_ring_of_three_profiles_takes_three_rounds() -> None:
    parts = [_naming(P1, ON[P2]), _naming(P2, ON[P3]), _naming(P3, ON[P1])]
    found = plan_save(parts, NO_OBJECTS, FACTS, CTX)
    assert refusals(found.findings) == ()
    first, second, third = found.rounds
    assert len(_writes(first, "deviceSettings")) == 3
    assert len(second) == 3
    assert all(isinstance(s, CallStep) for s in second)
    assert [s.configuration_id for s in _writes(third, "deviceSettings")] == [
        P1,
        P2,
        P3,
    ]


def test_a_profile_saved_alone_cannot_name_a_hub_whose_profile_gains_the_segment_in_another() -> (  # noqa: E501 (a test's name)
    None
):
    found = plan_save([_naming(P1, ON[P2])], NO_OBJECTS, FACTS, CTX)
    assert {f.rule for f in refusals(found.findings)} == {"hub_segment_unassigned"}


def test_a_role_call_takes_the_module_id_of_its_own_profile() -> None:
    parts = [_naming(P1, ON[P2]), _naming(P2, ON[P1])]
    found = plan_save(parts, NO_OBJECTS, FACTS, CTX)
    calls = [s for s in _flat(found) if isinstance(s, CallStep)]
    assert len(calls) == 2
    for call in calls:
        assert isinstance(call.params, dict)
        config = call.key.configuration_id
        assert call.params["moduleId"] == _ids(config)["deviceSettings"]
        assert call.params["configurationId"] == config


def test_a_step_carries_its_configuration_id() -> None:
    parts = [_naming(P1, ON[P2]), _naming(P2, ON[P1])]
    found = plan_save(parts, NO_OBJECTS, FACTS, CTX)
    for step in _flat(found):
        if isinstance(step, ModuleStep):
            config = step.configuration_id
            assert isinstance(config, int)
            assert config in {P1, P2}
            assert step.id == _ids(config)[step.module]


def test_one_part_plans_as_plan_configuration_does() -> None:
    hub = ON[P2]
    alone = plan_configuration(
        "profile", P1, _profile(P1), _guest_with_hub(hub), FACTS, CTX
    )
    saved = plan_save([_naming(P1, hub)], NO_OBJECTS, FACTS, CTX)
    assert saved == alone
    facts = Facts(
        segments=FACTS.segments,
        edges=FACTS.edges,
        profile_segments={P2: frozenset({GLOBAL[0], GUEST[0]})},
    )
    ctx = Context(route_services=facts)
    alone = plan_configuration(
        "profile", P1, _profile(P1), _guest_with_hub(hub), facts, ctx
    )
    saved = plan_save([_naming(P1, hub)], NO_OBJECTS, facts, ctx)
    assert refusals(alone.findings) == ()
    assert len(alone.rounds) == 3
    assert saved == alone
    assert all(
        s.configuration_id is None for s in _flat(saved) if isinstance(s, ModuleStep)
    )


SAVED: Final = ("firewall", "QOS")


@st.composite
def _alone(draw: st.DrawFn) -> tuple[Layer, dict[str, Unit], dict[str, Json]]:
    layer = draw(st.sampled_from(get_args(Layer.__value__)))
    units: dict[str, Unit] = {}
    wanted: dict[str, Json] = {}
    for at, module in enumerate(SAVED):
        root = schema_of(MODULE_ROOTS[module])
        profile = draw(paired_profiles(root)) if layer == "edge" else ABSENT
        raw = strip_secrets(root, draw(documents(root, layer, profile=profile)))
        end = strip_secrets(root, draw(edited(root, raw)))
        present = draw(st.booleans())
        held: Json = raw if present else {}
        units[module] = Unit(module, 11 + at if present else None, 1, held, {})
        wanted[module] = named(root, end, Scope(layer, module), profile=profile)
        event(f"{module}: {'stored' if present else 'inserted'}")
    return layer, units, wanted


@PROPERTY_SETTINGS
@given(case=_alone())
def test_one_configuration_saved_alone_or_through_plan_save_gives_the_same_rounds(
    case: tuple[Layer, dict[str, Unit], dict[str, Json]],
) -> None:
    layer, units, wanted = case
    ctx = Context(names=LOOKUP)
    alone = plan_configuration(layer, P1, units, wanted, Facts(), ctx)
    part = ConfigurationPart(layer, P1, units, wanted)
    event("refused" if refusals(alone.findings) else f"{len(alone.rounds)} rounds")
    assert plan_save([part], NO_OBJECTS, Facts(), ctx) == alone


def _dns_row(logical_id: str, object_id: int) -> Json:
    return {
        "id": 8000 + object_id,
        "configurationId": P1,
        "moduleId": P1 + 10,
        "enterpriseObjectId": object_id,
        "ref": PRIMARY,
        "segmentObjectId": GLOBAL[3],
        "segmentLogicalId": GLOBAL[2],
        "logicalId": logical_id,
        "name": f"service-{object_id}",
        "type": "dns",
        "object": "NETWORK_SERVICE",
        "data": {},
    }


def _service(row_id: int, logical_id: str, name: str) -> Json:
    return {
        "id": row_id,
        "logicalId": logical_id,
        "name": name,
        "enterpriseId": 7,
        "type": "dns",
        "data": {"isPrivate": False, "ipv4Servers": ["10.0.0.1"]},
    }


ROWS: Final[dict[str, list[Json]]] = {
    "services.dns": [_service(5, CORP, "Corp DNS"), _service(6, BRANCH, "Branch")],
}


def _using_corp() -> dict[str, Unit]:
    entry = ds_entry(GLOBAL)
    entry["dns"] = {"primaryProvider": {"ref": PRIMARY}}
    units = _profile(P1, ui_bases.ui_module("deviceSettings", [entry]))
    settings = units["deviceSettings"]
    refs: dict[str, Json] = {PRIMARY: [_dns_row(CORP, 5)]}
    units["deviceSettings"] = Unit(
        "deviceSettings", settings.id, settings.version, settings.raw, refs
    )
    return units


def _corp_deleted() -> ObjectPlan:
    document: Json = {"services": {"dns": {"Corp DNS": {"_op": "delete"}}}}
    plan = plan_objects(stored_objects(ROWS), document, CTX)
    assert plan.findings == ()
    return plan


def _round_of(found: Plan[SaveStep], wanted: type, **fields: object) -> int:
    return next(
        at
        for at, sent in enumerate(found.rounds)
        for step in sent
        if isinstance(step, wanted)
        and all(getattr(step, k) == v for k, v in fields.items())
    )


def test_an_object_and_a_configuration_in_one_plan_are_ordered_by_their_facts() -> None:
    provider: Json = {"dns": {"primary_provider": {"service": BRANCH}}}
    documents: dict[str, Json] = {"deviceSettings": {"segments": {GLOBAL[1]: provider}}}
    part = ConfigurationPart("profile", P1, _using_corp(), documents)
    found = plan_save([part], _corp_deleted(), FACTS, CTX)
    assert refusals(found.findings) == ()
    written = _round_of(found, ModuleStep, module="deviceSettings")
    deleted = _round_of(found, ObjectStep, unit="services.dns[Corp DNS]")
    assert written < deleted
    (step,) = [s for s in _flat(found) if isinstance(s, ObjectStep)]
    assert (step.op, step.id) == ("delete", 5)
    (write,) = _writes(_flat(found), "deviceSettings")
    assert write.configuration_id == P1
    data: Any = write.data
    assert data["segments"][0]["dns"] == {"primaryProvider": {"ref": PRIMARY}}
    refs: Any = write.refs
    (row,) = refs[PRIMARY]
    assert row["enterpriseObjectId"] == 6


def test_a_provider_change_on_a_ref_row_is_written_first_and_the_qos_write_takes_its_version() -> (  # noqa: E501 (a test's name)
    None
):
    units = _using_corp()
    units["QOS"] = Unit(
        "QOS",
        units["QOS"].id,
        units["QOS"].version,
        {"segments": [qos_entry(GLOBAL, rules=[qos_rule("voice", "c")])]},
        {},
    )
    provider: Json = {"dns": {"primary_provider": {"service": BRANCH}}}
    documents: dict[str, Json] = {
        "deviceSettings": {"segments": {GLOBAL[1]: provider}},
        "QOS": {
            "segments": {GLOBAL[1]: {"rules": {"voice": {"match": {"proto": 17}}}}}
        },
    }
    found = plan_configuration("profile", P1, units, documents, FACTS, CTX)
    assert refusals(found.findings) == ()
    steps: list[Any] = [s for each in found.rounds for s in each]
    assert len(found.rounds) == 1
    assert [s.module for s in steps] == ["deviceSettings", "QOS"]
    (settings,) = _writes(steps, "deviceSettings")
    (qos,) = _writes(steps, "QOS")
    assert settings.version == 5
    assert qos.version == placeholder("version", 0)
    refs: Any = settings.refs
    (row,) = refs[PRIMARY]
    assert row["enterpriseObjectId"] == 6


def test_a_delete_of_a_service_a_profile_as_read_still_names_is_refused_at_plan_time() -> (  # noqa: E501 (a test's name)
    None
):
    part = ConfigurationPart("profile", P1, _using_corp(), {})
    found = plan_save([part], _corp_deleted(), FACTS, CTX)
    assert found.rounds == ()
    (refused,) = refusals(found.findings)
    assert (refused.rule, refused.unit) == (
        "cycle",
        Path((FieldStep("services.dns[Corp DNS]"),)),
    )
    assert refused.data == {
        "waits_on": [
            {
                "referred_by": {
                    "unit": f"configurations[{P1}].deviceSettings",
                    "path": 'segments["Global Segment"].dns.primary_provider.service',
                }
            }
        ]
    }


def test_a_finding_of_a_part_carries_its_unit_address() -> None:
    documents: dict[str, Json] = {"QOS": {"segments": {GLOBAL[1]: {"no_such": 1}}}}
    parts = [
        ConfigurationPart("profile", P1, _profile(P1), {}),
        ConfigurationPart("profile", P2, _profile(P2), documents),
    ]
    found = plan_save(parts, NO_OBJECTS, FACTS, CTX)
    assert found.rounds == ()
    (refused,) = refusals(found.findings)
    assert refused.unit == Path((FieldStep(f"configurations[{P2}].QOS"),))
    assert refused.rule == "unknown_key"


def test_jobs_with_an_address_name_their_configuration() -> None:
    record: dict[str, Json] = {
        "id": 110,
        "version": 1,
        "configurationId": P1,
        "data": ui_bases.ui_module("deviceSettings", [ds_with_vpn(GLOBAL)]),
    }
    end = ui_bases.ui_module("deviceSettings", [ds_with_vpn(GLOBAL, backhaul=(HUB_A,))])
    root, scope = schema_of(MODULE_ROOTS["deviceSettings"]), Scope("profile")
    pending = {"deviceSettings": diff(root, record["data"], end, scope)}
    state = SimState({"deviceSettings": record}, {}, FACTS, "profile")
    plain = jobs_of(pending, (), state)
    made = jobs_of(pending, (), state, address=f"configurations[{P1}]")
    assert [j.job.target for j in plain.jobs] == ["deviceSettings"]
    assert [j.job.target for j in made.jobs] == [f"configurations[{P1}].deviceSettings"]
    (bare,) = [f for f in plain.jobs[0].job.creates if isinstance(f, SetMember)]
    (member,) = [f for f in made.jobs[0].job.creates if isinstance(f, SetMember)]
    assert member == replace(bare, configuration=P1)
    assert made.start.exists(member) is False
    assert set(made.ends) == {f"configurations[{P1}].deviceSettings"}


def test_two_hundred_objects_and_two_profiles_plan_within_two_seconds() -> None:
    names = [f"dns-{at}" for at in range(200)]
    rows = {
        "services.dns": [
            _service(1000 + at, f"{at:08d}-0000-4000-8000-000000000000", name)
            for at, name in enumerate(names)
        ]
    }
    changed: Json = {"ipv4Servers": ["10.9.9.9"]}
    document: Json = {"services": {"dns": dict.fromkeys(names, changed)}}
    parts = [_naming(P1, ON[P2]), _naming(P2, ON[P1])]
    start = time.perf_counter()
    objects = plan_objects(stored_objects(rows), document, CTX)
    found = plan_save(parts, objects, FACTS, CTX)
    elapsed = time.perf_counter() - start
    assert refusals(found.findings) == ()
    assert sum(isinstance(s, ObjectStep) for s in _flat(found)) == 200
    assert elapsed < 2.0


def _guest_segment() -> ObjectPlan:
    data: Json = {
        "segmentId": GUEST[0],
        "delegateToEnterprise": True,
        "delegateToEnterpriseProxy": True,
    }
    row: Json = {
        "id": 9,
        "logicalId": GUEST[2],
        "name": GUEST[1],
        "enterpriseId": 7,
        "type": "REGULAR",
        "data": data,
    }
    document: Json = {"segments": {"Guest Wifi": {"segmentId": GUEST[0]}}}
    plan = plan_objects(stored_objects({"segments": [row]}), document, CTX)
    assert plan.findings == ()
    return plan


def _on_guest(config: int) -> dict[str, Unit]:
    return _units(
        config,
        [ds_with_vpn(GLOBAL), ds_with_vpn(GUEST)],
        [qos_entry(GLOBAL), qos_entry(GUEST)],
        [firewall_entry(GLOBAL, rule_logical_id=FW_RULE), firewall_entry(GUEST)],
    )


RENAMED: Final = "segments[Guest Wifi]"


def test_a_segment_rename_goes_after_a_firewall_write_on_that_segment() -> None:
    rule: Json = {"_op": "add", "action": {"allow_or_deny": "deny"}, "match": {}}
    documents: dict[str, Json] = {
        "firewall": {"segments": {GUEST[1]: {"outbound": {"tmp": rule}}}}
    }
    part = ConfigurationPart("profile", P1, _on_guest(P1), documents)
    found = plan_save([part], _guest_segment(), FACTS, CTX)
    assert refusals(found.findings) == ()
    written = _round_of(found, ModuleStep, module="firewall")
    renamed = _round_of(found, ObjectStep, unit=RENAMED)
    assert written < renamed == len(found.rounds) - 1


def test_a_segment_rename_goes_after_the_hub_cycle_on_that_segment() -> None:
    parts = [_naming(P1, ON[P2]), _naming(P2, ON[P1])]
    found = plan_save(parts, _guest_segment(), FACTS, CTX)
    assert refusals(found.findings) == ()
    assert len(found.rounds) == 4
    assert _round_of(found, ObjectStep, unit=RENAMED) == 3


def test_a_segment_rename_alone_is_one_round() -> None:
    part = ConfigurationPart("profile", P1, _on_guest(P1), {})
    found = plan_save([part], _guest_segment(), FACTS, CTX)
    assert refusals(found.findings) == ()
    ((step,),) = found.rounds
    assert isinstance(step, ObjectStep)
    assert step.unit == RENAMED


def test_a_write_that_would_follow_a_segment_rename_is_refused_at_its_unit() -> None:
    fact = SegmentNamed(GUEST[0])
    target = f"configurations[{P1}].firewall"
    at = Path((FieldStep("segments"),))
    write = EditJob[Any, Any](None, at, Job(target, needs_before=(fact,)))
    rename = EditJob[Any, Any](None, Path(()), Job(RENAMED, deletes=(fact,)))
    stuck = Stuck[Any, Any]((), {1: (StillNeeded(fact, 0),), 0: ()})
    renamed = {fact: GUEST[1]}
    found = _stuck_after_renames(stuck, [write, rename], renamed)
    ((unit, path, rule, data),) = [(f.unit, f.path, f.rule, f.data) for f in found]
    assert (unit, path) == (Path((FieldStep(target),)), at)
    assert (rule, data) == ("write_after_segment_rename", {"segment": GUEST[1]})
    holding = {target: (fact,)}
    later = _touched_after_renames([rename], (target,), holding, renamed)
    assert [(f.unit, f.rule) for f in later] == [
        (Path((FieldStep(target),)), "write_after_segment_rename")
    ]


def test_an_exported_segment_offers_no_delegation_flags() -> None:
    stored: Json = {
        "segments": [
            {
                "id": 9,
                "logicalId": GUEST[2],
                "name": GUEST[1],
                "type": "REGULAR",
                "data": {
                    "segmentId": GUEST[0],
                    "delegateToEnterprise": True,
                    "delegateToEnterpriseProxy": True,
                },
            }
        ]
    }
    shown = json.dumps(named(OBJECTS, stored, Scope()))
    assert GUEST[1] in shown
    assert "delegate" not in shown.lower()
