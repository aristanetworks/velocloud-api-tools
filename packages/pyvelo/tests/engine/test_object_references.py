import copy
from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Any, Final

import pytest
from hub_helpers import HUB_A, ds_with_vpn
from pyvelo.engine.annotations import RefRow
from pyvelo.engine.contracts import RowIds, plan_row
from pyvelo.engine.derive import client_refs
from pyvelo.engine.diff import Add, Edit, Remove, diff
from pyvelo.engine.emit import emit
from pyvelo.engine.facts import Facts, SegmentFact, ServiceFact
from pyvelo.engine.findings import refusals
from pyvelo.engine.jobs import EditJob, Pointer, root_of, scope_of
from pyvelo.engine.json import Json
from pyvelo.engine.objects import (
    ObjectPlan,
    ObjectUnit,
    object_jobs,
    plan_objects,
    stored_objects,
)
from pyvelo.engine.order import Job, Rounds, Start, Stuck, order
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context
from pyvelo.engine.requires import (
    Exists,
    Fact,
    NameFree,
    ObjectKnown,
    SetMember,
    jobs_of,
    object_kinds_of,
    references,
)
from pyvelo.engine.schedule import SimState
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of
from segment_helpers import GLOBAL, GUEST, ds_entry, firewall_entry

CORP: Final = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
BRANCH: Final = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
RULE: Final = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
FILTER: Final = "77777777-7777-4777-8777-777777777777"
GROUP: Final = "55555555-5555-4555-8555-555555555555"
SSG: Final = "88888888-8888-4888-8888-888888888888"
FLOWS: Final = "66666666-6666-4666-8666-666666666666"
PROFILE: Final = 100
OTHER: Final = 200
FACTS: Final = Facts(
    segments={
        GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2]),
        GUEST[0]: SegmentFact(GUEST[3], GUEST[1], GUEST[2]),
    },
    services={FLOWS: ServiceFact(61, "netflowCollector")},
)
CTX: Final = Context()


def _row(row_id: int, logical_id: str, name: str, data: Json, **row: Json) -> Json:
    return {
        "id": row_id,
        "logicalId": logical_id,
        "name": name,
        "enterpriseId": 7,
        "data": data,
        **row,
    }


def _dns(row_id: int, logical_id: str, name: str) -> Json:
    data: Json = {"isPrivate": False, "ipv4Servers": ["10.0.0.1"]}
    return _row(row_id, logical_id, name, data, type="dns")


def _segment(row_id: int, segment: tuple[int, str, str, int]) -> Json:
    data: Json = {"segmentId": segment[0]}
    return _row(row_id, segment[2], segment[1], data, type="REGULAR")


ROWS: Final[dict[str, list[Json]]] = {
    "services.dns": [_dns(5, CORP, "Corp DNS"), _dns(6, BRANCH, "Branch")],
    "object_groups.address": [
        _row(8, GROUP, "Servers", [{"ip": "10.0.0.0", "mask": "255.0.0.0"}])
    ],
    "security_objects.service_group": [_row(9, SSG, "Strict", {"antiVirus": True})],
    "segments": [_segment(GLOBAL[3], GLOBAL), _segment(GUEST[3], GUEST)],
}
NAMES: Final = {
    kind: frozenset(str(row["name"]) for row in rows if isinstance(row, dict))
    for kind, rows in ROWS.items()
}


def _dns_settings(service: str | None) -> dict[str, Any]:
    primary: dict[str, Any] = {"ref": "deviceSettings:dns:primaryProvider"}
    if service is not None:
        primary["service"] = service
    return {
        "primaryProvider": primary,
        "backupProvider": {"ref": "deviceSettings:dns:backupProvider"},
        "privateProviders": {"ref": "deviceSettings:dns:privateProviders"},
    }


def _profile(*segments: Any, config: int = PROFILE) -> Json:
    return {
        "id": 10,
        "version": 1,
        "configurationId": config,
        "data": {"segments": list(segments)},
    }


def _data(*segments: Any) -> Json:
    return {"segments": list(segments)}


def _held(unit: Json) -> Json:
    return unit.get("data") if isinstance(unit, dict) else None


def _global(service: str | None) -> dict[str, Any]:
    entry = ds_entry(GLOBAL)
    entry["dns"] = _dns_settings(service)
    return entry


def _state(units: Mapping[str, Json]) -> SimState:
    return SimState(units, {}, FACTS, "profile")


def _edits(module: str, start: Json, end: Json) -> tuple[Edit, ...]:
    return diff(root_of(module), start, end, scope_of(module, "profile"))


type _Jobs = list[EditJob[Any, Fact]]


def _planned(
    units: Mapping[str, Json], ends: Mapping[str, Json], plan: ObjectPlan
) -> tuple[_Jobs, Start[Fact, Pointer], Any]:
    pending = {
        module: _edits(module, _held(units[module]), end)
        for module, end in ends.items()
    }
    made = jobs_of(pending, (), _state(units), objects=ROWS)
    every: _Jobs = [*made.jobs, *object_jobs(plan, NAMES)]
    return every, made.start, made


def _delete(kind: str, name: str) -> ObjectPlan:
    steps = kind.split(".")
    document: Json = {"_op": "delete"}
    for step in reversed([*steps, name]):
        document = {step: document}
    plan = plan_objects(stored_objects(ROWS), document, CTX)
    assert not plan.findings
    return plan


def _round_of(rounds: Rounds, jobs: _Jobs, target: str) -> int:
    return next(
        at
        for at, sent in enumerate(rounds.rounds)
        if any(jobs[i].job.target == target for i in sent)
    )


def test_a_service_delete_waits_for_the_profile_write_that_drops_it() -> None:
    units = {"deviceSettings": _profile(_global(CORP))}
    ends = {"deviceSettings": _data(_global(BRANCH))}
    jobs, start, _ = _planned(units, ends, _delete("services.dns", "Corp DNS"))
    result = order([j.job for j in jobs], start)
    assert isinstance(result, Rounds)
    assert _round_of(result, jobs, "deviceSettings") < _round_of(
        result, jobs, "services.dns[Corp DNS]"
    )


def test_a_service_delete_with_a_profile_still_naming_it_is_refused_naming_the_field() -> (  # noqa: E501 (a test's name)
    None
):
    units = {"deviceSettings": _profile(_global(CORP))}
    jobs, start, made = _planned(units, {}, _delete("services.dns", "Corp DNS"))
    result = order([j.job for j in jobs], start)
    assert isinstance(result, Stuck)
    emitted = emit(
        result,
        jobs,
        units,
        ends=made.ends,
        config=made.config,
        enterprise_id=None,
        touched=(),
        reread=made.pointers,
        layer="profile",
    )
    (found,) = emitted.findings
    assert (found.rule, found.severity) == ("cycle", "refusal")
    assert found.unit == Path((FieldStep("services.dns[Corp DNS]"),))
    assert found.data == {
        "waits_on": [
            {
                "referred_by": {
                    "unit": "deviceSettings",
                    "path": 'segments["Global Segment"].dns.primary_provider.service',
                }
            }
        ]
    }


def test_a_service_renamed_while_a_profile_uses_it_needs_no_module_write() -> None:
    units = {"deviceSettings": _profile(_global(CORP))}
    document: Json = {"services": {"dns": {"Corp DNS 2": {"_was": ["Corp DNS"]}}}}
    plan = plan_objects(stored_objects(ROWS), document, CTX)
    jobs, start, _ = _planned(units, {}, plan)
    (renamed,) = jobs
    assert renamed.job.target == "services.dns[Corp DNS 2]"
    assert not any(isinstance(f, ObjectKnown) for f in renamed.job.deletes)
    assert renamed.job.creates == frozenset({NameFree("services.dns", "Corp DNS")})
    assert order([j.job for j in jobs], start) == Rounds(((0,),))


def _firewall(group: str | None) -> dict[str, Any]:
    entry = firewall_entry(GLOBAL, rule_logical_id=RULE)
    (rule,) = entry["outbound"]
    if group is not None:
        rule["match"]["dAddressGroup"] = group
    return entry


def test_an_address_group_delete_waits_for_the_firewall_rule_that_drops_it() -> None:
    units = {"firewall": _profile(_firewall(GROUP))}
    ends = {"firewall": _data(_firewall(None))}
    jobs, start, _ = _planned(units, ends, _delete("object_groups.address", "Servers"))
    result = order([j.job for j in jobs], start)
    assert isinstance(result, Rounds)
    assert _round_of(result, jobs, "firewall") < _round_of(
        result, jobs, "object_groups.address[Servers]"
    )


def _qualified(job: Job[Fact, Pointer], config: int) -> Job[Fact, Pointer]:
    def moved(pointer: Pointer) -> Pointer:
        return replace(pointer, target=f"configurations[{config}].{pointer.target}")

    return replace(
        job,
        target=f"configurations[{config}].{job.target}",
        stops_pointing=frozenset((f, moved(p)) for f, p in job.stops_pointing),
        starts_pointing=tuple((f, moved(p)) for f, p in job.starts_pointing),
    )


def test_a_segment_delete_waits_for_each_profile_that_drops_it() -> None:
    plan = _delete("segments", "Guest")
    every: list[Job[Fact, Pointer]] = []
    pointers: dict[Fact, tuple[Pointer, ...]] = {}
    for config in (PROFILE, OTHER):
        unit = _profile(ds_entry(GLOBAL), ds_entry(GUEST), config=config)
        units = {"deviceSettings": unit}
        end = _data(ds_entry(GLOBAL))
        pending = {"deviceSettings": _edits("deviceSettings", _held(unit), end)}
        made = jobs_of(pending, (), _state(units), objects=ROWS)
        every.extend(_qualified(j.job, config) for j in made.jobs)
        for fact, held in made.start.pointers.items():
            moved = tuple(
                replace(p, target=f"configurations[{config}].{p.target}") for p in held
            )
            pointers[fact] = (*pointers.get(fact, ()), *moved)
    (deleted,) = object_jobs(plan, NAMES)
    every.append(deleted.job)
    exists = Exists(_state({}), None, objects=ROWS)
    result = order(every, Start(exists, pointers))
    assert isinstance(result, Rounds)
    last = len(every) - 1
    assert result.rounds[-1] == (last,)
    assert all(last not in sent for sent in result.rounds[:-1])
    assert pointers[ObjectKnown("segments", GUEST[2])]


def test_a_delete_that_frees_a_name_goes_before_the_insert_that_takes_it() -> None:
    (stored,) = [r for r in ROWS["services.dns"] if _named(r, "Corp DNS")]
    new: Json = {"name": "Corp DNS", "data": {"ipv4Servers": ["10.9.9.9"]}}
    dns = Path((FieldStep("services"), FieldStep("dns")))
    named = dns.child(ItemStep("Corp DNS"))
    units = {
        "services.dns[Corp DNS]": ObjectUnit(
            "services.dns", "services.dns[Corp DNS]", None, new, (Add(dns, new, None),)
        ),
        "services.dns[Corp DNS]#old": ObjectUnit(
            "services.dns",
            "services.dns[Corp DNS]#old",
            stored,
            None,
            (Remove(named, stored),),
        ),
    }
    jobs = object_jobs(ObjectPlan(units, ()), NAMES)
    insert, delete = (j.job for j in jobs)
    assert NameFree("services.dns", "Corp DNS") in insert.needs_before
    assert NameFree("services.dns", "Corp DNS") in delete.creates
    exists = Exists(_state({}), None, objects=ROWS)
    assert order([insert, delete], Start(exists, {})) == Rounds(((1,), (0,)))


def _named(row: Json, name: str) -> bool:
    return isinstance(row, dict) and row.get("name") == name


def test_a_set_member_of_one_profile_does_not_meet_a_need_of_another() -> None:
    unit: Json = {
        "id": 10,
        "version": 1,
        "configurationId": PROFILE,
        "data": {"segments": [ds_with_vpn(GLOBAL, backhaul=(HUB_A,))]},
    }
    exists = Exists(_state({"deviceSettings": unit}), PROFILE)
    member = SetMember("backhaul_hub", GLOBAL[0], HUB_A.logical_id)
    assert exists(member)
    assert exists(replace(member, configuration=PROFILE))
    assert not exists(replace(member, configuration=OTHER))
    made = Job[Fact, Pointer](
        f"configurations[{PROFILE}].deviceSettings",
        creates=frozenset({replace(member, configuration=PROFILE)}),
    )
    needing = Job[Fact, Pointer](
        f"configurations[{OTHER}].QOS",
        needs_at_write=(replace(member, configuration=OTHER),),
    )
    result = order([made, needing], Start(lambda _: False, {}))
    assert isinstance(result, Stuck)
    assert result.rounds == ((0,),)
    assert set(result.waits) == {1}


def _ref_row(path: Sequence[str]) -> RefRow | None:
    node: Any = schema_of(MODULE_ROOTS["deviceSettings"])
    found = None
    for wire in path:
        while not isinstance(node, Object):
            node = node.item if hasattr(node, "item") else node.variants[0]
        found = node.by_wire_or_key[wire]
        node = found.node
    return None if found is None else found.annotation(RefRow)


NETFLOW: Final = (
    "segments",
    "netflow",
    "collectors",
)


def test_the_three_rows_are_declared_and_a_new_service_plans_its_row() -> None:
    collector = _ref_row((*NETFLOW, "logicalId"))
    filtered = _ref_row((*NETFLOW, "filterList", "logicalId"))
    tag = _ref_row(("routedInterfaces", "v6Detail", "addressing", "tagLogicalId"))
    assert collector is not None
    assert filtered is not None
    assert tag is not None
    assert (collector.name, collector.scope) == (
        "deviceSettings:segment:netflowCollectors",
        "segment",
    )
    assert (filtered.name, filtered.scope) == (
        "deviceSettings:segment:netflowFilters",
        "segment",
    )
    assert tag.name == "deviceSettings:interface:prefixTag"
    raw: dict[str, Any] = {"segments": [ds_entry(GLOBAL)]}
    netflow: dict[str, Any] = {
        **raw["segments"][0]["netflow"],
        "enabled": True,
        "collectors": [
            {
                "logicalId": FLOWS,
                "name": "Flows",
                "type": "netflowCollector",
                "filterList": [
                    {"logicalId": FILTER, "name": "F", "type": "netflowFilter"}
                ],
                "allowAllSegment": False,
            }
        ],
    }
    document: dict[str, Any] = copy.deepcopy(raw)
    document["segments"][0]["netflow"] = netflow
    segment_row: Json = {
        "enterpriseObjectId": GLOBAL[3],
        "logicalId": GLOBAL[2],
        "data": {"segmentId": GLOBAL[0]},
    }
    refs: dict[str, Json] = {"deviceSettings:segment": [segment_row]}
    planned = plan_row(
        "deviceSettings",
        raw,
        document,
        Context(scope=Scope("profile", "deviceSettings")),
        refs=refs,
        facts=FACTS,
        send_refs=True,
        ids=RowIds(PROFILE, 10),
    )
    assert planned.payload == document
    assert {(key.ref, key.logical_id) for key in planned.rows.added} == {
        ("deviceSettings:segment:netflowCollectors", FLOWS),
        ("deviceSettings:segment:netflowFilters", FILTER),
    }
    assert {(f.rule, f.data["ref"]) for f in planned.findings} == {
        ("unknown_referent", "deviceSettings:segment:netflowFilters")
    }


def _stored_ref(ref: str, object_id: int, logical_id: str) -> Json:
    return {
        "configurationId": PROFILE,
        "moduleId": 10,
        "enterpriseObjectId": object_id,
        "ref": ref,
        "segmentObjectId": GLOBAL[3],
        "logicalId": logical_id,
    }


@pytest.mark.parametrize("edited", [False, True])
def test_a_stored_row_naming_a_missing_service_is_a_warning(*, edited: bool) -> None:
    raw: dict[str, Any] = {"segments": [ds_entry(GLOBAL)]}
    raw["segments"][0]["netflow"] = {
        "enabled": True,
        "collectors": [
            {
                "logicalId": FLOWS,
                "name": "Flows",
                "type": "netflowCollector",
                "filterList": [
                    {"logicalId": FILTER, "name": "F", "type": "netflowFilter"}
                ],
                "allowAllSegment": False,
            }
        ],
    }
    document: dict[str, Any] = copy.deepcopy(raw)
    if edited:
        document["segments"][0]["netflow"]["enabled"] = False
    collectors = "deviceSettings:segment:netflowCollectors"
    filters = "deviceSettings:segment:netflowFilters"
    refs: dict[str, Json] = {
        "deviceSettings:segment": [
            {
                "enterpriseObjectId": GLOBAL[3],
                "logicalId": GLOBAL[2],
                "data": {"segmentId": GLOBAL[0]},
            }
        ],
        collectors: [_stored_ref(collectors, 61, FLOWS)],
        filters: [_stored_ref(filters, 999, FILTER)],
    }
    planned = plan_row(
        "deviceSettings",
        raw,
        document,
        Context(scope=Scope("profile", "deviceSettings")),
        refs=refs,
        facts=FACTS,
        send_refs=True,
        ids=RowIds(PROFILE, 10),
    )
    assert [(f.rule, f.severity, f.data["ref"]) for f in planned.findings] == [
        ("unknown_referent", "warning", filters)
    ]
    assert refusals(planned.findings) == ()


def test_a_prefix_tag_is_declared_but_plans_no_row() -> None:
    raw: dict[str, Any] = {"segments": [ds_entry(GLOBAL)]}
    document: dict[str, Any] = copy.deepcopy(raw)
    document["routedInterfaces"] = [
        {
            "name": "GE3",
            "v6Detail": {"addressing": {"type": "DHCP_PD", "tagLogicalId": FLOWS}},
        }
    ]
    planned = plan_row(
        "deviceSettings",
        raw,
        document,
        Context(scope=Scope("profile", "deviceSettings")),
        refs={},
        facts=FACTS,
        send_refs=True,
        ids=RowIds(PROFILE, 10),
    )
    assert "deviceSettings:interface:prefixTag" not in {
        key.ref for key in planned.rows.added
    }
    assert "deviceSettings:interface:prefixTag" not in client_refs(
        schema_of(MODULE_ROOTS["deviceSettings"])
    )


def _group_rule(group: str | None) -> dict[str, Any]:
    entry = firewall_entry(GLOBAL, rule_logical_id=RULE)
    (rule,) = entry["outbound"]
    rule["securityServiceGroup"] = group
    return entry


def _security_groups(data: Json) -> list[ObjectKnown]:
    found = references("firewall", data, PROFILE, "profile")
    return [
        known
        for known, _ in found.objects
        if known.kind == "security_objects.service_group"
    ]


def test_a_firewall_rule_naming_a_security_service_group_points_at_it() -> None:
    data = _data(_group_rule(SSG))
    assert _security_groups(data) == [
        ObjectKnown("security_objects.service_group", SSG)
    ]


def test_a_firewall_rule_with_no_security_service_group_points_at_nothing() -> None:
    data = _data(_group_rule(None))
    assert _security_groups(data) == []


def test_the_object_kinds_a_module_can_reference() -> None:
    assert object_kinds_of("firewall") == {
        "object_groups.address",
        "object_groups.port",
        "security_objects.service_group",
    }
    assert object_kinds_of("deviceSettings") == {
        "services.dns",
        "services.netflowCollector",
        "services.netflowFilter",
        "services.prefixTag",
    }


def test_a_kind_missing_from_the_rows_is_unread_and_an_empty_kind_refuses() -> None:
    known = ObjectKnown("object_groups.port", "00000000-0000-4000-8000-0000000000aa")
    assert Exists(_state({}), None, objects=ROWS).object_holds(known)
    empty = {**ROWS, "object_groups.port": []}
    assert not Exists(_state({}), None, objects=empty).object_holds(known)
