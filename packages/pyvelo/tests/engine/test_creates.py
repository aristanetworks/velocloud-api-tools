import uuid
from collections.abc import Iterator, Mapping, Sequence
from typing import Any, Final

import pytest
from hub_helpers import HUB_B, ds_with_vpn
from pyvelo.engine.configuration import Unit
from pyvelo.engine.contracts import CallStep, CreateStep, ModuleStep, placeholder
from pyvelo.engine.creates import CreatePlan, create_jobs, plan_creates
from pyvelo.engine.emit import SaveStep
from pyvelo.engine.facts import EdgeFact, Facts, SegmentFact
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.minted import is_minted, unbound_answer
from pyvelo.engine.objects import ObjectPlan
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.records import Context
from pyvelo.engine.requires import EdgeKnown, ProfileKnown, SegmentOn
from pyvelo.engine.roles import RoleKey
from pyvelo.engine.save import ConfigurationPart, plan_save
from pyvelo.engine.schedule import Plan
from pyvelo.engine.schema import HubIdentity, LicenseIdentity, SegmentIdentity
from segment_helpers import GLOBAL, GUEST, Segment, ds_entry

from .test_names import StubLookup, StubTable

P1: Final = 100
P2: Final = 200
OLD: Final = 300
LICENSE: Final = LicenseIdentity("Standard", 9, 90, "SKU-1")
SEGMENTS: Final = tuple(
    SegmentIdentity(name, number, object_id, uuid.UUID(logical))
    for number, name, logical, object_id in (GLOBAL, GUEST)
)
NAMES: Final = StubLookup(
    *SEGMENTS,
    LICENSE,
    tables={
        SegmentIdentity: StubTable(),
        HubIdentity: StubTable(),
        LicenseIdentity: StubTable(),
    },
)
FACTS: Final = Facts(
    segments={
        GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2]),
        GUEST[0]: SegmentFact(GUEST[3], GUEST[1], GUEST[2]),
    },
    edges={HUB_B.logical_id: EdgeFact(HUB_B.id, HUB_B.name, profile=P2)},
    profile_segments={P1: frozenset({GLOBAL[0]}), P2: frozenset({GLOBAL[0]})},
)
CTX: Final = Context(names=NAMES, route_services=FACTS)
NO_OBJECTS: Final = ObjectPlan({}, ())
GUEST_SEGMENT: Final = ds_entry(GUEST)["segment"]
STORED: Final[Json] = {
    "profiles": [
        {"id": P1, "logicalId": str(uuid.UUID(int=P1)), "name": "P1"},
        {"id": P2, "logicalId": str(uuid.UUID(int=P2)), "name": "P2"},
        {"id": OLD, "logicalId": str(uuid.UUID(int=OLD)), "name": "Old"},
    ],
    "edges": [
        {
            "id": 77,
            "logicalId": str(uuid.UUID(int=77)),
            "name": "Gone",
            "profile": "Old",
            "model": "edge6X0",
            "license": "SKU-1",
        },
        {
            "id": HUB_B.id,
            "logicalId": HUB_B.logical_id,
            "name": HUB_B.name,
            "profile": "P2",
            "model": "edge6X0",
            "license": "SKU-1",
        },
    ],
}


def _creates(document: Json) -> CreatePlan:
    return plan_creates(STORED, document, CTX)


def _edge(profile: str) -> Json:
    return {"profile": profile, "model": "edge6X0", "license": "SKU-1"}


def _flat(found: Plan[SaveStep]) -> list[SaveStep]:
    return [step for each in found.rounds for step in each]


def _index(found: Plan[SaveStep], step: SaveStep) -> int:
    return next(at for at, held in enumerate(_flat(found)) if held is step)


def _round_of(found: Plan[SaveStep], step: SaveStep) -> int:
    return next(at for at, held in enumerate(found.rounds) if step in held)


def _create(found: Plan[SaveStep], unit: str) -> CreateStep:
    (step,) = [s for s in _flat(found) if isinstance(s, CreateStep) and s.unit == unit]
    return step


def _profile_units(config: int) -> dict[str, Unit]:
    data: Json = {"segments": [ds_with_vpn(GLOBAL)]}
    return {"deviceSettings": Unit("deviceSettings", config + 10, 5, data, {})}


def _guest_with_hub(hub: str) -> dict[str, Any]:
    descriptor = ds_entry(GUEST)["segment"]
    segment = {
        "segment_id": descriptor["segmentId"],
        "name": descriptor["name"],
        "type": descriptor["type"],
        "segment_logical_id": descriptor["segmentLogicalId"],
    }
    hubs = {hub: {"_op": "add", "name": hub, "type": "edgeHub"}}
    vpn = {"enabled": True, "hub_edges": {"enabled": True, "vpn_hubs": hubs}}
    body = {"_op": "add", "segment": segment, "vpn": vpn}
    return {"deviceSettings": {"segments": {GUEST[1]: body}}}


def _walk(value: Json, key: str | None = None) -> Iterator[tuple[str | None, Json]]:
    yield key, value
    if is_dict(value):
        for k, v in value.items():
            yield from _walk(v, k)
    elif is_list(value):
        for v in value:
            yield from _walk(v, key)


def _unbound_values(step: SaveStep) -> list[Json]:
    held: Json
    match step:
        case ModuleStep():
            held = {"data": step.data, "refs": step.refs}
        case CallStep() | CreateStep():
            held = step.params
        case _:
            held = step.row
    return [
        value
        for key, value in _walk(held)
        if unbound_answer(value) is not None
        or (isinstance(value, str) and is_minted(value))
        or (key in {"id", "enterpriseObjectId"} and is_minted(value))
    ]


def _no_unbound(found: Plan[SaveStep]) -> None:
    for step in _flat(found):
        assert _unbound_values(step) == []


def test_a_profile_and_an_edge_on_it_are_created_in_two_rounds() -> None:
    creates = _creates(
        {
            "profiles": {"Branch-2": {"description": "new"}},
            "edges": {"Store-9": _edge("Branch-2")},
        }
    )
    assert creates.findings == ()
    found = plan_save([], NO_OBJECTS, FACTS, CTX, creates=creates)
    assert refusals(found.findings) == ()
    assert [len(each) for each in found.rounds] == [1, 1]
    profile = _create(found, "profiles[Branch-2]")
    edge = _create(found, "edges[Store-9]")
    assert profile == CreateStep(
        "profile",
        "profiles[Branch-2]",
        "create",
        {"name": "Branch-2", "description": "new"},
    )
    assert edge == CreateStep(
        "edge",
        "edges[Store-9]",
        "create",
        {
            "configurationId": placeholder("answer", _index(found, profile), "id"),
            "name": "Store-9",
            "modelNumber": "edge6X0",
            "edgeLicenseId": LICENSE.id,
        },
    )
    _no_unbound(found)


def test_an_edge_on_an_existing_profile_takes_its_id() -> None:
    found = plan_save(
        [], NO_OBJECTS, FACTS, CTX, creates=_creates({"edges": {"S": _edge("P1")}})
    )
    (only,) = found.rounds
    (edge,) = only
    assert isinstance(edge, CreateStep)
    assert is_dict(edge.params)
    assert edge.params["configurationId"] == P1


def test_two_new_edges_each_the_others_hub_save_in_three_rounds() -> None:
    creates = _creates({"edges": {"E1": _edge("P1"), "E2": _edge("P2")}})
    parts = [
        ConfigurationPart("profile", P1, _profile_units(P1), _guest_with_hub("E2")),
        ConfigurationPart("profile", P2, _profile_units(P2), _guest_with_hub("E1")),
    ]
    found = plan_save(parts, NO_OBJECTS, FACTS, CTX, creates=creates)
    assert refusals(found.findings) == ()
    first, second, third = found.rounds
    made = {s.unit: s for s in first if isinstance(s, CreateStep)}
    assert sorted(made) == ["edges[E1]", "edges[E2]"]
    assert all(s.op == "create" for s in made.values())
    settings = [s for s in first if isinstance(s, ModuleStep)]
    assert [s.configuration_id for s in settings] == [P1, P2]
    assert len(first) == 4
    hub_of = {P1: made["edges[E2]"], P2: made["edges[E1]"]}
    calls = [s for s in second if isinstance(s, CallStep)]
    assert len(calls) == len(second) == 2
    for call in calls:
        assert call.enable
        config = call.key.configuration_id
        create = hub_of[config]
        assert call.key.role == "hub"
        assert is_dict(call.params)
        assert call.params["id"] == placeholder("answer", _index(found, create), "id")
        assert call.params["configurationId"] == config
    again = [s for s in third if isinstance(s, ModuleStep)]
    assert [s.configuration_id for s in again] == [P1, P2]
    for step in again:
        assert isinstance(step.configuration_id, int)
        create = hub_of[step.configuration_id]
        data: Any = step.data
        (guest,) = [s for s in data["segments"] if s["segment"] == GUEST_SEGMENT]
        (entry,) = guest["vpn"]["edgeToEdgeHub"]["vpnHubs"]
        assert entry["logicalId"] == placeholder(
            "answer", _index(found, create), "logicalId"
        )
    _no_unbound(found)


def test_a_new_edge_is_enabled_as_hub_after_its_create() -> None:
    facts = Facts(
        segments=FACTS.segments,
        profile_segments={P2: frozenset({GLOBAL[0], GUEST[0]})},
    )
    ctx = Context(names=NAMES, route_services=facts)
    data: Json = {"segments": [ds_with_vpn(GLOBAL), ds_with_vpn(GUEST)]}
    units = {"deviceSettings": Unit("deviceSettings", P1 + 10, 5, data, {})}
    hubs: Json = {"E": {"_op": "add", "name": "E", "type": "edgeHub"}}
    listed: Json = {"vpn": {"hub_edges": {"enabled": True, "vpn_hubs": hubs}}}
    document: Json = {"deviceSettings": {"segments": {GUEST[1]: listed}}}
    part = ConfigurationPart(
        "profile", P1, units, {"deviceSettings": document["deviceSettings"]}
    )
    creates = plan_creates(STORED, {"edges": {"E": _edge("P2")}}, ctx)
    found = plan_save([part], NO_OBJECTS, facts, ctx, creates=creates)
    assert refusals(found.findings) == ()
    create = _create(found, "edges[E]")
    (call,) = [s for s in _flat(found) if isinstance(s, CallStep)]
    (written,) = [s for s in _flat(found) if isinstance(s, ModuleStep)]
    assert _round_of(found, create) < _round_of(found, call)
    assert _round_of(found, call) < _round_of(found, written)
    _no_unbound(found)


def test_an_edge_and_its_profile_are_deleted_edge_first() -> None:
    creates = _creates(
        {"profiles": {"Old": {"_op": "delete"}}, "edges": {"Gone": {"_op": "delete"}}}
    )
    found = plan_save([], NO_OBJECTS, FACTS, CTX, creates=creates)
    assert refusals(found.findings) == ()
    assert found.rounds == (
        (CreateStep("edge", "edges[Gone]", "delete", {"id": 77}),),
        (CreateStep("profile", "profiles[Old]", "delete", {"id": OLD}),),
    )


def test_a_profile_still_holding_an_edge_is_not_deleted() -> None:
    creates = _creates({"profiles": {"Old": {"_op": "delete"}}})
    found = plan_save([], NO_OBJECTS, FACTS, CTX, creates=creates)
    assert {f.rule for f in refusals(found.findings)} == {"cycle"}
    assert found.rounds == ()


def _hub_listed() -> ConfigurationPart:
    data: Json = {"segments": [ds_with_vpn(GLOBAL), ds_with_vpn(GUEST, hubs=(HUB_B,))]}
    units = {"deviceSettings": Unit("deviceSettings", P1 + 10, 5, data, {})}
    key = RoleKey(HUB_B.logical_id, P1, GUEST[0], "hub")
    role: Json = {
        "hub": HUB_B.logical_id,
        "kind": "edge",
        "name": HUB_B.name,
        "configurationId": P1,
        "segmentId": GUEST[0],
        "segmentObjectId": GUEST[3],
        "role": "hub",
        "targetId": HUB_B.id,
    }
    gone: Json = {HUB_B.logical_id: {"_op": "delete"}}
    document: Mapping[str, Json] = {
        "deviceSettings": {
            "segments": {
                GUEST[1]: {"vpn": {"hub_edges": {"enabled": False, "vpn_hubs": gone}}}
            }
        }
    }
    return ConfigurationPart("profile", P1, units, document, stored_roles={key: role})


def test_an_edge_named_by_a_hub_list_is_deleted_after_the_list_drops_it() -> None:
    creates = _creates({"edges": {HUB_B.name: {"_op": "delete"}}})
    found = plan_save([_hub_listed()], NO_OBJECTS, FACTS, CTX, creates=creates)
    assert refusals(found.findings) == ()
    steps = _flat(found)
    delete = _create(found, f"edges[{HUB_B.name}]")
    assert delete.params == {"id": HUB_B.id}
    others: Sequence[SaveStep] = [
        s for s in steps if isinstance(s, ModuleStep | CallStep)
    ]
    assert {type(s) for s in others} == {ModuleStep, CallStep}
    for step in others:
        assert _round_of(found, step) < _round_of(found, delete)


def test_an_edge_still_named_by_a_hub_list_is_not_deleted() -> None:
    part = _hub_listed()
    kept = ConfigurationPart(
        "profile", P1, part.units, {}, stored_roles=part.stored_roles
    )
    creates = _creates({"edges": {HUB_B.name: {"_op": "delete"}}})
    found = plan_save([kept], NO_OBJECTS, FACTS, CTX, creates=creates)
    assert {f.rule for f in refusals(found.findings)} == {"cycle"}


def test_a_change_of_an_existing_edges_profile_is_refused() -> None:
    creates = _creates({"edges": {"Gone": _edge("P1")}})
    (found,) = creates.findings
    assert (found.rule, found.severity, found.unit, found.path, found.data) == (
        "record_change",
        "refusal",
        Path((FieldStep("edges[Gone]"),)),
        Path((FieldStep("profile"),)),
        {"field": "profile", "stored": "Old", "document": "P1"},
    )
    saved = plan_save([], NO_OBJECTS, FACTS, CTX, creates=creates)
    assert saved.rounds == ()
    assert found in saved.findings


def _licensed(*held: LicenseIdentity) -> Context:
    names = StubLookup(*SEGMENTS, *held, tables=NAMES.tables)
    return Context(names=names, route_services=FACTS)


def _refused_license(ctx: Context, sku: str) -> None:
    edge: Json = {"profile": "P1", "model": "edge6X0", "license": sku}
    creates = plan_creates(STORED, {"edges": {"S": edge}}, ctx)
    found = plan_save([], NO_OBJECTS, FACTS, ctx, creates=creates)
    assert found.rounds == ()
    (refused,) = refusals(found.findings)
    assert (refused.rule, refused.unit, refused.path, refused.data) == (
        "names",
        Path((FieldStep("edges[S]"),)),
        Path((FieldStep("license"),)),
        {"kind": "license", "sku": sku},
    )


def test_an_edge_with_an_unknown_license_sku_is_refused() -> None:
    _refused_license(_licensed(LICENSE), "SKU-2")


def test_an_edge_whose_license_sku_two_licenses_share_is_refused() -> None:
    twin = LicenseIdentity("Standard Plus", 10, 100, "SKU-1")
    _refused_license(_licensed(LICENSE, twin), "SKU-1")


def test_an_existing_edge_stated_as_stored_is_no_change() -> None:
    creates = _creates({"edges": {"Gone": _edge("Old")}})
    assert creates.findings == ()
    assert creates.units == {}


def test_a_document_for_the_modules_of_a_profile_created_in_this_save_is_refused() -> (
    None
):
    creates = _creates({"profiles": {"Branch-2": {}}})
    part = ConfigurationPart("profile", -1, {}, _guest_with_hub("E2"), name="Branch-2")
    found = plan_save([part], NO_OBJECTS, FACTS, CTX, creates=creates)
    assert found.rounds == ()
    (refused,) = refusals(found.findings)
    assert (refused.rule, refused.unit, refused.path, refused.data) == (
        "created_configuration_written",
        Path((FieldStep("profiles[Branch-2]"),)),
        Path(()),
        {"kind": "profile", "name": "Branch-2"},
    )


def _hub_on_new_profile(segment: Segment, held: Sequence[Segment]) -> ConfigurationPart:
    data: Json = {"segments": [ds_with_vpn(s) for s in held]}
    units = {"deviceSettings": Unit("deviceSettings", P1 + 10, 5, data, {})}
    hubs: Json = {"E": {"_op": "add", "name": "E", "type": "edgeHub"}}
    listed: Json = {"vpn": {"hub_edges": {"enabled": True, "vpn_hubs": hubs}}}
    document: Mapping[str, Json] = {
        "deviceSettings": {"segments": {segment[1]: listed}}
    }
    return ConfigurationPart("profile", P1, units, document)


def _new_profile_and_edge() -> CreatePlan:
    return _creates({"profiles": {"Branch-2": {}}, "edges": {"E": _edge("Branch-2")}})


def test_a_new_edge_on_a_new_profile_is_a_hub_on_the_global_segment() -> None:
    part = _hub_on_new_profile(GLOBAL, (GLOBAL,))
    found = plan_save([part], NO_OBJECTS, FACTS, CTX, creates=_new_profile_and_edge())
    assert refusals(found.findings) == ()
    profile = _create(found, "profiles[Branch-2]")
    edge = _create(found, "edges[E]")
    (call,) = [s for s in _flat(found) if isinstance(s, CallStep)]
    written = [s for s in _flat(found) if isinstance(s, ModuleStep)]
    assert _round_of(found, profile) < _round_of(found, edge)
    assert _round_of(found, edge) < _round_of(found, call)
    assert _round_of(found, call) < max(_round_of(found, s) for s in written)
    assert is_dict(call.params)
    assert call.params["id"] == placeholder("answer", _index(found, edge), "id")
    _no_unbound(found)


def test_a_new_edge_on_a_new_profile_is_not_a_hub_on_another_segment() -> None:
    part = _hub_on_new_profile(GUEST, (GLOBAL, GUEST))
    found = plan_save([part], NO_OBJECTS, FACTS, CTX, creates=_new_profile_and_edge())
    assert found.rounds == ()
    (refused,) = refusals(found.findings)
    hubs = Path(
        (
            FieldStep("segments"),
            ItemStep(GUEST[1]),
            FieldStep("vpn"),
            FieldStep("edgeToEdgeHub"),
            FieldStep("vpnHubs"),
        )
    )
    assert (refused.rule, refused.unit, refused.path, refused.data) == (
        "segment_on_created_profile",
        Path((FieldStep(f"configurations[{P1}].deviceSettings"),)),
        hubs,
        {"profile": "Branch-2", "segment": GUEST[1]},
    )


def test_a_created_profile_holds_the_global_segment_and_a_created_edge_is_known() -> (
    None
):
    logical = {"profiles[Branch-2]": "p-logical", "edges[E]": "E-LOGICAL"}
    ids = {"profiles[Branch-2]": -1, "edges[E]": -2}
    jobs = {
        j.job.target: j.job for j in create_jobs(_new_profile_and_edge(), logical, ids)
    }
    assert jobs["profiles[Branch-2]"].creates == {
        ProfileKnown("Branch-2"),
        SegmentOn(-1, GLOBAL[0]),
    }
    assert jobs["edges[E]"].creates == {EdgeKnown("e-logical")}


def test_a_new_edge_is_refused_where_its_profile_holds_no_section_for_its_model() -> (
    None
):
    models = {"P1": frozenset({"edge6X0"}), "P2": frozenset()}

    def refused(document: Json) -> list[Mapping[str, Json]]:
        found = plan_creates(STORED, document, CTX, models=models)
        return [f.data for f in refusals(found.findings)]

    assert refused({"edges": {"E": _edge("P1")}}) == []
    assert refused({"edges": {"E": _edge("P2")}}) == [
        {"edge": "E", "model": "edge6X0", "profile": "P2"}
    ]
    cloned: Json = {"profiles": {"New": {}}, "edges": {"E": _edge("New")}}
    assert refused(cloned) == []
    assert refused({"edges": {"Gone": {"_op": "delete"}}}) == []


@pytest.mark.parametrize("empty", [None, ""])
def test_a_complete_document_need_not_state_an_empty_record_description(
    empty: Json,
) -> None:
    profiles = STORED["profiles"]
    assert is_list(profiles)
    stored: Json = {
        **STORED,
        "profiles": [
            {**row, "description": empty}
            if is_dict(row) and row["name"] == "P1"
            else row
            for row in profiles
        ],
    }
    document: Json = {
        "_form": "complete",
        "profiles": {"P1": {}, "P2": {}, "Old": {}},
        "edges": {"Gone": _edge("Old"), HUB_B.name: _edge("P2")},
    }
    found = plan_creates(stored, document, CTX)
    assert found.findings == ()
    assert not found.units
