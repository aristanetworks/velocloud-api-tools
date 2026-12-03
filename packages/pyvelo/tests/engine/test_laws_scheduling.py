from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, cast

from hub_helpers import Hub, backhaul_entry, backhaul_rule
from hypothesis import given
from hypothesis import strategies as st
from pyvelo.engine.contracts import PROPAGATION, CallStep, ModuleStep
from pyvelo.engine.diff import Edit, EditError, apply, diff
from pyvelo.engine.facts import EdgeFact, Facts
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.places import Scope
from pyvelo.engine.requires import holds
from pyvelo.engine.roles import RoleEdit, RoleKey
from pyvelo.engine.schedule import Plan, SimState, requirements, schedule
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from segment_helpers import GLOBAL, GUEST, VOICE, Segment, firewall_entry, qos_entry
from tracked_pointers import tracked_and_read

from .strategies import LAW_MODULES, PROPERTY_SETTINGS, raw_and_edits

CONFIG: Final = 100
OTHER: Final = 200
HUBS: Final = (
    "a1a1a1a1-a1a1-4a1a-8a1a-a1a1a1a1a1a1",
    "b2b2b2b2-b2b2-4b2b-8b2b-b2b2b2b2b2b2",
    "c3c3c3c3-c3c3-4c3c-8c3c-c3c3c3c3c3c3",
)
TYPED: Final = (GLOBAL, GUEST, VOICE)
SEGMENTS: Final = tuple(segment[0] for segment in TYPED)
FACTS: Final = Facts(
    edges={
        hub: EdgeFact(31 + i, f"Hub-{i}", profile=OTHER) for i, hub in enumerate(HUBS)
    },
    profile_segments={OTHER: frozenset(SEGMENTS), CONFIG: frozenset(SEGMENTS)},
)


def _with_hubs(value: Json, hubs: list[str]) -> Json:
    if is_dict(value):
        return {
            key: hubs[len(key) % len(hubs)]
            if key == "edgeLogicalId"
            else _with_hubs(item, hubs)
            for key, item in value.items()
        }
    if is_list(value):
        return [_with_hubs(item, hubs) for item in value]
    return value


def _entry(role_key: RoleKey) -> Json:
    return {
        "hub": role_key.hub,
        "kind": "edge",
        "name": "Hub",
        "configurationId": role_key.configuration_id,
        "segmentId": role_key.segment_id,
        "segmentObjectId": 500 + role_key.segment_id,
        "role": role_key.role,
        "targetId": 31,
    }


@dataclass(frozen=True)
class Case:
    pending: Mapping[str, tuple[Edit, ...]]
    roles: tuple[RoleEdit, ...]
    state: SimState


ALL_KEYS: Final = tuple(
    RoleKey(hub, CONFIG, segment, "hub") for hub in HUBS for segment in SEGMENTS
)


def _rule(segment: Segment, number: int, hub: str) -> Json:
    rule = backhaul_rule(
        f"Rule {number}", backhaul_entry(Hub("edge", 31, hub, "Hub"), hub)
    )
    rule["ruleLogicalId"] = f"00000000-0000-4000-8000-{segment[0]:04d}{number:08d}"
    return rule


def _qos(rules: Mapping[int, Mapping[int, str]]) -> Json:
    return {
        "segments": [
            qos_entry(
                segment,
                rules=[
                    cast("dict[str, Json]", _rule(segment, n, hub))
                    for n, hub in sorted(rules.get(segment[0], {}).items())
                ],
            )
            for segment in TYPED
        ]
    }


def _firewall(named: Mapping[int, str]) -> Json:
    return {
        "segments": [
            firewall_entry(segment, rule_logical_id=named.get(segment[0], HUBS[0]))
            for segment in TYPED
        ]
    }


@st.composite
def _hubbed(draw: st.DrawFn) -> Mapping[int, Mapping[int, str]]:
    return {
        segment: {
            number: draw(st.sampled_from(HUBS))
            for number in range(4)
            if draw(st.booleans())
        }
        for segment in SEGMENTS
    }


@st.composite
def _typical(draw: st.DrawFn, module: str) -> tuple[Json, Json]:
    if module == "QOS":
        return _qos(draw(_hubbed())), _qos(draw(_hubbed()))
    pick = st.dictionaries(st.sampled_from(SEGMENTS), st.sampled_from(HUBS))
    return _firewall(draw(pick)), _firewall(draw(pick))


@st.composite
def cases(draw: st.DrawFn) -> Case:
    modules = draw(st.lists(st.sampled_from(LAW_MODULES), min_size=1, unique=True))
    hubs: list[str] = draw(st.lists(st.sampled_from(HUBS), min_size=1, max_size=3))
    units: dict[str, Json] = {}
    pending: dict[str, tuple[Edit, ...]] = {}
    for index, module in enumerate(modules):
        root = schema_of(MODULE_ROOTS[module])
        if draw(st.booleans()):
            raw, edited = draw(_typical(module))
        else:
            raw, edited = draw(raw_and_edits(root, max_depth=5))
            raw = _with_hubs(raw, hubs)
            edited = _with_hubs(edited, list(reversed(hubs)))
        try:
            found = diff(root, raw, edited, Scope("profile", module))
        except EditError:
            found = ()
        units[module] = {
            "id": 11 + index,
            "version": 1,
            "configurationId": CONFIG,
            "data": raw,
        }
        if found:
            pending[module] = found
    stored = [k for k in ALL_KEYS if draw(st.booleans())]
    removed = [k for k in stored if draw(st.booleans())]
    added = [k for k in ALL_KEYS if k not in stored and draw(st.booleans())]
    roles = (
        *(RoleEdit(k, _entry(k), None) for k in removed),
        *(RoleEdit(k, None, _entry(k)) for k in added),
    )
    held = {k: _entry(k) for k in stored}
    return Case(pending, roles, SimState(units, held, FACTS))


def _released(role_key: RoleKey) -> tuple[RoleKey, ...]:
    row = next(r for r in PROPAGATION if r.effect == "released")
    if role_key.role != "hub":
        return ()
    return tuple(
        RoleKey(role_key.hub, role_key.configuration_id, role_key.segment_id, role)
        for role in row.targets
        if role in ("bridge", "backhaul")
    )


def _after(state: SimState, step_round: tuple[ModuleStep | CallStep, ...]) -> SimState:
    units = dict(state.units)
    roles = dict(state.roles)
    for step in step_round:
        if isinstance(step, ModuleStep):
            held = units.get(step.module)
            base = dict(held) if is_dict(held) else {}
            base["data"] = step.data
            units[step.module] = base
        elif step.enable:
            roles[step.key] = None
        else:
            for gone in (step.key, *_released(step.key)):
                _ = roles.pop(gone, None)
    return SimState(units, roles, state.facts)


def _states(case: Case, plan: Plan) -> list[SimState]:
    found = [case.state]
    for step_round in plan.rounds:
        found.append(_after(found[-1], step_round))
    return found


def _unmet(state: SimState) -> set[tuple[str, str, Json]]:
    unmet: set[tuple[str, str, Json]] = set()
    for module, held in state.units.items():
        data = held.get("data") if is_dict(held) else None
        for found in requirements(module, data, CONFIG):
            if not holds(state, found.template, found.bindings):
                unmet.add((module, found.template.text, repr(found.bindings)))
    return unmet


def _shuffled(case: Case) -> Case:
    pending = dict(reversed(list(case.pending.items())))
    roles = dict(reversed(list(case.state.roles.items())))
    return Case(
        pending,
        tuple(reversed(case.roles)),
        SimState(case.state.units, roles, case.state.facts),
    )


@PROPERTY_SETTINGS
@given(cases())
def test_every_requirement_holds_between_rounds(case: Case) -> None:
    plan = schedule(case.pending, case.roles, case.state)
    states = _states(case, plan)
    before = _unmet(states[0])
    for state in states[1:]:
        assert _unmet(state) <= before


@PROPERTY_SETTINGS
@given(cases())
def test_the_plan_does_not_depend_on_the_order_given(case: Case) -> None:
    other = _shuffled(case)
    assert schedule(other.pending, other.roles, other.state) == schedule(
        case.pending, case.roles, case.state
    )


def _left(case: Case, last: SimState) -> Case:
    pending: dict[str, tuple[Edit, ...]] = {}
    for module, edits in case.pending.items():
        root = schema_of(MODULE_ROOTS[module])
        scope = Scope("profile", module)
        stored = case.state.units[module]
        held = last.units[module]
        assert is_dict(stored)
        assert is_dict(held)
        end = apply(root, edits, stored.get("data"), scope)
        found = diff(root, held.get("data"), end, scope)
        if found:
            pending[module] = found
    roles = tuple(
        edit
        for edit in case.roles
        if (edit.after is not None) != (edit.key in last.roles)
    )
    return Case(pending, roles, last)


@PROPERTY_SETTINGS
@given(cases())
def test_a_refused_cycle_names_only_edits_that_are_not_ready(case: Case) -> None:
    plan = schedule(case.pending, case.roles, case.state)
    left = _left(case, _states(case, plan)[-1])
    again = schedule(left.pending, left.roles, left.state)
    assert {found.rule for found in plan.findings} <= {"cycle"}
    assert again.rounds == ()
    assert bool(again.findings) == bool(plan.findings)
    assert bool(left.pending or left.roles) == bool(plan.findings)


@PROPERTY_SETTINGS
@given(cases())
def test_the_tracked_pointers_equal_the_pointers_read_between_rounds(
    case: Case,
) -> None:
    plan = schedule(case.pending, case.roles, case.state)
    states = _states(case, plan)
    for tracked, read in tracked_and_read(case.pending, case.roles, states):
        assert tracked == read
