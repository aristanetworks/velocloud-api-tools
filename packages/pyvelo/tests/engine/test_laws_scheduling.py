from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, cast

from attribution import dropped
from hub_helpers import Hub, backhaul_entry, backhaul_rule
from hypothesis import event, given, reject
from hypothesis import strategies as st
from pyvelo.client.models.configuration.device_settings.families import FAMILIES
from pyvelo.engine.configuration import judge_save
from pyvelo.engine.contracts import CallStep, ModuleStep, placeholder
from pyvelo.engine.diff import Edit, EditError, apply, diff
from pyvelo.engine.emit import Step, emit
from pyvelo.engine.facts import EdgeFact, Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, copy_json, is_dict, is_list
from pyvelo.engine.order import order
from pyvelo.engine.places import Scope
from pyvelo.engine.requires import changes, holds, jobs_of, role_modules
from pyvelo.engine.roles import (
    ROLE_UNIT,
    RoleEdit,
    RoleKey,
    enable_needs,
    removed_with,
)
from pyvelo.engine.schedule import Plan, SimState, requirements, schedule
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from segment_helpers import (
    GLOBAL,
    GUEST,
    VOICE,
    Segment,
    ds_entry,
    firewall_entry,
    qos_entry,
)
from tracked_pointers import moves_a_pointer, tracked_and_read

from .ds_typical import ds_typical
from .strategies import LAW_MODULES, PROPERTY_SETTINGS, raw_and_edits

CONFIG: Final = 100
DS: Final = "deviceSettings"
SCHEDULED: Final = (*LAW_MODULES, DS)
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


def _routed(subinterfaces: Sequence[tuple[int, int]]) -> Json:
    items: list[Json] = [
        {"subinterfaceId": n, "segmentId": s, "subinterfaceType": "SUB_INTERFACE"}
        for n, s in subinterfaces
    ]
    routed: Json = {"name": "GE3", "segmentId": -1, "subinterfaces": items}
    return {
        "segments": [ds_entry(segment) for segment in TYPED],
        "models": {"edge1000qat": {"routedInterfaces": [routed]}},
    }


@st.composite
def _shuffled_subinterfaces(draw: st.DrawFn) -> tuple[Json, Json]:
    named = st.sampled_from((-1, *SEGMENTS))
    numbers = draw(st.lists(st.integers(1, 6), max_size=5, unique=True))
    held = [(n, draw(named)) for n in numbers]
    kept = [item for item in held if draw(st.booleans())]
    added = [(n, draw(named)) for n in range(7, 7 + draw(st.integers(0, 2)))]
    wanted = draw(st.permutations([*kept, *added]))
    return _routed(held), _routed(wanted)


def _network_renamed(value: Json) -> Json:
    changed = copy_json(value)
    lan = changed.get("lan") if is_dict(changed) else None
    networks = lan.get("networks") if is_dict(lan) else None
    if is_list(networks) and networks and is_dict(first := networks[0]):
        first["name"] = "Renamed"
    return changed


@st.composite
def _typical(draw: st.DrawFn, module: str) -> tuple[Json, Json]:
    if module == DS:
        if draw(st.booleans()):
            return draw(_shuffled_subinterfaces())
        rng = draw(st.randoms(use_true_random=False))
        family = draw(st.sampled_from(sorted(FAMILIES)))
        raw = ds_typical(rng, "profile", family, draw(st.integers(0, 2)))
        return raw, _network_renamed(raw)
    if module == "QOS":
        return _qos(draw(_hubbed())), _qos(draw(_hubbed()))
    pick = st.dictionaries(st.sampled_from(SEGMENTS), st.sampled_from(HUBS))
    return _firewall(draw(pick)), _firewall(draw(pick))


@st.composite
def cases(draw: st.DrawFn) -> Case:
    modules = draw(st.lists(st.sampled_from(SCHEDULED), min_size=1, unique=True))
    hubs: list[str] = draw(st.lists(st.sampled_from(HUBS), min_size=1, max_size=3))
    units: dict[str, Json] = {}
    pending: dict[str, tuple[Edit, ...]] = {}
    for index, module in enumerate(modules):
        root = schema_of(MODULE_ROOTS[module])
        if module == DS or draw(st.booleans()):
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
            for gone in (step.key, *removed_with(step.key)):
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


def _data(units: Mapping[str, Json]) -> dict[str, Json]:
    return {
        module: unit.get("data") if is_dict(unit) else None
        for module, unit in units.items()
    }


def _ends(case: Case, stored: Mapping[str, Json]) -> dict[str, Json]:
    return {
        module: apply(
            schema_of(MODULE_ROOTS[module]),
            case.pending.get(module, ()),
            data,
            Scope("profile", module),
        )
        for module, data in stored.items()
    }


def precondition(case: Case) -> str | None:
    stored = _data(case.state.units)
    broken = judge_save("profile", stored, stored)
    if broken:
        return f"stored breaks {broken[0].rule}"
    if _unmet(case.state):
        return "stored breaks a requirement"
    refused = refusals(judge_save("profile", stored, _ends(case, stored)))
    if refused:
        return f"refused: {refused[0].rule}"
    return None


@st.composite
def valid_cases(draw: st.DrawFn) -> Case:
    case = draw(cases())
    reason = precondition(case)
    if reason is not None:
        event(f"invalid: {reason}")
        reject()
    event("valid")
    return case


@PROPERTY_SETTINGS
@given(valid_cases())
def test_every_requirement_and_reference_holds_after_every_round(case: Case) -> None:
    plan = schedule(case.pending, case.roles, case.state)
    stored = _data(case.state.units)
    for state in _states(case, plan):
        assert _unmet(state) == set()
        found = judge_save("profile", stored, _data(state.units))
        assert [f for f in found if f.rule == "reference_unknown"] == []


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
    if moves_a_pointer(case.pending, case.roles, case.state):
        reject()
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
    if moves_a_pointer(case.pending, case.roles, case.state):
        reject()
    plan = schedule(case.pending, case.roles, case.state)
    states = _states(case, plan)
    for tracked, read in tracked_and_read(case.pending, case.roles, states):
        assert tracked == read


@PROPERTY_SETTINGS
@given(cases())
def test_every_difference_a_save_makes_is_given_to_a_job(case: Case) -> None:
    if moves_a_pointer(case.pending, case.roles, case.state):
        reject()
    made = jobs_of(case.pending, case.roles, case.state)
    assert dropped(made, case.state.facts) == []


def _target(step: Step) -> str:
    return step.module if isinstance(step, ModuleStep) else ROLE_UNIT


def _identity(step: Step) -> str:
    if isinstance(step, ModuleStep):
        return repr(("write", step.module))
    return repr(("call", step.key, step.enable))


def _renamed(value: Json, names: Mapping[int, str]) -> Json:
    if is_dict(value):
        held = value.get("_placeholder")
        if is_list(held) and held and held[0] == "version":
            named: list[Json] = [*sorted(names[cast("int", s)] for s in held[1:])]
            return {"_placeholder": ["version", named]}
        if is_list(held) and held and held[0] == "answer":
            return {"_placeholder": ["answer", names[cast("int", held[1])], *held[2:]]}
        return {key: _renamed(item, names) for key, item in value.items()}
    if is_list(value):
        return [_renamed(item, names) for item in value]
    return value


def _requests(rounds: Sequence[Sequence[Step]]) -> list[dict[str, Json]]:
    names: dict[int, str] = {}
    for at, (number, step) in enumerate(
        (number, step) for number, sent in enumerate(rounds) for step in sent
    ):
        names[at] = f"{number}:{_identity(step)}"
    found: list[dict[str, Json]] = []
    for sent in rounds:
        shown: dict[str, Json] = {}
        for step in sent:
            fields: Json = (
                {
                    "id": step.id,
                    "version": step.version,
                    "data": step.data,
                    "refs": step.refs,
                    "insert": step.insert,
                }
                if isinstance(step, ModuleStep)
                else {"method": step.method, "params": step.params}
            )
            shown[_identity(step)] = _renamed(fields, names)
        found.append(shown)
    return found


def _extensions(
    count: int, pairs: Sequence[tuple[int, int]], limit: int = 24
) -> list[list[int]]:
    found: list[list[int]] = []

    def walk(prefix: list[int], left: frozenset[int]) -> None:
        if len(found) >= limit:
            return
        if not left:
            found.append(prefix)
            return
        for at in sorted(left):
            if all(a not in left for a, b in pairs if b == at):
                walk([*prefix, at], left - {at})

    walk([], frozenset(range(count)))
    return found


@PROPERTY_SETTINGS
@given(valid_cases())
def test_every_order_of_a_round_that_keeps_its_must_precede_sends_the_same_requests(
    case: Case,
) -> None:
    made = jobs_of(case.pending, case.roles, case.state)
    if made.unbound:
        return
    result = order([each.job for each in made.jobs], made.start)

    def emitted(orders: Mapping[int, Sequence[int]]) -> list[dict[str, Json]]:
        found = emit(
            result,
            made.jobs,
            case.state.units,
            ends=made.ends,
            config=made.config,
            enterprise_id=None,
            touched=(),
            reread=made.pointers,
            orders=orders,
        )
        return _requests(found.rounds)

    first = emit(
        result,
        made.jobs,
        case.state.units,
        ends=made.ends,
        config=made.config,
        enterprise_id=None,
        touched=(),
        reread=made.pointers,
    )
    every = [
        _extensions(len(sent), pairs)
        for sent, pairs in zip(first.rounds, first.must_precede, strict=True)
    ]
    event(f"orders of the widest round: {max((len(e) for e in every), default=1)}")
    wanted = _requests(first.rounds)
    for chosen in range(max((len(e) for e in every), default=0)):
        orders = {r: found[chosen % len(found)] for r, found in enumerate(every)}
        assert emitted(orders) == wanted


def _closure(pairs: Sequence[tuple[int, int]]) -> set[tuple[int, int]]:
    found = set(pairs)
    while True:
        more = {(a, d) for a, b in found for c, d in found if b == c} - found
        if not more:
            return found
        found |= more


def _lock(step: Step) -> tuple[str | int, ...]:
    if isinstance(step, ModuleStep):
        return (step.module,)
    key = step.key
    return (*role_modules(), key.hub, key.configuration_id, key.segment_id)


@PROPERTY_SETTINGS
@given(valid_cases())
def test_each_round_orders_every_change_before_its_write_and_no_shared_exclusive_is_left_free(  # noqa: E501 (a long test name)
    case: Case,
) -> None:
    plan = schedule(case.pending, case.roles, case.state)
    assert len(plan.must_precede) == len(plan.exclusive) == len(plan.rounds)
    for sent, pairs, exclusive in zip(
        plan.rounds, plan.must_precede, plan.exclusive, strict=True
    ):
        assert all(a < b for a, b in pairs)
        ordered = _closure(pairs)
        writes = {
            s.module: at for at, s in enumerate(sent) if isinstance(s, ModuleStep)
        }
        enables = {
            s.key: at
            for at, s in enumerate(sent)
            if isinstance(s, CallStep) and s.enable
        }
        for at, step in enumerate(sent):
            for target in changes(_target(step)):
                later = writes.get(target)
                if later is not None and later != at:
                    assert (at, later) in ordered
            needed = enable_needs(step.key) if isinstance(step, CallStep) else None
            if isinstance(step, CallStep) and step.enable and needed in enables:
                assert (enables[needed], at) in ordered
        held = {lock.key: set(lock.steps) for lock in exclusive}
        assert sorted(at for lock in exclusive for at in lock.steps) == list(
            range(len(sent))
        )
        for at, step in enumerate(sent):
            assert at in held[_lock(step)]


@PROPERTY_SETTINGS
@given(valid_cases())
def test_a_writes_version_names_exactly_the_last_changes_of_its_target(
    case: Case,
) -> None:
    plan = schedule(case.pending, case.roles, case.state)
    flat = [
        (number, at, step)
        for number, sent in enumerate(plan.rounds)
        for at, step in enumerate(sent)
    ]
    ordered = [_closure(pairs) for pairs in plan.must_precede]
    for index, (number, _, step) in enumerate(flat):
        if not isinstance(step, ModuleStep):
            continue
        module = step.module
        written = [
            i
            for i in range(index)
            if isinstance(flat[i][2], ModuleStep)
            and cast("ModuleStep", flat[i][2]).module == module
        ]
        since = written[-1] if written else 0
        changed = [
            i for i in range(since, index) if module in changes(_target(flat[i][2]))
        ]
        last = [
            c
            for c in changed
            if not any(
                flat[d][0] > flat[c][0]
                or (
                    flat[d][0] == flat[c][0]
                    and (flat[c][1], flat[d][1]) in ordered[flat[c][0]]
                )
                for d in changed
            )
        ]
        unit = case.state.units.get(module)
        stored = unit.get("version") if is_dict(unit) else None
        assert number == flat[index][0]
        if step.insert:
            assert step.version is None
        elif last:
            assert step.version == placeholder("version", *last)
        else:
            assert step.version == stored
