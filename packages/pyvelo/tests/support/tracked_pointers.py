from collections.abc import Collection, Mapping, Sequence

from pyvelo.engine.contracts import PROPAGATION, CallStep, ModuleStep
from pyvelo.engine.diff import Edit
from pyvelo.engine.jobs import Pointer
from pyvelo.engine.json import is_dict
from pyvelo.engine.order import order
from pyvelo.engine.requires import Fact, jobs_of, start_of
from pyvelo.engine.roles import RoleEdit, RoleKey
from pyvelo.engine.schedule import Plan, SimState

type Held = dict[Fact, frozenset[tuple[str, object]]]


def _released(key: RoleKey) -> tuple[RoleKey, ...]:
    row = next(r for r in PROPAGATION if r.effect == "released")
    if key.role != "hub":
        return ()
    return tuple(
        RoleKey(key.hub, key.configuration_id, key.segment_id, role)
        for role in row.targets
        if role in ("bridge", "backhaul")
    )


def after_round(state: SimState, sent: tuple[ModuleStep | CallStep, ...]) -> SimState:
    units = dict(state.units)
    roles = dict(state.roles)
    for step in sent:
        if isinstance(step, ModuleStep):
            held = units.get(step.module)
            units[step.module] = {
                **(dict(held) if is_dict(held) else {}),
                "data": step.data,
            }
        elif step.enable:
            roles[step.key] = None
        else:
            for gone in (step.key, *_released(step.key)):
                _ = roles.pop(gone, None)
    return SimState(units, roles, state.facts)


def states_of(state: SimState, plan: Plan) -> list[SimState]:
    found = [state]
    for sent in plan.rounds:
        found.append(after_round(found[-1], sent))
    return found


def _held(pointers: Mapping[Fact, Collection[Pointer]]) -> Held:
    return {
        fact: frozenset((p.target, p.place) for p in found)
        for fact, found in pointers.items()
        if found
    }


def tracked_and_read(
    pending: Mapping[str, tuple[Edit, ...]],
    roles: Sequence[RoleEdit],
    states: Sequence[SimState],
) -> list[tuple[Held, Held]]:
    """The pointers the core tracks and the pointers read, after each round sent."""
    made = jobs_of(pending, roles, states[0])
    if made.unbound:
        return []
    result = order([each.job for each in made.jobs], made.start)
    tracked = {f: dict.fromkeys(ps) for f, ps in made.start.pointers.items()}
    found: list[tuple[Held, Held]] = []
    for sent, state in zip(result.rounds, states[1:], strict=False):
        jobs = [made.jobs[i].job for i in sent]
        for fact, pointer in (p for job in jobs for p in job.stops_pointing):
            _ = tracked.get(fact, {}).pop(pointer, None)
        for fact, pointer in (p for job in jobs for p in job.starts_pointing):
            tracked.setdefault(fact, {})[pointer] = None
        read = start_of(state, made.config).pointers
        found.append((_held(tracked), _held(read)))
    return found
