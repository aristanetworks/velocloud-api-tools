from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field

from pyvelo.engine.diff import Edit
from pyvelo.engine.emit import (
    Exclusive,
    SaveStep,
    Step,
    Target,
    emit,
    unassigned_refusals,
    unbound_refusals,
    unplaced_refusals,
)
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import Json
from pyvelo.engine.order import order
from pyvelo.engine.places import Layer
from pyvelo.engine.requires import StoredRows, jobs_of
from pyvelo.engine.requires import requirements as requirements  # noqa: PLC0414 (its public home)
from pyvelo.engine.roles import RoleEdit, RoleKey


@dataclass(frozen=True, slots=True)
class SimState:
    """Units are module records (``id``, ``version``, ``data``, ``refs``)."""

    units: Mapping[str, Json]
    roles: Mapping[RoleKey, Json]
    facts: Facts
    layer: Layer


@dataclass(frozen=True, slots=True)
class Plan[S: SaveStep = Step]:
    rounds: tuple[tuple[S, ...], ...]
    findings: tuple[Finding, ...]
    must_precede: tuple[tuple[tuple[int, int], ...], ...] = ()
    exclusive: tuple[tuple[Exclusive, ...], ...] = ()
    ends: Mapping[str, Json] = field(default_factory=dict, compare=False, repr=False)


def schedule(  # noqa: PLR0913 (the edits, the roles, the state and how they are sent)
    pending: Mapping[str, tuple[Edit, ...]],
    roles: Sequence[RoleEdit],
    state: SimState,
    *,
    enterprise_id: int | None = None,
    touched: Collection[str] = (),
    targets: Mapping[str, Target] | None = None,
    objects: StoredRows | None = None,
) -> Plan:
    """The rounds of *pending* and *roles*, with every *touched* unit written."""
    made = jobs_of(pending, roles, state, objects=objects)
    if made.unbound:
        return Plan((), unbound_refusals(made.unbound))
    if made.unassigned:
        return Plan((), unassigned_refusals(made.unassigned, state.facts))
    if made.unplaced:
        return Plan((), unplaced_refusals(made.unplaced))
    emitted = emit(
        order([each.job for each in made.jobs], made.start),
        made.jobs,
        state.units,
        ends=made.ends,
        config=made.config,
        enterprise_id=enterprise_id,
        touched=touched,
        reread=made.pointers,
        layer=state.layer,
        targets=targets,
    )
    return Plan(
        emitted.rounds, emitted.findings, emitted.must_precede, emitted.exclusive
    )
