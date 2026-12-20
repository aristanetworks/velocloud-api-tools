"""Finite publication variants for reconciled address groups and outbound rules."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Final

from pyvelo.config.compiler.actions import (
    Candidate,
    Condition,
    Effect,
    Footprint,
    Operation,
    Remove,
    Requirement,
    Set,
    Variant,
    postconditions,
)
from pyvelo.config.compiler.changes import ChangeSet
from pyvelo.config.compiler.claims import Missing
from pyvelo.config.compiler.coverage import Membership, Range
from pyvelo.config.compiler.features.firewall import firewall_unit
from pyvelo.config.compiler.features.groups import (
    group_settings,
    group_valid,
    identity_outputs,
)
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.issues import Origin
from pyvelo.config.compiler.keys import Entity, Facet, Field, Layer, Slot
from pyvelo.config.compiler.values import Absent, Known


def conditions(graph: Graph, slots: Iterable[Slot]) -> tuple[Condition, ...]:
    """Pin exact normalized values after partial claims have been composed."""
    return tuple(
        c for c in postconditions(_effects(graph, slots)) if isinstance(c, Condition)
    )


def _effects(graph: Graph, slots: Iterable[Slot]) -> tuple[Effect, ...]:
    result: list[Effect] = []
    for slot in slots:
        fact = graph.facts.get(slot)
        if isinstance(fact, Known):
            result.append(Set(slot, fact))
        elif isinstance(fact, Absent):
            result.append(Remove(slot))
    return tuple(result)


def _origins(changes: ChangeSet, owner: Entity) -> tuple[Origin, ...]:
    return tuple(
        dict.fromkeys(
            o
            for goal in changes.goals
            if goal.slot.owner == owner
            for o in goal.claim.origins
        )
    )


def _group(changes: ChangeSet, operation: Operation) -> Candidate | None:
    owner = operation.entity
    if not group_valid(changes.target, owner):
        return None
    before = changes.before
    fields = group_settings(changes.target, owner)
    population = Membership(owner.tenant, "address_groups")
    inputs = frozenset(
        r.source for graph in (before, changes.target) for r in graph.incoming(owner)
    )
    allocating = operation.variant == "allocate_group"
    bindings = identity_outputs(owner)
    required: tuple[Requirement, ...] = conditions(before, fields)
    if not allocating:
        required = (*required, *bindings)
    produced = _effects(changes.target, fields)
    return Candidate(
        operation,
        required,
        (*produced, *bindings) if allocating else produced,
        Footprint(
            read_scopes=frozenset((population, *fields, *inputs)),
            write_scopes=frozenset((owner, population))
            if allocating
            else frozenset({owner}),
            verify_scopes=frozenset((*fields, *inputs, *(s.owner for s in inputs))),
            units=frozenset({owner}),
            derived_inputs=frozenset(s for s in inputs if s.layer == Layer.EFFECTIVE),
        ),
        verification=conditions(changes.target, fields),
        origins=_origins(changes, owner),
    )


def _policy_slots(graph: Graph, owner: Entity) -> tuple[Slot, ...]:
    return tuple(
        s
        for s in graph.facts
        if s.owner == owner and s.layer == Layer.PROFILE and Field("firewall") in s.path
    )


def _affected(changes: ChangeSet, owner: Entity) -> tuple[Slot, ...]:
    children = {
        r.source.owner for r in changes.before.incoming(owner) if r.role == "assignment"
    }
    return tuple(
        s
        for s in dict.fromkeys((*changes.before.facts, *changes.target.facts))
        if s.owner in children
        and s.layer == Layer.EFFECTIVE
        and Field("firewall") in s.path
    )


def _firewall(changes: ChangeSet, operation: Operation) -> Candidate | None:
    owner = operation.entity
    before, after = changes.before, changes.target
    unit = firewall_unit(before, owner)
    if unit is None:
        return None
    existing = _policy_slots(before, owner)
    slots = (*_policy_slots(after, owner), *_affected(changes, owner))
    modified = tuple(s for s in slots if before.facts.get(s) != after.facts.get(s))
    vanished = tuple(s for s in modified if s not in after.facts)
    consumers = frozenset(s.owner for s in slots if s.layer == Layer.EFFECTIVE)
    dependencies = frozenset(
        source
        for s in slots
        if s in after.derivations
        for source in after.derivations[s].inputs
    )
    targets = tuple(
        dict.fromkeys(
            r.target
            for r in after.outgoing(owner)
            if r.role == "rule" and r.source in slots and isinstance(r.target, Entity)
        )
    )
    outputs = tuple(output for target in targets for output in identity_outputs(target))
    existence = Slot(owner, Layer.PROFILE, (), Facet.EXISTS)
    groups = tuple(Slot(t, Layer.ENTERPRISE, (), Facet.EXISTS) for t in targets)
    population = Membership(owner.tenant, "edges")
    users = Range(Membership(owner.tenant, "modules"), "firewall")
    return Candidate(
        operation,
        (
            *conditions(before, (existence, *existing)),
            *conditions(after, groups),
            *outputs,
        ),
        (*_effects(after, modified), *(Remove(s) for s in vanished)),
        Footprint(
            read_scopes=frozenset((unit, population, users, *existing, *consumers)),
            write_scopes=frozenset((unit, users, *modified)),
            invalidated_scopes=frozenset({users}),
            verify_scopes=frozenset((unit, population, *slots, *consumers)),
            units=frozenset({unit}),
            derived_inputs=dependencies,
        ),
        verification=(
            *conditions(after, slots),
            *(Condition(s, Missing()) for s in vanished),
        ),
        origins=_origins(changes, owner),
    )


@dataclass(frozen=True, slots=True)
class Producer:
    """One supported feature variant with its whole-save verifier."""

    variant: Variant
    accepts: Callable[[Slot, bool], bool]
    build: Callable[[ChangeSet, Operation], Candidate | None]


def _is_group(slot: Slot) -> bool:
    return (
        isinstance(slot.owner, Entity)
        and slot.owner.key.kind == "AddressGroup"
        and slot.layer == Layer.ENTERPRISE
    )


PRODUCERS: Final = (
    Producer("allocate_group", lambda s, new: new and _is_group(s), _group),
    Producer("edit_group", lambda s, new: not new and _is_group(s), _group),
    Producer(
        "publish_firewall",
        lambda s, new: (
            not new and s.layer == Layer.PROFILE and Field("outbound") in s.path
        ),
        _firewall,
    ),
)
