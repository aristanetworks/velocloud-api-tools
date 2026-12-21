"""Close finite authorized producers over guards, threats and cleanup."""

from dataclasses import replace

from pyvelo.config.compiler import registry
from pyvelo.config.compiler.actions import (
    Bind,
    Candidate,
    Operation,
    Problem,
    World,
)
from pyvelo.config.compiler.changes import ChangeSet
from pyvelo.config.compiler.claims import Missing
from pyvelo.config.compiler.coverage import Need, ReadScope, Scope
from pyvelo.config.compiler.envelopes import Capabilities, limitation
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.issues import Issue
from pyvelo.config.compiler.keys import Entity, Facet, Slot
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.read_registry import inventory_reader
from pyvelo.config.compiler.regions import close
from pyvelo.config.compiler.registry import conditions
from pyvelo.config.compiler.values import Absent, Known


def _initial(graph: Graph, active: set[Scope]) -> World:
    facts: dict[Scope, Known | Missing] = {}
    outputs: set[Bind] = set()
    for scope in active:
        if isinstance(scope, Slot):
            slot = scope
        elif isinstance(scope, Entity):
            slot = Slot(scope, inventory_reader(scope.key.kind).layer, (), Facet.EXISTS)
        else:
            continue
        value = graph.facts.get(slot)
        if isinstance(value, Known):
            facts[slot] = value
            if (
                slot.facet == Facet.EXISTS
                and isinstance(slot.owner, Entity)
                and (feature := registry.FEATURES.by_kind.get(slot.owner.key.kind))
                and feature.outputs is not None
                and slot.layer == inventory_reader(slot.owner.key.kind).layer
                and value == Known(value=True)
            ):
                outputs.update(feature.outputs(slot.owner))
        elif isinstance(value, Absent):
            facts[slot] = Missing()
    return World(facts, frozenset(outputs))


def _missing(changes: ChangeSet, graph: Graph) -> tuple[Need, ...]:
    needs = tuple(
        dict.fromkeys(
            (
                *changes.missing,
                *inventory_needs(graph.tenant, graph.scope),
                *changes.observed.sources,
            )
        )
    )
    unread = [
        d.slot
        for d in changes.decisions
        if d.decision.blocked and not isinstance(d.decision.observed, (Known, Absent))
    ]
    sources = {
        changes.before.evidence[e].population
        for s in unread
        if s in changes.before.derivations
        for e in changes.before.derivations[s].evidence
    }
    if unread and not sources:
        return needs
    return tuple(n for n in needs if n.membership in sources or not graph.covers(n))


def _issues(
    changes: ChangeSet, graph: Graph, caps: Capabilities, missing: tuple[Need, ...]
) -> tuple[Issue, ...]:
    if (
        missing
        or graph != changes.observed
        or any(e.release != caps.release for e in graph.evidence.values())
    ):
        return (limitation("need_observation"), *changes.issues)
    if changes.blocked:
        return changes.issues or (limitation("blocked_by_policy"),)
    return changes.issues


def _build(changes: ChangeSet, caps: Capabilities) -> tuple[Candidate, ...] | Issue:
    actions: dict[Operation, Candidate] = {}
    for goal in changes.goals:
        owner = goal.slot.owner
        if not isinstance(owner, Entity):
            return limitation("unsupported_transition")
        new = owner in changes.ledger_edits.allocations
        producers = [
            p
            for kind, p in registry.FEATURES.producers.values()
            if kind == owner.key.kind
            and p.variant in caps.variants
            and p.accepts(goal.slot, new)
        ]
        if not producers:
            return limitation("unsupported_transition")
        for producer in producers:
            op = Operation(producer.variant, owner)
            if op in actions:
                continue
            built = producer.candidate(changes, op)
            if built is None:
                return limitation("need_observation")
            scope = changes.observed.scope
            if scope is not None and producer.publisher.scope(built) not in (
                scope,
                ReadScope(),
            ):
                return limitation("need_observation")
            actions[op] = built
    return tuple(sorted(actions.values(), key=lambda c: c.operation.key))


def ground(changes: ChangeSet, graph: Graph, capabilities: Capabilities) -> Problem:
    """Require the same reading, complete evidence and a producer for every change."""
    missing = _missing(changes, graph) if changes.goals or changes.blocked else ()
    issues = _issues(changes, graph, capabilities, missing)
    claimed = tuple(
        dict.fromkeys(d.slot for d in changes.decisions if d.decision.wanted)
    )
    goals = conditions(changes.target, claimed)
    problem = Problem(
        World({}),
        goals,
        changes.protected,
        (),
        issues=issues,
        missing=missing,
        authorized=capabilities.authorized,
    )
    if changes.blocked or any(i.blocking for i in issues):
        return problem
    actions = _build(changes, capabilities)
    if isinstance(actions, Issue):
        return replace(problem, issues=(*issues, actions))
    domain = replace(problem, candidates=actions)
    active = domain.working_scopes()
    return close(
        replace(
            domain,
            initial=_initial(changes.before, active),
            protected=changes.protected.intersection(active),
        )
    )
