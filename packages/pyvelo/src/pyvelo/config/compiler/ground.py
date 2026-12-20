"""Close finite authorized producers over guards, threats and cleanup."""

from collections import defaultdict
from dataclasses import replace

from pyvelo.config.compiler.actions import (
    Bind,
    Candidate,
    Condition,
    Operation,
    Problem,
    Requirement,
    World,
)
from pyvelo.config.compiler.changes import ChangeSet
from pyvelo.config.compiler.claims import Equals, Missing
from pyvelo.config.compiler.coverage import Need, Scope
from pyvelo.config.compiler.envelopes import Capabilities, limitation
from pyvelo.config.compiler.features.groups import identity_outputs
from pyvelo.config.compiler.features.producers import PRODUCERS, conditions
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.issues import Issue
from pyvelo.config.compiler.keys import Entity, Facet, Layer
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.simulate import enclosing, unmet
from pyvelo.config.compiler.values import Absent, Known


def _initial(graph: Graph) -> World:
    facts: dict[Scope, Known | Missing] = {}
    outputs: set[Bind] = set()
    for slot, value in graph.facts.items():
        if isinstance(value, Known):
            facts[slot] = value
            if (
                slot.facet == Facet.EXISTS
                and slot.layer == Layer.ENTERPRISE
                and isinstance(slot.owner, Entity)
                and slot.owner.key.kind == "AddressGroup"
                and value == Known(value=True)
            ):
                outputs.update(identity_outputs(slot.owner))
        elif isinstance(value, Absent):
            facts[slot] = Missing()
    return World(facts, frozenset(outputs))


def _key(goal: Requirement) -> Requirement:
    if isinstance(goal, Condition) and goal.evidence_need is not None:
        return replace(goal, evidence_need=None)
    return goal


def _threats(problem: Problem) -> dict[Scope, list[Requirement]]:
    initial = problem.initial
    required = (*problem.goals, *initial.obligations)
    watched: dict[Scope, list[Requirement]] = defaultdict(list)
    for guard in required:
        if isinstance(guard, Bind):
            watched[guard.entity].append(guard)
        else:
            for scope in (guard.slot, *guard.certificates):
                watched[enclosing(scope)].append(guard)
    for slot in problem.protected:
        old = initial.facts.get(slot)
        if old is not None:
            watched[enclosing(slot)].append(
                Condition(slot, Equals(old.value) if isinstance(old, Known) else old)
            )
    return watched


def close(problem: Problem) -> Problem:
    """Keep alternatives even for a threatened goal that holds on entry."""
    initial = problem.initial
    suppliers: dict[Requirement, list[Candidate]] = defaultdict(list)
    for action in problem.candidates:
        for output in action.produces:
            suppliers[output].append(action)
    required = (*problem.goals, *initial.obligations)
    watched = _threats(problem)
    pending = list(unmet(required, initial))
    pending.extend(
        c
        for check in problem.invariants
        for branch in check.alternatives
        for c in branch
    )
    selected: set[Candidate] = set()
    seen: set[Requirement] = set()
    while pending:
        need = _key(pending.pop())
        if need in seen:
            continue
        seen.add(need)
        for candidate in suppliers[need]:
            if candidate in selected:
                continue
            selected.add(candidate)
            pending.extend(candidate.requires)
            pending.extend(candidate.cleanup)
            pending.extend(
                c
                for check in candidate.invariants
                for branch in check.alternatives
                for c in branch
            )
            for scope in candidate.writes:
                pending.extend(watched[enclosing(scope)])
    return replace(
        problem, candidates=tuple(c for c in problem.candidates if c in selected)
    )


def _missing(changes: ChangeSet, graph: Graph) -> tuple[Need, ...]:
    needs = tuple(
        dict.fromkeys(
            (
                *changes.missing,
                *inventory_needs(graph.tenant),
                *changes.observed.sources,
            )
        )
    )
    return tuple(n for n in needs if not graph.covers(n))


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
            for p in PRODUCERS
            if p.variant in caps.variants and p.accepts(goal.slot, new)
        ]
        if not producers:
            return limitation("unsupported_transition")
        for producer in producers:
            op = Operation(producer.variant, owner)
            if op in actions:
                continue
            built = producer.build(changes, op)
            if built is None:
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
        _initial(changes.before),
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
    return close(replace(problem, candidates=actions))
