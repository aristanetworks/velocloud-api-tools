"""Condense ambiguous ordering while keeping fixed fan-out and joins separate."""

from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from graphlib import TopologicalSorter
from itertools import combinations

from pyvelo.config.compiler.actions import (
    Bind,
    Candidate,
    Condition,
    Cost,
    Invariant,
    Occurrence,
    Physical,
    Problem,
    Requirement,
    Truth,
    Witness,
    World,
    effect_key,
)
from pyvelo.config.compiler.claims import Missing
from pyvelo.config.compiler.coverage import Membership, Range, Scope
from pyvelo.config.compiler.simulate import (
    advance,
    enclosing,
    evaluate,
    unmet,
    validate,
)


@dataclass(frozen=True, slots=True)
class Region:
    """A component's alternatives, terminal requirements and outgoing promises."""

    candidates: tuple[Candidate, ...]
    goals: tuple[Requirement, ...]
    boundary: tuple[Requirement, ...] = ()
    predecessors: tuple[int, ...] = ()
    coupled: bool = False
    invariants: tuple[Invariant, ...] = ()

    def satisfied(self, state: World) -> bool:
        """An exit includes every local repair and external readiness check."""
        return (
            not unmet(self.required, state)
            and not any(validate(i, state) for i in self.invariants)
            and state.waits.isdisjoint(self.candidates)
        )

    @property
    def required(self) -> tuple[Requirement, ...]:
        """Facts that must hold on exit."""
        return (*self.goals, *self.boundary)


@dataclass(frozen=True, slots=True)
class Coupled:
    """Resume from the untouched region entrance when a choice needs search."""

    entrance: World


class Scopes:
    """Expand broad accesses to all overlapping locations in this domain."""

    def __init__(self, candidates: Iterable[Candidate]) -> None:
        """Index children without treating sibling writes as conflicts."""
        self._children: dict[Scope, set[Scope]] = defaultdict(set)
        for action in candidates:
            for scope in (
                action.reads | action.writes | action.footprint.capacity_claims
            ):
                parent = enclosing(scope)
                if parent != scope:
                    self._children[parent].add(scope)

    def expand(self, scopes: Iterable[Scope]) -> set[Scope]:
        """Include future members even when absent in the initial reading."""
        result = set(scopes)
        for scope in tuple(result):
            result.update(self._children.get(scope, ()))
        return result


def _walk(edges: list[set[int]], roots: Iterable[int]) -> Iterator[tuple[int, ...]]:
    visited: set[int] = set()
    for root in roots:
        if root in visited:
            continue
        finished: list[int] = []
        pending = [(root, False)]
        while pending:
            node, leaving = pending.pop()
            if leaving:
                finished.append(node)
            elif node not in visited:
                visited.add(node)
                pending.append((node, True))
                pending.extend((child, False) for child in edges[node])
        yield tuple(finished)


def _components(edges: list[set[int]]) -> tuple[tuple[int, ...], ...]:
    reverse: list[set[int]] = [set() for _ in edges]
    for source, successors in enumerate(edges):
        for dest in successors:
            reverse[dest].add(source)
    order = [i for group in _walk(edges, range(len(edges))) for i in group]
    groups = {min(c): tuple(sorted(c)) for c in _walk(reverse, reversed(order))}
    owner = {i: k for k, c in groups.items() for i in c}
    sorter = TopologicalSorter[int]()
    for k in sorted(groups):
        deps = {owner[j] for i in groups[k] for j in reverse[i]} - {k}
        sorter.add(k, *sorted(deps))
    return tuple(groups[k] for k in sorter.static_order())


def _reachable(edges: list[set[int]], start: int, dest: int) -> bool:
    pending = [start]
    visited: set[int] = set()
    while pending:
        node = pending.pop()
        if dest in edges[node]:
            return True
        if node not in visited:
            visited.add(node)
            pending.extend(edges[node] - visited)
    return False


class _Links:
    def __init__(self, actions: tuple[Candidate, ...], initial: World) -> None:
        self.actions: tuple[Candidate, ...] = actions
        self.edges: list[set[int]] = [set() for _ in actions]
        self.suppliers: dict[Requirement, set[int]] = defaultdict(set)
        self.writers: dict[Scope, set[int]] = defaultdict(set)
        self.promises: dict[tuple[int, int], list[Requirement]] = defaultdict(list)
        scopes = Scopes(actions)
        readers: dict[Scope, set[int]] = defaultdict(set)
        units: dict[Physical, set[int]] = defaultdict(set)
        for i, action in enumerate(actions):
            for item in action.produces:
                self.suppliers[item].add(i)
            for key in scopes.expand(action.writes | action.footprint.capacity_claims):
                self.writers[key].add(i)
            for key in scopes.expand(action.reads):
                readers[key].add(i)
            units[action.unit].add(i)
        for i, action in enumerate(actions):
            if action.operation.variant == "wait":
                self.edges[i].update(
                    j for j, c in enumerate(actions) if action.gates(c)
                )
            for need in action.requires:
                self._require(i, need, initial)
            for repair in action.cleanup:
                for j in self.suppliers[effect_key(repair)]:
                    self.edges[i].add(j)
                    self.edges[j].add(i)
        self._choices()
        self._conflicts(readers, units)

    def _choices(self) -> None:
        parents: dict[int, set[int]] = defaultdict(set)
        for producer, consumer in self.promises:
            parents[consumer].add(producer)
        for alternatives in self.suppliers.values():
            if len(alternatives) <= 1:
                continue
            common = set.intersection(*(parents[i] for i in alternatives))
            todo = list(alternatives)
            seen: set[int] = set()
            while todo:
                i = todo.pop()
                if i not in seen:
                    seen.add(i)
                    optional = parents[i] - common
                    self.edges[i].update(optional)
                    todo.extend(optional)

    def _require(self, consumer: int, need: Requirement, initial: World) -> None:
        suppliers = self.suppliers[effect_key(need)]
        holds = evaluate(need, initial) is Truth.TRUE
        for producer in suppliers:
            if holds:
                continue
            self.edges[producer].add(consumer)
            self.promises[producer, consumer].append(need)
        if holds:
            slot = need.slot if isinstance(need, Condition) else need.entity
            for threat in self.writers[slot] - suppliers - {consumer}:
                self.edges[consumer].add(threat)

    def _conflicts(
        self, readers: dict[Scope, set[int]], units: dict[Physical, set[int]]
    ) -> None:
        unresolved: set[tuple[int, int]] = set()
        for key, writers in self.writers.items():
            for i in writers:
                unresolved.update(
                    (min(i, j), max(i, j)) for j in readers[key] | writers if i != j
                )
        for indexes in (*units.values(), *self.suppliers.values()):
            unresolved.update(combinations(sorted(indexes), 2))
        # Decide direction against the forced graph only. Coupling is not precedence.
        pairs = [
            (i, j)
            for i, j in sorted(unresolved)
            if not _reachable(self.edges, i, j) and not _reachable(self.edges, j, i)
        ]
        for i, j in pairs:
            self.edges[i].add(j)
            self.edges[j].add(i)

    def regions(self, problem: Problem) -> tuple[Region, ...]:
        groups = _components(self.edges)
        owner = {i: k for k, c in enumerate(groups) for i in c}
        local: dict[int, list[Requirement]] = defaultdict(list)
        boundary: dict[int, list[Requirement]] = defaultdict(list)
        previous: dict[int, set[int]] = defaultdict(set)
        checks: dict[int, list[Invariant]] = defaultdict(list)
        for check in problem.invariants:
            affected = {owner[i] for s in check.inputs for i in self.writers[s]}
            if affected:
                checks[max(affected)].append(check)
        for goal in problem.goals:
            writers = self.suppliers[effect_key(goal)].copy()
            if isinstance(goal, Condition):
                writers.update(self.writers[goal.slot])
            if writers:
                local[max(owner[i] for i in writers)].append(goal)
        for i, outgoing in enumerate(self.edges):
            for j in sorted(outgoing):
                if owner[i] != owner[j]:
                    previous[owner[j]].add(owner[i])
                    boundary[owner[i]].extend(self.promises.get((i, j), ()))
        return tuple(
            Region(
                tuple(self.actions[i] for i in group),
                tuple(local[k]),
                tuple(dict.fromkeys(boundary[k])),
                tuple(sorted(previous[k])),
                len(group) > 1 or any(i in self.edges[i] for i in group),
                tuple(checks[k]),
            )
            for k, group in enumerate(groups)
        )


def _threats(problem: Problem) -> dict[Scope, list[Requirement]]:
    initial = problem.initial
    required = (*problem.goals, *initial.obligations)
    watched: dict[Scope, list[Requirement]] = defaultdict(list)
    for guard in (
        *required,
        *(g for a in problem.candidates for g in (*a.requires, *a.verification)),
    ):
        if evaluate(guard, initial) is not Truth.TRUE:
            continue
        if isinstance(guard, Bind):
            watched[guard.entity].append(guard)
        else:
            for scope in (guard.slot, *guard.certificates):
                watched[enclosing(scope)].append(guard)
    for guard in initial.capture(problem.protected):
        watched[enclosing(guard.slot)].append(guard)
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
    waits = (
        g
        for a in problem.candidates
        if a.operation.variant == "wait"
        for g in a.requires
    )
    pending = list(unmet((*required, *waits), initial))
    pending.extend(
        c
        for check in problem.invariants
        if validate(check, initial)
        for branch in check.alternatives
        for c in branch
    )
    selected: set[Candidate] = set()
    seen: set[Requirement] = set()
    while pending:
        need = effect_key(pending.pop())
        if need in seen:
            continue
        seen.add(need)
        for candidate in suppliers[need]:
            if candidate in selected:
                continue
            selected.add(candidate)
            pending.extend(
                unmet((*candidate.requires, *candidate.verification), initial)
            )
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
        problem,
        candidates=tuple(
            c
            for c in problem.candidates
            if c in selected or c.operation.variant == "wait"
        ),
    )


def partition(
    problem: Problem, *, joins: tuple[frozenset[Candidate], ...] = ()
) -> tuple[Region, ...]:
    """Order fixed prerequisites and condense all remaining dependency cycles."""
    actions = tuple(sorted(problem.candidates, key=lambda c: c.operation.key))
    links = _Links(actions, problem.initial)
    for joined in joins:
        indices = [i for i, c in enumerate(actions) if c in joined]
        for i in indices[1:]:
            links.edges[i].add(indices[0])
            links.edges[indices[0]].add(i)
    return links.regions(problem)


def occurrence(
    ordinal: int, candidate: Candidate, before: World, after: World
) -> Occurrence:
    """Capture the actual preimage of this visit, including read-modify-write inputs."""
    return Occurrence(
        ordinal,
        candidate,
        frozenset(before.capture(candidate.reads | candidate.writes)),
        frozenset(after.capture(candidate.writes)),
        tuple(r for r in candidate.requires if isinstance(r, Bind)),
    )


def _independent_saves(region: Region, initial: World) -> bool:
    actions = region.candidates
    if len(actions) <= 1 or len({a.unit for a in actions}) != len(actions):
        return False
    required = set(unmet(region.required, initial))
    reservations = {
        guard.slot
        for action in actions
        for guard in action.requires
        if isinstance(guard, Condition)
        and guard.evidence_need
        and isinstance(guard.predicate, Missing)
    }
    scopes = Scopes(actions)
    writers: set[Scope] = set()
    readers: set[Scope] = set()
    for action in actions:
        fp = action.footprint
        evidence = {s for s in fp.write_scopes if isinstance(s, (Membership, Range))}
        if (
            fp.opaque
            or action.cleanup
            or not evidence
            or any(
                isinstance(r, Condition) and r.slot in evidence for r in action.produces
            )
            or required.isdisjoint(action.produces)
        ):
            return False
        # Only certificates and their checked reservations may overlap. The DAG
        # still serializes those accesses in the order verified by advance().
        writes = scopes.expand((action.writes - evidence) | fp.capacity_claims)
        reads = scopes.expand(action.reads - (reservations & fp.verify_scopes))
        if not writers.isdisjoint(reads | writes) or not readers.isdisjoint(writes):
            return False
        writers.update(writes)
        readers.update(reads)
    return True


def direct(region: Region, initial: World) -> tuple[Witness, World] | Coupled:
    """Try one stable order of necessary saves, restarting at entry on failure."""
    goals = region.required
    if region.coupled or len(region.candidates) != 1:
        if not _independent_saves(region, initial):
            return Coupled(initial)
    elif region.satisfied(initial) and region.candidates[0].operation.variant != "wait":
        return Witness((), Cost(), goals), initial
    state = initial
    cost = Cost()
    visits = []
    for ordinal, action in enumerate(region.candidates, 1):
        result = advance(state, action)
        if not isinstance(result, World):
            return Coupled(initial)
        visits.append(occurrence(ordinal, action, state, result))
        state = result
        cost += action.cost
    if not region.satisfied(state):
        return Coupled(initial)
    return Witness(tuple(visits), cost, goals), state


def forced(region: Region, initial: World) -> Witness | Coupled:
    """Report the direct proof without retaining its working state."""
    result = direct(region, initial)
    return result if isinstance(result, Coupled) else result[0]
