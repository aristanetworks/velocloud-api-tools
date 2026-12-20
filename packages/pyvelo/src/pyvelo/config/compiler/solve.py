"""Prove a legal serial path before allowing independent publications to commute."""

from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

from pyvelo.config.compiler.actions import (
    Blocked,
    Candidate,
    Condition,
    Cost,
    Counts,
    Limits,
    Problem,
    Reason,
    Rejection,
    Requirement,
    Truth,
    Witness,
    World,
)
from pyvelo.config.compiler.claims import Equals, Missing

if TYPE_CHECKING:
    from pyvelo.config.compiler.coverage import Scope
from pyvelo.config.compiler.regions import (
    Coupled,
    Region,
    close,
    forced,
    occurrence,
    partition,
)
from pyvelo.config.compiler.search import search
from pyvelo.config.compiler.simulate import (
    advance,
    enclosing,
    evaluate,
    unmet,
    validate,
)
from pyvelo.config.compiler.values import Known


def _hold(problem: Problem) -> Reason | None:
    codes = {i.code for i in problem.issues if i.blocking}
    if problem.missing or codes & {
        "need_observation",
        "incomplete_coverage",
        "missing_projection",
        "read_failed",
        "unstable_population",
        "invalid_observation",
    }:
        return "need_observation"
    if codes & {"unsupported_transition", "unsupported_change", "unsupported_relation"}:
        return "unsupported_transition"
    if codes & {
        "invalid_final",
        "invalid_constructor",
        "group_budget",
        "name_collision",
        "position_conflict",
        "disagreement",
    }:
        return "invalid_final"
    return "blocked_by_policy" if codes else None


def _terminal(problem: Problem) -> tuple[Requirement, ...]:
    goals = list(problem.goals)
    goals.extend(problem.initial.obligations)
    for slot, old in problem.initial.facts.items():
        if slot in problem.protected:
            goals.append(
                Condition(slot, Equals(old.value) if isinstance(old, Known) else old)
            )
    return tuple(dict.fromkeys(goals))


def _contradiction(problem: Problem) -> tuple[Requirement, ...] | None:
    facts: dict[Scope, Known | Missing] = {}
    for goal in problem.goals:
        if isinstance(goal, Condition):
            expected = (
                Known(goal.predicate.value)
                if isinstance(goal.predicate, Equals)
                else goal.predicate
            )
            if facts.setdefault(goal.slot, expected) != expected:
                return tuple(
                    g
                    for g in problem.goals
                    if isinstance(g, Condition) and g.slot == goal.slot
                )
    pinned = World(facts)
    for check in problem.invariants:
        failure = validate(check, pinned)
        if failure and failure.reason == "invalid_postimage":
            return failure.requirements
    return None


def _checked(candidate: Candidate, problem: Problem) -> Candidate:
    affected = {enclosing(s) for s in candidate.writes}
    checks = tuple(
        check
        for check in problem.invariants
        if any(enclosing(s) in affected for s in check.inputs)
    )
    return (
        replace(candidate, invariants=(*candidate.invariants, *checks))
        if checks
        else candidate
    )


def _permitted(candidate: Candidate, problem: Problem) -> bool:
    if candidate.operation in problem.authorized:
        return True
    if candidate.cost.temporary or candidate.cost.disruption or candidate.cleanup:
        return False
    return all(
        not isinstance(c, Condition)
        or c.slot not in problem.protected
        or evaluate(c, problem.initial) is Truth.TRUE
        for c in candidate.produces
    )


def replay(
    problem: Problem, path: tuple[Candidate, ...], limits: Limits, counts: Counts
) -> Witness | Blocked:
    """Recompute every preimage, verification and terminal claim from the entrance."""
    state = problem.initial
    visits = []
    cost = Cost()
    for i, action in enumerate(path, 1):
        after = advance(state, action)
        if isinstance(after, Rejection):
            return Blocked(
                "need_observation"
                if after.reason == "need_observation"
                else "no_modeled_path",
                after.requirements,
                counts=counts,
                limits=limits,
            )
        visits.append(occurrence(i, action, state, after))
        cost += action.cost
        state = after
    missing = unmet((*problem.goals, *state.obligations), state)
    if missing:
        unknown = any(evaluate(c, state) is Truth.UNKNOWN for c in missing)
        return Blocked(
            "need_observation" if unknown else "no_modeled_path",
            missing,
            counts=counts,
            limits=limits,
        )
    for check in problem.invariants:
        if failure := validate(check, state):
            return Blocked(
                "need_observation"
                if failure.reason == "need_observation"
                else "invalid_final",
                failure.requirements,
                counts=counts,
                limits=limits,
            )
    return Witness(tuple(visits), cost, problem.goals, counts, limits)


@dataclass(slots=True)
class _Plan:
    problem: Problem
    limits: Limits
    counts: Counts
    path: list[Candidate] = field(default_factory=list)

    def step(self, region: Region, state: World) -> World | Blocked:
        decision = forced(region, state)
        if isinstance(decision, Coupled):
            decision = search(region, decision.entrance, self.limits)
            self.counts = replace(
                self.counts,
                searched_regions=self.counts.searched_regions + 1,
                expansions=self.counts.expansions + decision.counts.expansions,
            )
        if isinstance(decision, Blocked):
            return replace(decision, counts=self.counts)
        for visit in decision.occurrences:
            after = advance(state, visit.candidate)
            if isinstance(after, Rejection):
                return Blocked(
                    "no_modeled_path",
                    after.requirements,
                    counts=self.counts,
                    limits=self.limits,
                )
            self.path.append(visit.candidate)
            state = after
        return state

    def run(self) -> Witness | Blocked:
        joins: list[frozenset[Candidate]] = []
        while True:
            regions = partition(self.problem, joins=tuple(joins))
            self.counts = replace(self.counts, regions=len(regions))
            state = self.problem.initial
            self.path.clear()
            for region in regions:
                result = self.step(region, state)
                if isinstance(result, Blocked):
                    joined = _neighbors(result, region, regions)
                    if not joined:
                        return result
                    joins.append(joined)
                    break
                state = result
            else:
                return replay(self.problem, tuple(self.path), self.limits, self.counts)


def _neighbors(
    result: Blocked, region: Region, regions: tuple[Region, ...]
) -> frozenset[Candidate]:
    if result.reason == "search_limit":
        return frozenset()
    conflicts = {
        c.slot if isinstance(c, Condition) else c.entity for c in result.witnesses
    }
    ancestors: set[int] = set()
    parents = list(region.predecessors)
    while parents:
        k = parents.pop()
        if k not in ancestors:
            ancestors.add(k)
            parents.extend(regions[k].predecessors)
    adjacent = [
        c
        for k in ancestors
        for c in regions[k].candidates
        if not conflicts.isdisjoint(c.writes)
    ]
    if not adjacent:
        return frozenset()
    return frozenset((*region.candidates, *adjacent))


def prepare(problem: Problem, limits: Limits) -> Problem | Blocked:
    """Normalize final claims and restrict transitions to their approved effects."""
    counts = Counts(len(problem.candidates))
    if reason := _hold(problem):
        return Blocked(
            reason,
            problem.goals,
            counts=counts,
            limits=limits,
            issues=problem.issues,
            missing=problem.missing,
        )
    domain = replace(problem, goals=_terminal(problem))
    contradiction = _contradiction(domain)
    if contradiction is not None:
        return Blocked("invalid_final", contradiction, counts=counts, limits=limits)
    return close(
        replace(
            domain,
            candidates=tuple(
                _checked(c, domain) for c in domain.candidates if _permitted(c, domain)
            ),
        )
    )


def solve(problem: Problem, limits: Limits) -> Witness | Blocked:
    """Order independent edits directly and restart interacting choices at entry."""
    domain = prepare(problem, limits)
    if isinstance(domain, Blocked):
        return domain
    counts = Counts(len(problem.candidates))
    result = _Plan(domain, limits, counts).run()
    if not isinstance(result, Blocked) or result.reason not in (
        "no_modeled_path",
        "need_observation",
    ):
        return result
    denied = frozenset(
        c.operation for c in problem.candidates if not _permitted(c, problem)
    )
    if not denied:
        return result
    # Explain a missing permission only when a path actually needs it.
    relaxed = prepare(replace(problem, authorized=problem.authorized | denied), limits)
    if isinstance(relaxed, Problem):
        proof = _Plan(relaxed, limits, result.counts).run()
        if isinstance(proof, Witness):
            required = tuple(op for op in proof.operations if op in denied)
            if required:
                return replace(
                    result,
                    reason="blocked_by_policy",
                    operations=required,
                    counts=proof.counts,
                )
    return result
