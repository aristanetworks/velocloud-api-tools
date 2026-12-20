"""Bounded uniform-cost search over one coupled finite transition domain."""

from dataclasses import dataclass, field
from heapq import heappop, heappush

from pyvelo.config.compiler.actions import (
    Blocked,
    Candidate,
    Condition,
    Cost,
    Counts,
    LimitCause,
    Limits,
    Rejection,
    Requirement,
    Truth,
    Witness,
    World,
    effect_key,
)
from pyvelo.config.compiler.regions import Region, occurrence
from pyvelo.config.compiler.simulate import advance, evaluate, unmet


@dataclass(order=True, slots=True)
class _Entry:
    cost: Cost
    serial: int
    state: World = field(compare=False)


@dataclass(slots=True)
class _Search:
    region: Region
    limits: Limits
    prior_obligations: frozenset[Condition] = frozenset()
    queue: list[_Entry] = field(default_factory=list)
    parents: dict[World, tuple[World, Candidate]] = field(default_factory=dict)
    best: dict[World, Cost] = field(default_factory=dict)
    blockers: dict[Requirement, None] = field(default_factory=dict)
    missing: dict[Requirement, None] = field(default_factory=dict)
    serial: int = 0
    expanded: int = 0

    @property
    def counts(self) -> Counts:
        return Counts(len(self.region.candidates), 1, 1, self.expanded)

    def refusal(self, cause: LimitCause | None = None) -> Blocked:
        return Blocked(
            "search_limit"
            if cause
            else "need_observation"
            if self.missing
            else "no_modeled_path",
            tuple(dict.fromkeys((*self.missing, *self.blockers))),
            tuple(c.operation for c in self.region.candidates),
            cause,
            self.counts,
            self.limits,
        )

    def push(self, entry: _Entry, action: Candidate, state: World) -> bool:
        total = entry.cost + action.cost
        if state in self.best and self.best[state] <= total:
            return True
        if len(self.queue) >= self.limits.frontier:
            return False
        self.parents[state] = (entry.state, action)
        self.serial += 1
        self.best[state] = total
        heappush(self.queue, _Entry(total, self.serial, state))
        return True

    def path(self, entry: _Entry) -> Witness:
        state = entry.state
        chain: list[tuple[Candidate, World, World]] = []
        while state in self.parents:
            previous, action = self.parents[state]
            chain.append((action, previous, state))
            state = previous
        for action in self.region.candidates:
            if action.operation.variant == "wait":
                chain.insert(0, (action, entry.state, entry.state))
                entry.cost += action.cost
        visits = tuple(
            occurrence(i, *step) for i, step in enumerate(reversed(chain), 1)
        )
        return Witness(
            visits, entry.cost, self.region.required, self.counts, self.limits
        )

    def reject(
        self, rejection: Rejection, state: World, supplied: set[Requirement]
    ) -> None:
        self.blockers.update(dict.fromkeys(rejection.requirements))
        for guard in rejection.requirements:
            if (
                evaluate(guard, state) is Truth.UNKNOWN
                and effect_key(guard) not in supplied
            ):
                self.missing[guard] = None

    def explore(self, initial: World) -> Witness | Blocked:
        deadline = self.limits.clock() + self.limits.seconds
        actions = sorted(self.region.candidates, key=lambda c: c.operation.key)
        supplied = {output for c in actions for output in c.produces}
        self.blockers.update(dict.fromkeys(unmet(self.region.required, initial)))
        if len(actions) > self.limits.region_size:
            return self.refusal("region_size")
        if not self.limits.frontier:
            return self.refusal("frontier")
        self.prior_obligations = initial.obligations
        self.queue.append(_Entry(Cost(), 0, initial))
        self.best[initial] = Cost()
        return self.run(deadline, actions, supplied)

    def run(
        self, deadline: float, actions: list[Candidate], supplied: set[Requirement]
    ) -> Witness | Blocked:
        while self.queue:
            if self.limits.clock() >= deadline:
                return self.refusal("time")
            item = heappop(self.queue)
            if item.cost != self.best[item.state]:
                continue
            if self.region.satisfied(
                item.state
            ) and not item.state.obligations.difference(self.prior_obligations):
                return self.path(item)
            self.blockers.update(dict.fromkeys(unmet(self.region.required, item.state)))
            if self.expanded >= self.limits.expansions:
                return self.refusal("expansions")
            self.expanded += 1
            for action in actions:
                result = advance(item.state, action)
                if isinstance(result, Rejection):
                    self.reject(result, item.state, supplied)
                elif not self.push(item, action, result):
                    return self.refusal("frontier")
        return self.refusal()


def search(region: Region, initial: World, limits: Limits) -> Witness | Blocked:
    """Minimize approved disruption and temporary work before minimizing calls."""
    return _Search(region, limits).explore(initial)
