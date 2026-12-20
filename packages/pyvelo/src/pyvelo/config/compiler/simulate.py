"""Three-valued guard evaluation and atomic semantic publication."""

from collections.abc import Iterable

from pyvelo.config.compiler.actions import (
    Bind,
    Candidate,
    Invariant,
    Rejection,
    Requirement,
    Truth,
    World,
)
from pyvelo.config.compiler.claims import Equals, Missing
from pyvelo.config.compiler.coverage import Membership, Range, Scope
from pyvelo.config.compiler.keys import Slot
from pyvelo.config.compiler.values import Known, same_value


def evaluate(condition: Requirement, state: World) -> Truth:
    """Only a witnessed absence or a verified removal satisfies Missing."""
    if isinstance(condition, Bind):
        return Truth.TRUE if condition in state.outputs else Truth.FALSE
    fact = state.facts.get(condition.slot)
    if fact is None or any(
        (condition.slot, proof) not in state.renewed
        for proof in state.stale & condition.certificates
    ):
        return Truth.UNKNOWN
    predicate = condition.predicate
    matches = isinstance(fact, Missing) and isinstance(predicate, Missing)
    if isinstance(fact, Known) and isinstance(predicate, Equals):
        matches = same_value(fact.value, predicate.value)
    return Truth.TRUE if matches else Truth.FALSE


def unmet(conditions: Iterable[Requirement], state: World) -> tuple[Requirement, ...]:
    """Retain all unmet inputs for explanations and evidence requests."""
    return tuple(c for c in conditions if evaluate(c, state) is not Truth.TRUE)


def validate(invariant: Invariant, state: World) -> Rejection | None:
    """A disjunction is unknown only if some alternative can still succeed."""
    unknown: list[Requirement] = []
    failed: list[Requirement] = []
    for branch in invariant.alternatives:
        missing = unmet(branch, state)
        if not missing:
            return None
        if any(evaluate(c, state) is Truth.FALSE for c in missing):
            failed.extend(missing)
        else:
            unknown.extend(missing)
    if unknown:
        return Rejection("need_observation", tuple(unknown))
    return Rejection("invalid_postimage", tuple(failed))


def enclosing(scope: Scope) -> Scope:
    """Include population certificates and whole-subject claims in hazards."""
    if isinstance(scope, Range):
        return scope.population
    if isinstance(scope, Slot):
        return scope.owner
    return scope


def _propose(state: World, candidate: Candidate) -> World:
    changes: dict[Scope, Known | Missing] = {}
    outputs = set(state.outputs)
    for result in candidate.produces:
        if isinstance(result, Bind):
            outputs.add(result)
        else:
            predicate = result.predicate
            changes[result.slot] = (
                Known(predicate.value) if isinstance(predicate, Equals) else predicate
            )
    expired = frozenset(
        s for s in candidate.writes if isinstance(s, (Membership, Range))
    )
    invalid = candidate.invalidations | expired
    facts = state.facts
    if invalid:
        parents = {enclosing(scope) for scope in invalid}
        facts = {
            k: v
            for k, v in facts.items()
            if k not in invalid and enclosing(k) not in invalid and k not in parents
        }
        outputs = {b for b in outputs if b.entity not in invalid}
    stale = state.stale | expired
    renewed = frozenset(
        (s, p) for s, p in state.renewed if p not in expired and s in facts
    )
    renewed = renewed.union((s, p) for p in stale for s in changes)
    pending = state.obligations | candidate.cleanup
    proposed = World(
        {**facts, **changes}, frozenset(outputs), stale=stale, renewed=renewed
    )
    if not pending:
        return proposed
    return World(
        proposed.facts,
        proposed.outputs,
        frozenset(c for c in pending if evaluate(c, proposed) is not Truth.TRUE),
        proposed.stale,
        proposed.renewed,
    )


def advance(state: World, candidate: Candidate) -> World | Rejection:
    """Validate guards on entry and all affected constraints on the whole result."""
    missing = unmet(candidate.requires, state)
    if missing:
        unknown = any(evaluate(c, state) is Truth.UNKNOWN for c in missing)
        return Rejection("need_observation" if unknown else "guard", missing)
    proposed = _propose(state, candidate)
    for invariant in candidate.invariants:
        if failure := validate(invariant, proposed):
            return failure
    if missing := unmet(candidate.verification, proposed):
        return Rejection(
            "need_observation"
            if any(evaluate(c, proposed) is Truth.UNKNOWN for c in missing)
            else "invalid_postimage",
            missing,
        )
    return proposed
