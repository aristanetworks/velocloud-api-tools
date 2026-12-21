"""Compare only the authority of each claim, leaving all other facts alone."""

from collections import defaultdict
from dataclasses import replace

from pyvelo.config.compiler.baseline import Baseline, BoundClaim, Previous
from pyvelo.config.compiler.changes import Assessment, Decision, Outcome
from pyvelo.config.compiler.claims import (
    Claim,
    Contains,
    Equals,
    ExactMembers,
    Excludes,
    First,
    Last,
    Missing,
    Precedes,
    Predicate,
)
from pyvelo.config.compiler.compose import position_matches
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.keys import Facet, Member, Slot
from pyvelo.config.compiler.values import (
    Absent,
    Fact,
    Known,
    Unknown,
    Value,
    same_value,
)


def satisfies(predicate: Predicate, observed: Known | Absent) -> bool:
    """Evaluate a normalized predicate against proven evidence."""
    if isinstance(observed, Absent):
        return isinstance(predicate, (Missing, Excludes))
    value = observed.value
    if isinstance(predicate, Equals):
        return same_value(value, predicate.value)
    if not isinstance(value, (tuple, frozenset)):
        return False
    if isinstance(predicate, ExactMembers):
        members = predicate.members
        return same_value(
            value, members if isinstance(value, tuple) else frozenset(members)
        )
    return _partial(predicate, value)


def _partial(predicate: Predicate, value: tuple[Value, ...] | frozenset[Value]) -> bool:
    match predicate:
        case Contains(member):
            return member in value
        case Excludes(member):
            return member not in value
        case First() | Last() | Precedes() if isinstance(value, tuple):
            return position_matches(
                predicate, {m: i for i, m in enumerate(value) if isinstance(m, Member)}
            )
        case _:
            return False


def _outcome(
    previous: Previous | None, wanted: Claim | None, observed: Fact
) -> Outcome:
    if wanted is None:
        return "release" if previous else "preserve"
    if not isinstance(observed, (Known, Absent)):
        return "hold"
    if satisfies(wanted.predicate, observed):
        return "converged"
    if not previous:
        return "acquire"
    if satisfies(previous.predicate, observed):
        return "apply"
    return "drift" if previous.predicate == wanted.predicate else "conflict"


def decide(previous: Previous | None, wanted: Claim | None, observed: Fact) -> Decision:
    """Classify a single three-way comparison after identity resolution."""
    return Decision(_outcome(previous, wanted, observed), previous, wanted, observed)


def claim_unit(predicate: Predicate) -> Predicate | None:
    """Identify independent contributions on the same slot."""
    match predicate:
        case Excludes(member) | Contains(member):
            return Contains(member)
        case First() | Last() | Precedes():
            return predicate
        case _:
            return None


def _bit(predicate: Contains | Excludes, exact: ExactMembers) -> Contains | Excludes:
    return (
        Contains(predicate.member)
        if predicate.member in exact.members
        else Excludes(predicate.member)
    )


def _prior(old: list[Previous], predicate: Predicate) -> Previous | None:
    for record in old:
        if claim_unit(record.predicate) == claim_unit(predicate):
            return record
    if isinstance(predicate, (Contains, Excludes)):
        for record in old:
            if isinstance(record.predicate, ExactMembers):
                return replace(
                    record, predicate=_bit(predicate, record.predicate), origins=()
                )
    return None


def _widen(decision: Decision, old: list[Previous], exact: ExactMembers) -> Decision:
    observed = decision.observed
    if (
        decision.blocked
        or decision.outcome == "converged"
        or not isinstance(observed, (Known, Absent))
    ):
        return decision
    for part in old:
        predicate = part.predicate
        if (
            isinstance(predicate, (Contains, Excludes))
            and predicate == _bit(predicate, exact)
            and not satisfies(predicate, observed)
        ):
            return replace(decision, outcome="drift", previous=part)
    return decision


def _assess(
    request: BoundClaim, old: list[Previous], graph: Graph, base: Baseline
) -> Assessment:
    slot, claim = request.slot, request.claim
    predicate = claim.predicate
    observed = graph.facts.get(slot, Unknown("unread setting"))
    prior = _prior(old, predicate)
    decision = decide(prior, claim, observed)
    progress = next(
        (
            p
            for p in base.progress
            if p.slot == slot and claim_unit(p.predicate) == claim_unit(predicate)
        ),
        None,
    )
    if progress and decision.outcome not in ("hold", "converged"):
        matched = progress.verified == observed or (
            isinstance(progress.verified, Absent) and isinstance(observed, Absent)
        )
        decision = replace(
            decision, outcome="apply" if matched else "conflict", progress=progress
        )
    if isinstance(predicate, ExactMembers):
        decision = _widen(decision, old, predicate)
    if any(
        covers_slot(owner, slot) or covers_slot(slot, owner) for owner in base.owners
    ):
        decision = replace(decision, outcome="hold")
    return Assessment(slot, decision)


def covers_slot(parent: Slot, child: Slot) -> bool:
    """Whether authority on the parent includes the child slot."""
    return (
        parent.owner == child.owner
        and parent.layer == child.layer
        and child.path[: len(parent.path)] == parent.path
    )


def _selector_changed(decision: Decision) -> bool:
    previous = decision.previous
    return decision.blocked or (
        decision.outcome == "release"
        and previous is not None
        and previous.verified != decision.observed
    )


def compare(
    claims: tuple[BoundClaim, ...], graph: Graph, baseline: Baseline
) -> tuple[Assessment, ...]:
    """Compare membership bits independently and propagate selector holds."""
    previous: dict[Slot, list[Previous]] = defaultdict(list)
    for record in baseline.previous:
        previous[record.slot].append(record)
    results = [_assess(c, previous[c.slot], graph, baseline) for c in claims]
    held = {(c.slot, claim_unit(c.claim.predicate)) for c in claims}
    suspended = {
        r.slot
        for r in results
        if r.decision.blocked
        and r.decision.wanted
        and isinstance(r.decision.wanted.predicate, ExactMembers)
    }
    results.extend(
        Assessment(
            slot, decide(p, None, graph.facts.get(slot, Unknown("unread setting")))
        )
        for slot, remaining in previous.items()
        for p in remaining
        if slot not in suspended and (slot, claim_unit(p.predicate)) not in held
    )
    blocked = [
        r.slot
        for r in results
        if r.slot.facet == Facet.SELECTOR and _selector_changed(r.decision)
    ]
    return tuple(
        Assessment(r.slot, replace(r.decision, outcome="hold"))
        if r.decision.wanted
        and any(s != r.slot and covers_slot(s, r.slot) for s in blocked)
        else r
        for r in results
    )
