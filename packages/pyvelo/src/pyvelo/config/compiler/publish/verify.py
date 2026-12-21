"""Independent readback of intended and preserved configuration."""

from dataclasses import dataclass, replace
from typing import Literal

from pyvelo.config.bindings.desired import PutError
from pyvelo.config.compiler import registry
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import (
    Reading,
)
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.keys import External, Slot
from pyvelo.config.compiler.publish import Output
from pyvelo.config.compiler.publish.contract import (
    Answer,
    Divergent,
    GroupImage,
    Postimage,
    Uncertain,
)
from pyvelo.config.compiler.publish.materialize import (
    Contract,
    Expected,
    child_bindings,
    settled,
)
from pyvelo.config.compiler.review import EvidenceSet, Progress
from pyvelo.config.compiler.values import Fact, Known
from pyvelo.core.identity import AddressGroupId, AddressGroupIdentity, ResolutionError
from pyvelo.core.json import whole
from pyvelo.resolvers.inventory import continuity

__all__ = ["Answer", "Divergent", "Uncertain", "Verified", "verify"]


@dataclass(frozen=True, slots=True)
class Verified:
    """Only verified effects can advance evidence or produce a binding."""

    contract: Contract
    output: Output | None
    verified: Literal[True] = True


def _outcome(expected: Expected, answer: Answer) -> Divergent | Uncertain | None:
    scope = expected.footprint
    if answer.status == "lost":
        return Uncertain("lost", scope)
    if answer.status == "refused":
        return Divergent("refused", scope)
    if answer.status == "conflict" or whole(answer.rows) == 0:
        return Divergent("conflict", scope)
    if expected.skipped:
        return None if answer == Answer("skipped") else Uncertain("unverified", scope)
    updated = isinstance(expected.image, Postimage) and answer == Answer(
        "module_updated"
    )
    create = isinstance(expected.image, GroupImage) and expected.image.identity is None
    if not updated and (
        answer.status != "confirmed"
        or (not (create and answer.rows is None) and whole(answer.rows) != 1)
    ):
        return Uncertain("unverified", scope)
    return None


def _readback(
    expected: Expected, answer: Answer, observed: Graph, reading: Reading
) -> Verified | Divergent | Uncertain:
    scope = expected.footprint
    before = expected.before
    if (
        not reading.coverage_complete
        or not reading.identities
        or reading.revision == before.revision
        or reading.capabilities != expected.contract.plan.evidence.contracts
        or reading.inventory.tenant != before.tenant
    ):
        return Uncertain("unverified", scope)
    identities = reading.identities
    fresh = decode(reading, identities)
    if fresh != observed:
        return Uncertain("unverified", scope)
    if reading.scope != before.scope:
        reading = reading.restrict(before.scope)
        fresh = decode(reading, identities)
    if not all(fresh.covers(n) for n in (*before.sources, *fresh.sources)):
        return Uncertain("unverified", scope)
    publisher = registry.FEATURES.publisher(expected.step.candidate.operation)
    result = publisher.readback(expected, answer, reading)
    if isinstance(result, (Divergent, Uncertain)):
        return result
    if not reading.witnesses_match:
        return Uncertain("unverified", scope)
    return _settle(expected, fresh, result)


def _settle(
    expected: Expected, fresh: Graph, result: Output | None
) -> Verified | Divergent | Uncertain:
    scope = expected.footprint
    if any(i.blocking for i in fresh.issues):
        return Uncertain("unverified", scope)
    contract = expected.contract
    new = contract.current.refresh(fresh).select(fresh.scope)
    if not _preserved(expected, fresh, result, new):
        return Divergent("outside_edit", scope)
    pins = expected.pins if result is None else (*expected.pins, result.binding)
    if not settled(expected, fresh, pins):
        return Divergent("postcondition", scope)
    operation = expected.step.candidate.operation
    children = child_bindings(
        operation,
        contract.plan.changes.claims_for(operation.entity),
        fresh,
        contract.plan.intent,
        replace(contract.baseline, bindings=pins),
    )
    progress = Progress(
        expected.step,
        contract.current,
        contract.current.advance(new, fresh.scope),
        result.binding if result else None,
        children,
    )
    object.__setattr__(progress, "_review", contract.plan)
    return Verified(replace(contract, verified=(*contract.verified, progress)), result)


def _preserved(
    expected: Expected, after: Graph, output: Output | None, new: EvidenceSet
) -> bool:
    before = expected.before
    unit = expected.step.unit
    group = expected.image if isinstance(expected.image, GroupImage) else None
    old = expected.contract.current.select(after.scope)
    target = (
        output.binding.external.resolver_identity
        if output
        else group.identity
        if group
        else None
    )
    if group:
        if not isinstance(target, AddressGroupIdentity) or not old.permits_group(
            new, AddressGroupId(target.id), create=output is not None
        ):
            return False
    elif (
        old.regions != new.regions
        or old.witnesses.keys() != new.witnesses.keys()
        or any(
            old.witnesses[k] != new.witnesses[k] and k != unit for k in old.witnesses
        )
    ):
        return False

    def protected(graph: Graph) -> dict[Slot, Fact]:
        facts = dict(graph.facts)
        for slot, fact in graph.facts.items():
            if isinstance(target, AddressGroupIdentity) and isinstance(
                slot.owner, External
            ):
                if continuity(target, slot.owner.resolver_identity) == "same":
                    del facts[slot]
                elif (
                    isinstance(fact, Known)
                    and isinstance(fact.value, External)
                    and continuity(target, fact.value.resolver_identity) == "same"
                ):
                    facts[slot] = Known(External(graph.tenant, target))
            elif (
                not group
                and slot in graph.derivations
                and any(
                    graph.evidence[e].unit == unit
                    for e in graph.derivations[slot].evidence
                )
            ):
                del facts[slot]
        return facts

    return protected(before) == protected(after)


def verify(
    expected: Expected, answer: Answer, observed: Graph, reading: Reading
) -> Verified | Divergent | Uncertain:
    """Settle a visit only from a separate observation of the complete footprint."""
    if failure := _outcome(expected, answer):
        return failure
    try:
        return _readback(expected, answer, observed, reading)
    except (ResolutionError, ValueError, PutError):
        return Uncertain("unverified", expected.footprint)
