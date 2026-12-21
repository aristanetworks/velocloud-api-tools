"""Independent readback of intended and preserved configuration."""

from dataclasses import dataclass, replace
from typing import Literal

from pyvelo.config.bindings.address_group_put import entry_key
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.bindings.helpers import rows_at
from pyvelo.config.compiler.actions import Footprint
from pyvelo.config.compiler.baseline import Binding
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import Reading, association_ids
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.keys import External, Slot
from pyvelo.config.compiler.publish import Output, VerifiedBindings
from pyvelo.config.compiler.publish.associations import (
    ModuleBase,
    Postimage,
    validate_refs,
)
from pyvelo.config.compiler.publish.materialize import (
    Contract,
    Expected,
    GroupImage,
    settled,
)
from pyvelo.config.compiler.review import Progress
from pyvelo.config.compiler.values import Fact, Known
from pyvelo.core.identity import AddressGroupId, AddressGroupIdentity, ResolutionError
from pyvelo.core.json import Json, copy_json, is_dict, is_list, same_json, whole
from pyvelo.resolvers.inventory import continuity


@dataclass(frozen=True, slots=True)
class Answer:
    """The transport outcome, separate from the evidence of storage."""

    status: Literal["confirmed", "conflict", "refused", "lost", "skipped"]
    rows: int | None = None
    created_id: int | None = None


@dataclass(frozen=True, slots=True)
class Verified:
    """Only verified effects can advance evidence or produce a binding."""

    contract: Contract
    output: Output | None
    verified: Literal[True] = True


@dataclass(frozen=True, slots=True)
class Divergent:
    """A conflict or an observed mismatch requires reconciliation."""

    reason: Literal[
        "conflict", "refused", "association_lost", "outside_edit", "postcondition"
    ]
    refresh: Footprint


@dataclass(frozen=True, slots=True)
class Uncertain:
    """A potentially dispatched operation without sufficient independent evidence."""

    reason: Literal["unverified", "lost"]
    refresh: Footprint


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
    create = isinstance(expected.image, GroupImage) and expected.image.identity is None
    if answer.status != "confirmed" or (
        not (create and answer.rows is None) and whole(answer.rows) != 1
    ):
        return Uncertain("unverified", scope)
    return None


def _networks(entries: list[Json]) -> list[Json]:
    normalized = copy_json(entries)
    for entry in normalized:
        key = entry_key(entry)
        if is_dict(entry) and not isinstance(key, str):
            entry.update(
                ip=str(key.network_address), mask=str(key.netmask), rule_type="prefix"
            )
    return normalized


def _group(
    expected: Expected, image: GroupImage, answer: Answer, reading: Reading
) -> Output | Divergent | Uncertain | None:
    scope = expected.footprint
    number = whole(answer.created_id) if image.identity is None else image.identity.id
    if not number or number < 1 or not reading.identities:
        return Uncertain("unverified", scope)
    identity = reading.identities.address_groups.lookup_key(AddressGroupId(number))
    (row,) = (
        r
        for r in reading.inventory.rows("address_groups")
        if whole(r.get("id")) == number
    )
    data = row.get("data")
    if (
        identity.name != image.name
        or not is_list(data)
        or (image.identity and image.identity.logical_id != identity.logical_id)
    ):
        return Divergent("postcondition", scope)
    wanted = image.data
    if "network" in reading.capabilities.transforms:
        data, wanted = _networks(data), _networks(wanted)
    if not same_json(data, wanted):
        return Divergent("outside_edit", scope)
    owner = expected.step.candidate.operation.entity
    if image.identity is not None:
        return None
    if any(
        isinstance(s.owner, External) and s.owner.resolver_identity == identity
        for s in expected.before.facts
    ):
        return Divergent("outside_edit", scope)
    return Output(
        expected.step.ordinal,
        Binding(owner, External(owner.tenant, identity), custody=True),
    )


def _stored(data: dict[str, Json], *, churn: bool) -> dict[str, Json]:
    if not churn:
        return data
    result = copy_json(data)
    for segment in rows_at(result, "segments"):
        for rule in rows_at(segment, "outbound"):
            rule.pop("ruleLogicalId", None)
    return result


def _firewall(
    expected: Expected, image: Postimage, reading: Reading
) -> Divergent | Uncertain | None:
    scope = expected.footprint
    (module,) = (m for m in reading.modules if m.unit == expected.step.unit)
    data = module.row.get("data")
    refs = module.row.get("refs")
    if not is_dict(data) or not is_dict(refs) or not reading.identities:
        return Uncertain("unverified", scope)
    validate_refs(
        ModuleBase(module, reading.inventory, reading.capabilities.ordinary),
        VerifiedBindings(reading.identities, expected.pins),
    )
    churn = "ref_id" in reading.capabilities.transforms
    if association_ids(image.refs, churn=churn) != association_ids(refs, churn=churn):
        return Divergent("association_lost", scope)
    churn = "rule_id" in reading.capabilities.transforms
    if not same_json(_stored(data, churn=churn), _stored(image.data, churn=churn)):
        return Divergent("outside_edit", scope)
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
    fresh = decode(reading, reading.identities)
    if fresh != observed or not all(
        fresh.covers(n) for n in (*before.sources, *fresh.sources)
    ):
        return Uncertain("unverified", scope)
    image = expected.image
    result = (
        _firewall(expected, image, reading)
        if isinstance(image, Postimage)
        else _group(expected, image, answer, reading)
    )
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
    if not _preserved(expected, fresh, result):
        return Divergent("outside_edit", scope)
    pins = expected.pins if result is None else (*expected.pins, result.binding)
    if not settled(expected, fresh, pins):
        return Divergent("postcondition", scope)
    contract = expected.contract
    progress = Progress(
        expected.step,
        contract.current,
        contract.current.refresh(fresh),
        result.binding if result else None,
    )
    return Verified(replace(contract, verified=(*contract.verified, progress)), result)


def _preserved(expected: Expected, after: Graph, output: Output | None) -> bool:
    before = expected.before
    unit = expected.step.unit
    group = expected.image if isinstance(expected.image, GroupImage) else None
    old = expected.contract.current
    new = old.refresh(after)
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
    elif old.witnesses.keys() != new.witnesses.keys() or any(
        old.witnesses[k] != new.witnesses[k] and k != unit for k in old.witnesses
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
