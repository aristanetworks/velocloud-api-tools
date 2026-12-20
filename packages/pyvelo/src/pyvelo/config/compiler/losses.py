"""Enumerate collateral losses independently of their authorization."""

from collections import defaultdict
from dataclasses import dataclass, replace
from json import dumps
from pathlib import PurePosixPath
from typing import Self

from pyvelo.config.compiler.claims import Claim, Missing
from pyvelo.config.compiler.coverage import Need
from pyvelo.config.compiler.features.inputs import Part, parse_part
from pyvelo.config.compiler.features.lan import (
    local_value,
    removed_vlans,
    vlan_cascades,
)
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.keys import (
    Address,
    Entity,
    External,
    Facet,
    Field,
    Member,
    Path,
    Slot,
    Subject,
)
from pyvelo.config.compiler.source import parse_source
from pyvelo.config.compiler.values import Absent, Known


@dataclass(frozen=True, slots=True)
class Loss:
    """An old value whose disappearance requires independent permission."""

    subject: Subject
    path: Path
    cause: Slot
    previous_witness: Known
    row_witness: Known

    def matches(self, claim: Claim) -> bool:
        """Only the precise field on a bound owner may be cleared."""
        return (
            isinstance(self.subject, Entity)
            and claim.address == Address(self.subject.key, self.path, Facet.VALUE)
            and isinstance(claim.predicate, Missing)
        )


@dataclass(frozen=True, slots=True)
class LossReport:
    """Incomplete evidence and missing authorizations independently block loss."""

    required: tuple[Loss, ...]
    missing: tuple[Loss, ...]
    unread: frozenset[Slot]
    selectors: tuple[External, ...]
    incomplete: bool

    @property
    def allowed(self) -> bool:
        """Whether all discovered losses have valid explicit permission."""
        return not (self.missing or self.unread or self.selectors or self.incomplete)


@dataclass(frozen=True, slots=True)
class Clear(Claim):
    """An explicit negative claim pinned to the reviewed old generation and value."""

    loss: Loss

    @classmethod
    def bind(cls, claim: Claim, report: LossReport) -> Self:
        """Require exactly one matching preimage in the review."""
        matches = [loss for loss in report.required if loss.matches(claim)]
        if len(matches) != 1:
            raise ValueError("Clear requires a unique old binding")
        return cls(claim.address, claim.predicate, claim.origins, matches[0])


def _complete(graph: Graph) -> bool:
    return (
        bool(graph.sources)
        and graph.covers(
            Need(graph.tenant, "edges", fields=frozenset({"identity", "assignment"}))
        )
        and all(graph.covers(n) for n in graph.sources)
        and not any(i.blocking for i in graph.issues)
    )


def authorize_losses(
    before: Graph, after: Graph, claims: tuple[Claim, ...]
) -> LossReport:
    """Compare projected rows and implicit cascades against verified clear claims."""
    removed, uncertain = removed_vlans(before, after)
    causes, unread, mirrors = vlan_cascades(before, removed)
    unread.update(uncertain)
    required: list[Loss] = []
    for slot, old in before.facts.items():
        if slot in mirrors or not local_value(slot) or isinstance(old, Absent):
            continue
        new = after.facts.get(slot)
        if slot not in causes and new == old:
            continue
        if not isinstance(old, Known) or (
            new is not None and not isinstance(new, (Known, Absent))
        ):
            unread.add(slot)
        elif slot in causes or new is None or isinstance(new, Absent):
            row = replace(slot, path=slot.path[:-1], facet=Facet.MEMBER)
            witness = before.facts.get(row)
            cause = causes.get(slot, slot)
            if not isinstance(witness, Known) or (
                cause != slot and before.facts.get(cause) != witness
            ):
                unread.add(row)
                continue
            if row.path[2:]:
                unread.add(row)
            required.append(Loss(slot.owner, slot.path, cause, old, witness))
    allowed = {c.loss for c in claims if isinstance(c, Clear) and c.loss.matches(c)}
    missing = tuple(loss for loss in required if loss not in allowed)
    selectors = tuple(
        dict.fromkeys(
            loss.subject for loss in missing if isinstance(loss.subject, External)
        )
    )
    incomplete = (
        before.tenant != after.tenant
        or bool(allowed.difference(required))
        or (bool(required or removed) and not (_complete(before) and _complete(after)))
    )
    return LossReport(
        tuple(required), missing, frozenset(unread), selectors, incomplete
    )


def removal_fragments(report: LossReport) -> tuple[Part, ...]:
    """Propose explicit clears for review without authorizing any removals."""
    groups: dict[Subject, dict[str, dict[str, dict[str, str]]]] = defaultdict(dict)
    for loss in report.missing:
        match loss.path:
            case (Field("vlans"), Member(key), Field(symbol)):
                groups[loss.subject].setdefault(key, {})[symbol] = {"state": "clear"}
            case _:
                continue
    parts: list[Part] = []
    for owner, vlans in groups.items():
        key = (
            owner.key.alias
            if isinstance(owner, Entity)
            else f"external-{report.selectors.index(owner) + 1}"
        )
        document = {
            "version": 2,
            "kind": "Edge",
            "key": key,
            "part": "retirement",
            "spec": {"vlans": vlans},
        }
        (source,) = parse_source(PurePosixPath(f"{key}.yaml"), dumps(document))
        parts.append(parse_part(source))
    return tuple(parts)
