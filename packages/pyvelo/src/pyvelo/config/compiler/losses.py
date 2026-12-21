"""Enumerate collateral losses independently of their authorization."""

from collections import defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, replace
from typing import Self

from pyvelo.config.compiler import registry
from pyvelo.config.compiler.changes import Loss, LossReport
from pyvelo.config.compiler.claims import Claim
from pyvelo.config.compiler.coverage import Need
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.keys import External, Facet, Layer, Slot
from pyvelo.config.compiler.loss_contract import Cascades, LossFeature, Renderer
from pyvelo.config.compiler.registry import Part, parse_part
from pyvelo.config.compiler.values import Absent, Known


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


def loss_features() -> tuple[LossFeature, ...]:
    """Select the features that review independent losses."""
    return tuple(f.loss for f in registry.FEATURES if f.loss is not None)


def _collect(
    before: Graph,
    after: Graph,
    feature: LossFeature,
    cascade: Cascades,
    unread: set[Slot],
) -> Iterator[Loss]:
    for slot, old in before.facts.items():
        if (
            slot in cascade.mirrors
            or not feature.local_value(slot)
            or isinstance(old, Absent)
        ):
            continue
        new = after.facts.get(slot)
        if slot not in cascade.causes and new == old:
            continue
        if not isinstance(old, Known) or (
            new is not None and not isinstance(new, (Known, Absent))
        ):
            unread.add(slot)
        elif slot in cascade.causes or new is None or isinstance(new, Absent):
            row = replace(slot, path=slot.path[:-1], facet=Facet.MEMBER)
            witness = before.facts.get(row)
            cause = cascade.causes.get(slot, slot)
            if not isinstance(witness, Known) or (
                cause != slot and before.facts.get(cause) != witness
            ):
                unread.add(row)
                continue
            if not feature.valid_row(row):
                unread.add(row)
            yield Loss(slot.owner, slot.path, cause, old, witness)


def authorize_losses(
    before: Graph, after: Graph, claims: tuple[Claim, ...]
) -> LossReport:
    """Compare projected rows and implicit cascades against verified clear claims."""
    required: list[Loss] = []
    removed = False
    unread: set[Slot] = set()
    for feature in loss_features():
        cascade = feature.analyze(before, after)
        removed |= bool(cascade.removed)
        unread.update(cascade.unread)
        required.extend(_collect(before, after, feature, cascade, unread))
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


def _owned(
    features: Sequence[LossFeature], losses: tuple[Loss, ...]
) -> tuple[Loss, ...]:
    owned: list[Loss] = []
    for loss in losses:
        slot = Slot(loss.subject, Layer.LOCAL, loss.path, Facet.VALUE)
        if any(feature.local_value(slot) for feature in features):
            owned.append(loss)
    return tuple(owned)


def removal_fragments(report: LossReport) -> tuple[Part, ...]:
    """Propose explicit clears for review without authorizing any removals."""
    renderers: dict[Renderer, list[LossFeature]] = defaultdict(list)
    for feature in loss_features():
        renderers[feature.render].append(feature)
    parts: list[Part] = []
    for render, features in renderers.items():
        missing = _owned(features, report.missing)
        if missing:
            owned = replace(
                report, required=_owned(features, report.required), missing=missing
            )
            parts.extend(parse_part(source) for source in render(owned))
    return tuple(parts)
