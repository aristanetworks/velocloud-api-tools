"""Close consumer impact over both the current and proposed configurations."""

from collections import defaultdict
from dataclasses import dataclass

from pyvelo.config.compiler.graph import Graph, Unresolved
from pyvelo.config.compiler.keys import Slot, Subject
from pyvelo.config.compiler.values import Absent


@dataclass(frozen=True, slots=True)
class Rebind:
    """One surviving occurrence switching between two distinct targets."""

    source: Slot
    before: Subject
    after: Subject


@dataclass(frozen=True, slots=True)
class Impact:
    """Stored and effective consequences outside the original change requests."""

    consumers: frozenset[Subject]
    rebinds: tuple[Rebind, ...]
    added: frozenset[Slot]
    removed: frozenset[Slot]
    changed: frozenset[Slot]


def _dependencies(graph: Graph) -> dict[Slot, set[Slot]]:
    derived: dict[Slot, set[Slot]] = defaultdict(set)
    for slot, reason in graph.derivations.items():
        for source in reason.inputs:
            derived[source].add(slot)
    return derived


def affected(
    before: Graph, after: Graph, changed: frozenset[Slot]
) -> frozenset[Subject]:
    """Follow incoming uses and derivations until neither revision adds a user."""
    revisions = tuple((graph, _dependencies(graph)) for graph in (before, after))
    pending = list(changed)
    seen: set[tuple[int, Slot]] = set()
    owners: set[Subject] = set()
    consumers: set[Subject] = set()
    while pending:
        slot = pending.pop()
        for revision, (graph, derived) in enumerate(revisions):
            if (revision, slot) in seen:
                continue
            seen.add((revision, slot))
            for output in derived[slot]:
                if output.owner != slot.owner:
                    consumers.add(output.owner)
                pending.append(output)
            if slot.owner not in owners:
                for use in graph.incoming(slot.owner):
                    consumers.add(use.source.owner)
                    pending.append(use.source)
        owners.add(slot.owner)
    return frozenset(consumers)


def impact(before: Graph, after: Graph, changed: frozenset[Slot]) -> Impact:
    """Identify both endpoints without treating derived uses as rule edits."""
    old = {
        r.source: r.target for r in before.relations if r.role in ("rule", "assignment")
    }
    rebinds = tuple(
        Rebind(r.source, prior, r.target)
        for r in after.relations
        if r.role in ("rule", "assignment")
        and (prior := old.get(r.source)) is not None
        and not isinstance(prior, Unresolved)
        and not isinstance(r.target, Unresolved)
        and prior != r.target
    )
    left = frozenset(s for s, v in before.facts.items() if not isinstance(v, Absent))
    right = frozenset(s for s, v in after.facts.items() if not isinstance(v, Absent))
    modified = frozenset(s for s in left & right if before.facts[s] != after.facts[s])
    return Impact(
        affected(before, after, changed), rebinds, right - left, left - right, modified
    )
