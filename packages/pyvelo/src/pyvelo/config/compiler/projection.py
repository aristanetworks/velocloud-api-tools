"""Derive only the affected consumers and explain their stored inputs."""

from collections import defaultdict
from dataclasses import replace

from pyvelo.config.compiler import read_registry
from pyvelo.config.compiler.graph import Composition, Derivation, Graph, Observations
from pyvelo.config.compiler.issues import EvidenceId
from pyvelo.config.compiler.keys import (
    Entity,
    External,
    Facet,
    Field,
    Layer,
    Slot,
    Subject,
)
from pyvelo.config.compiler.values import Known, Unknown


def _affected(graph: Graph, affected: frozenset[Subject]) -> set[Subject]:
    pending = list(affected)
    seen = set(affected)
    while pending:
        for consumer in graph.dependents.get(pending.pop(), ()):
            if consumer not in seen:
                seen.add(consumer)
                pending.append(consumer)
    return seen


def project(graph: Graph, affected: frozenset[Subject]) -> Graph:
    """Replace affected derivations, including those that have become unknown."""
    reached = _affected(graph, affected)
    by_owner: dict[Subject, set[Slot]] = defaultdict(set)
    old: dict[Subject, set[Slot]] = defaultdict(set)
    for slot in graph.facts:
        if slot.layer in (Layer.PROFILE, Layer.LOCAL):
            by_owner[slot.owner].add(slot)
        elif slot.layer == Layer.EFFECTIVE and slot.owner in reached:
            old[slot.owner].add(slot)
    outputs = Observations(graph.revision, "")
    projections = tuple(
        f.project for f in read_registry.read_features() if f.project is not None
    )
    for edge in reached:
        assignment = Slot(edge, Layer.LOCAL, (Field("profile"),), Facet.REFERENCE)
        if (
            assignment not in by_owner[edge]
            and Slot(edge, Layer.LOCAL, (), Facet.EXISTS) not in by_owner[edge]
        ):
            continue
        parent = graph.facts.get(assignment)
        if (
            not isinstance(parent, Known)
            or not isinstance(parent.value, (External, Entity))
            or Slot(edge, Layer.LOCAL, (), Facet.MEMBER) not in by_owner[edge]
            or Slot(parent.value, Layer.PROFILE, (), Facet.MEMBER)
            not in by_owner[parent.value]
            or graph.facts.get(Slot(parent.value, Layer.PROFILE, (), Facet.EXISTS))
            != Known(value=True)
        ):
            missing = Slot(edge, Layer.EFFECTIVE, (), Facet.EXISTS)
            for item in old[edge] | {missing}:
                outputs.facts[item] = Unknown("missing parent or stored layer")
                outputs.derivations[item] = Derivation("unknown", (assignment,), ())
            continue
        ctx = Composition(
            graph,
            edge,
            parent.value,
            assignment,
            frozenset(by_owner[edge]),
            frozenset(by_owner[parent.value]),
            outputs,
        )
        for derive in projections:
            derive(ctx)
    stale = {s for slots in old.values() for s in slots}
    relations = tuple(r for r in graph.relations if r.role != "effective")
    order = {owner: i for i, owner in enumerate(by_owner)}
    retained = (
        r
        for r in graph.relations
        if r.role == "effective" and r.source.owner not in reached
    )
    derived = sorted(
        (*retained, *outputs.relations), key=lambda r: order[r.source.owner]
    )
    return replace(
        graph,
        facts={s: v for s, v in graph.facts.items() if s not in stale} | outputs.facts,
        collections={s: v for s, v in graph.collections.items() if s not in stale}
        | outputs.collections,
        derivations={s: v for s, v in graph.derivations.items() if s not in stale}
        | outputs.derivations,
        relations=(*relations, *derived),
    )


def explain(graph: Graph, slot: Slot) -> tuple[EvidenceId, ...]:
    """Follow derivations back to distinct observation witnesses."""
    seen: set[Slot] = set()
    pending = [slot]
    result: dict[EvidenceId, None] = {}
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        if derivation := graph.derivations.get(current):
            result.update(dict.fromkeys(derivation.evidence))
            pending.extend(reversed(derivation.inputs))
    return tuple(result)
