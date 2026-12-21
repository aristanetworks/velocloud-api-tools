"""Feature-specific discovery and rendering of independent local losses."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from pyvelo.config.compiler.changes import LossReport
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.keys import Facet, Field, Layer, Slot
from pyvelo.config.compiler.source import SourceDoc

type Renderer = Callable[[LossReport], tuple[SourceDoc, ...]]


@dataclass(frozen=True, slots=True)
class Cascades:
    """Removed parents, dependent values, inherited mirrors and missing evidence."""

    removed: frozenset[Slot]
    causes: Mapping[Slot, Slot]
    mirrors: frozenset[Slot]
    unread: frozenset[Slot]


@dataclass(frozen=True, slots=True)
class LossFeature:
    """Identify independent settings and propose reviewable clear documents."""

    collection: Field
    fields: frozenset[Field]
    analyze: Callable[[Graph, Graph], Cascades]
    valid_row: Callable[[Slot], bool]
    render: Renderer

    def local_value(self, slot: Slot) -> bool:
        """Match the declared fields on stored local rows only."""
        return (
            slot.layer == Layer.LOCAL
            and slot.facet == Facet.VALUE
            and slot.path[:1] == (self.collection,)
            and slot.path[-1] in self.fields
        )
