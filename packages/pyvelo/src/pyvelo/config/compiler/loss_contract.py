"""Feature-specific discovery and rendering of independent local losses."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from pyvelo.config.compiler.changes import LossReport
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.keys import Slot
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

    analyze: Callable[[Graph, Graph], Cascades]
    local_value: Callable[[Slot], bool]
    valid_row: Callable[[Slot], bool]
    render: Renderer
