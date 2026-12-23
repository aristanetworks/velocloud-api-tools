"""What an answer is about: an edge over its profile, or a profile alone."""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

from pyvelo.core import Origin
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.bindings.helpers import as_object, rows_at
from pyvelo.manage.identity import ConfiguredWire
from pyvelo.manage.snapshot import EdgeWire, Module, ProfileWire


@dataclass(frozen=True)
class LayeredSegment:
    """A segment's entry in one module, from each layer that has one."""

    name: str
    entries: dict[Origin, dict[str, Json]] = field(
        default_factory=dict[Origin, dict[str, Json]]
    )

    def rows(self, key: str) -> Iterator[tuple[Origin, dict[str, Json]]]:
        """The rows of list *key*, the edge's own first."""
        for origin in (Origin.EDGE, Origin.PROFILE):
            for row in rows_at(self.entries.get(origin), key):
                yield origin, row


@dataclass(frozen=True)
class Subject:
    """An edge and the profile under it, or a profile alone, with all names."""

    edge: EdgeWire | None
    profile: ProfileWire | None
    names: Names

    @property
    def layers(self) -> Mapping[Origin, ConfiguredWire]:
        """The wires there are, the edge's first."""
        wires = {Origin.EDGE: self.edge, Origin.PROFILE: self.profile}
        return {origin: wire for origin, wire in wires.items() if wire is not None}

    def data(self, origin: Origin, module: Module) -> dict[str, Json]:
        """The data of *module* in layer *origin*; empty where it has none."""
        wire = self.layers.get(origin)
        return (
            {} if wire is None else as_object(wire.modules.get(module, {}).get("data"))
        )

    def segments(self, module: Module) -> list[LayeredSegment]:
        """The segments of *module*: the profile's in order, then the edge's own."""
        found: list[LayeredSegment] = []
        by_id: dict[str, LayeredSegment] = {}
        for origin in (Origin.PROFILE, Origin.EDGE):
            for entry in rows_at(self.data(origin, module), "segments"):
                embedded = as_object(entry.get("segment"))
                name = str(embedded.get("name", "segment without a name"))
                key = str(embedded.get("segmentId", name))
                segment = by_id.get(key)
                if segment is None or origin in segment.entries:
                    segment = LayeredSegment(name)
                    found.append(segment)
                    by_id.setdefault(key, segment)
                segment.entries[origin] = entry
        return found


def label(origin: Origin) -> str:
    """How an answer marks a value from layer *origin*."""
    return "[default]" if origin is Origin.FACTORY else f"[{origin}]"
