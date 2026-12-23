"""What an answer is about: an edge over its profile, or a profile alone."""

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from functools import cached_property

from pyvelo.core import Origin
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.bindings.helpers import as_object, rows_at
from pyvelo.manage.flatten import FieldPath, overlaps
from pyvelo.manage.identity import ConfiguredWire
from pyvelo.manage.model import Edge, Profile
from pyvelo.manage.read import Observation, read_edge, read_profile
from pyvelo.manage.snapshot import EdgeWire, Module, ProfileWire


@dataclass(frozen=True)
class LayeredSegment:
    """A segment's entry in one module, from each layer that has one."""

    name: str
    segment_id: Json
    entries: dict[Origin, dict[str, Json]] = field(
        default_factory=dict[Origin, dict[str, Json]]
    )

    def rows(self, key: str) -> Iterator[tuple[Origin, dict[str, Json]]]:
        """The rows of list *key*, the edge's own first."""
        for origin in (Origin.EDGE, Origin.PROFILE):
            for row in rows_at(self.entries.get(origin), key):
                yield origin, row


@dataclass(frozen=True)
class Reading[R: (Edge, Profile)]:
    """A document as far as it could be read, and why the rest could not.

    A reason given for the whole document is left out: it says the document cannot be
    managed, while everything read is still in *value*.
    """

    value: R
    reasons: Mapping[FieldPath, str]

    @classmethod
    def of(cls, value: R, seen: Observation) -> "Reading[R]":
        """The reading of *seen*, whose value is *value*."""
        reasons = {**seen.details, **seen.held}
        return cls(value, {path: why for path, why in reasons.items() if path})

    def under(self, *paths: FieldPath) -> dict[FieldPath, str]:
        """The reasons for anything in, or holding, any of *paths*."""
        return {
            at: why
            for at, why in self.reasons.items()
            if any(overlaps(at, path) for path in paths)
        }


def service_names(rows: Iterable[Mapping[str, Json]]) -> dict[str, str]:
    """The names of network services by logical ID; a row without either is left out."""
    return {
        logical_id: name
        for row in rows
        if isinstance(logical_id := row.get("logicalId"), str)
        and isinstance(name := row.get("name"), str)
    }


@dataclass(frozen=True)
class Subject:
    """An edge and the profile under it, or a profile alone, with all names."""

    edge: EdgeWire | None
    profile: ProfileWire | None
    names: Names
    services: Mapping[str, str]
    """The name of each listed network service, by its logical ID."""

    @property
    def layers(self) -> Mapping[Origin, ConfiguredWire]:
        """The wires there are, the edge's first."""
        wires = {Origin.EDGE: self.edge, Origin.PROFILE: self.profile}
        return {origin: wire for origin, wire in wires.items() if wire is not None}

    @cached_property
    def edge_reading(self) -> Reading[Edge] | None:
        """The edge's own document."""
        if self.edge is None:
            return None
        seen = read_edge(self.edge, self.names)
        return Reading.of(seen.value, seen) if isinstance(seen.value, Edge) else None

    @cached_property
    def profile_reading(self) -> Reading[Profile] | None:
        """The profile's document."""
        if self.profile is None:
            return None
        seen = read_profile(self.profile, self.names)
        found = seen.value
        return Reading.of(found, seen) if isinstance(found, Profile) else None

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
                    segment = LayeredSegment(name, embedded.get("segmentId"))
                    found.append(segment)
                    by_id.setdefault(key, segment)
                segment.entries[origin] = entry
        return found


def label(origin: Origin) -> str:
    """How an answer marks a value from layer *origin*."""
    return "[default]" if origin is Origin.FACTORY else f"[{origin}]"
