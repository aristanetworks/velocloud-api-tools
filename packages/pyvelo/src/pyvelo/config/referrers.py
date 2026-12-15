"""What VCO objects the files do not manage still refer to."""

import re
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass

from pyvelo.config.bindings.base import Names
from pyvelo.config.bindings.resources_get import profile_name
from pyvelo.config.markers import references
from pyvelo.config.model import ResourceKey
from pyvelo.config.read import read_edge, read_profile
from pyvelo.config.snapshot import Snapshot, vco_id


@dataclass(frozen=True)
class Configuration:
    """A VCO configuration the snapshot shows only by its id."""

    id: int

    @property
    def label(self) -> str:
        """The configuration as text names it."""
        return f"configuration {self.id}"


type Referrer = ResourceKey | Configuration
type Foreign = Mapping[Referrer, frozenset[ResourceKey]]

# The VCO names an edgeHub service "<hub edge>_<configuration id>..."
_LISTING = re.compile(r"_([0-9]+)(?:_|$)")


def _listings(snapshot: Snapshot) -> Iterator[tuple[str, int]]:
    for row in snapshot.services:
        name = row.get("name")
        if row.get("type") != "edgeHub" or not isinstance(name, str):
            continue
        hubs = [h for h in snapshot.edges if name.startswith(f"{h}_")]
        hub = max(hubs, key=len, default=None)
        if hub is not None and (match := _LISTING.match(name, len(hub))):
            yield hub, int(match[1])


def foreign_references(snapshot: Snapshot, managed: Collection[ResourceKey]) -> Foreign:
    """What each VCO object the files do not manage refers to, as far as shown."""
    names = Names.of(snapshot)
    found: dict[Referrer, set[ResourceKey]] = {}
    for name, wire in snapshot.profiles.items():
        key = ResourceKey("Profile", name)
        if key in managed:
            continue
        refs = found.setdefault(key, set())
        seen = read_profile(wire, names)
        if () not in seen.held:
            refs.update(references(seen.value))
    for name, wire in snapshot.edges.items():
        key = ResourceKey("Edge", name)
        if key in managed:
            continue
        refs = found.setdefault(key, set())
        if wire.profile is not None:
            refs.add(ResourceKey("Profile", profile_name(wire.profile)))
        seen = read_edge(name, wire, names)
        if () not in seen.held:
            refs.update(references(seen.value))
    by_id = {vco_id(w.record): name for name, w in snapshot.profiles.items()}
    for hub, configuration in _listings(snapshot):
        profile = by_id.get(configuration)
        if profile is not None and ResourceKey("Profile", profile) in managed:
            continue
        listing: Referrer = (
            Configuration(configuration)
            if profile is None
            else ResourceKey("Profile", profile)
        )
        found.setdefault(listing, set()).add(ResourceKey("Edge", hub))
    return {key: frozenset(refs) for key, refs in found.items() if refs}
