"""What VCO objects the files do not manage still refer to."""

import re
from collections.abc import Collection, Iterator

from pyvelo.config.bindings.base import Names
from pyvelo.config.bindings.resources_get import profile_name
from pyvelo.config.markers import marker_sites
from pyvelo.config.model import ResourceKey
from pyvelo.config.ownership import Ref
from pyvelo.config.read import Observation, read_edge, read_profile
from pyvelo.config.snapshot import Snapshot, vco_id

_LISTING = re.compile(r"_([0-9]+)(?:_|$)")


def _refs(observation: Observation) -> Iterator[ResourceKey]:
    if () in observation.held:
        return
    for site in marker_sites(observation.value):
        if isinstance(site.marker, Ref) and isinstance(site.value, str):
            yield ResourceKey(site.marker.kind, site.value)


def _listings(snapshot: Snapshot) -> Iterator[tuple[str, int]]:
    for row in snapshot.services:
        name = row.get("name")
        if row.get("type") != "edgeHub" or not isinstance(name, str):
            continue
        hubs = [h for h in snapshot.edges if name.startswith(f"{h}_")]
        for hub in sorted(hubs, key=len, reverse=True)[:1]:
            if match := _LISTING.match(name, len(hub)):
                yield hub, int(match[1])


def foreign_references(
    snapshot: Snapshot, managed: Collection[ResourceKey]
) -> dict[ResourceKey, frozenset[ResourceKey]]:
    """What each VCO object the files do not manage refers to, as far as shown."""
    names = Names.of(snapshot)
    found: dict[ResourceKey, set[ResourceKey]] = {}
    for name, wire in snapshot.profiles.items():
        key = ResourceKey("Profile", name)
        if key not in managed:
            found.setdefault(key, set()).update(_refs(read_profile(wire, names)))
    for name, wire in snapshot.edges.items():
        key = ResourceKey("Edge", name)
        if key in managed:
            continue
        refs = found.setdefault(key, set())
        if wire.profile is not None:
            refs.add(ResourceKey("Profile", profile_name(wire.profile)))
        refs.update(_refs(read_edge(name, wire, names)))
    by_id = {vco_id(w.record): name for name, w in snapshot.profiles.items()}
    for hub, configuration in _listings(snapshot):
        profile = by_id.get(configuration)
        if profile is not None and ResourceKey("Profile", profile) in managed:
            continue
        listing = ResourceKey("Profile", profile or f"configuration {configuration}")
        found.setdefault(listing, set()).add(ResourceKey("Edge", hub))
    return {key: frozenset(refs) for key, refs in found.items() if refs}
