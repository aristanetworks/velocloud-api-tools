"""What VCO objects the files do not manage still refer to."""

import re
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass

from pyvelo.config.bindings.base import Names
from pyvelo.config.markers import references
from pyvelo.config.model import ResourceKey
from pyvelo.config.read import read_edge, read_profile
from pyvelo.config.snapshot import Snapshot, vco_id, vco_name
from pyvelo.core.json import Json, is_dict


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

# The VCO names an edgeHub service "<hub edge>_<configuration>_<n>_<n>", sometimes
# with more "_<n>_<n>" pairs, and keeps that name when the hub is renamed.
_AFTER_HUB = re.compile(r"_([0-9]+)(?:_|$)")
_RENAMED_HUB = re.compile(r"_([0-9]+)_[0-9]+_[0-9]+(?:_[0-9]+_[0-9]+)*$")


def _logical_id(row: Mapping[str, Json]) -> str | None:
    found = row.get("logicalId")
    return found if isinstance(found, str) else None


def _configuration(service: str, hubs: Collection[str]) -> int | None:
    named = max((h for h in hubs if service.startswith(f"{h}_")), key=len, default=None)
    if named is not None:
        match = _AFTER_HUB.match(service, len(named))
    else:
        match = _RENAMED_HUB.search(service)
    return None if match is None else int(match[1])


def _listings(snapshot: Snapshot) -> Iterator[tuple[str, int]]:
    hubs: dict[str | None, list[str]] = {}
    for name, wire in snapshot.edges.items():
        hubs.setdefault(_logical_id(wire.record), []).append(name)
    _ = hubs.pop(None, None)
    for row in snapshot.services:
        name, data = row.get("name"), row.get("data")
        if row.get("type") != "edgeHub" or not isinstance(name, str):
            continue
        found = hubs.get(_logical_id(data), []) if is_dict(data) else []
        if found and (configuration := _configuration(name, found)) is not None:
            for hub in found:
                yield hub, configuration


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
            refs.add(ResourceKey("Profile", vco_name(wire.profile.record)))
        seen = read_edge(wire, names)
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
