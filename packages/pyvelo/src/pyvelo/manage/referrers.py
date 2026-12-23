"""What VCO objects the files do not manage still refer to."""

import re
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass

from pyvelo.manage.bindings.base import Names
from pyvelo.manage.bindings.helpers import as_object
from pyvelo.manage.markers import references
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.read import read_edge, read_profile
from pyvelo.manage.snapshot import Snapshot, vco_id, vco_name
from pyvelo.core.json import Json


@dataclass(frozen=True)
class Configuration:
    """A VCO configuration the snapshot shows only by its id."""

    id: int

    @property
    def label(self) -> str:
        """The configuration as text names it."""
        return f"configuration {self.id}"


@dataclass(frozen=True)
class UnplacedListing:
    """A hub service whose name does not tell for sure which profile lists the hub."""

    service: str

    @property
    def label(self) -> str:
        """The listing as text names it."""
        return f"a profile listing it through service {self.service!r}"


type Referrer = ResourceKey | Configuration | UnplacedListing
type Foreign = Mapping[Referrer, frozenset[ResourceKey]]

# An edgeHub service is named "<hub name>_<configuration>_<n>_<n>", seen with more
# number pairs; a renamed hub's keeps the old name. data.logicalId names the hub.
_LISTING = re.compile(r"_([0-9]+)_[0-9]+_[0-9]+(?:_[0-9]+_[0-9]+)*")
_RENAMED_LISTING = re.compile(r"_([0-9]+)_[0-9]+_[0-9]+")
_NUMBERS = re.compile(r"(?:_[0-9]+)+$")


def _logical_id(row: Json) -> str | None:
    found = as_object(row).get("logicalId")
    return found if isinstance(found, str) else None


def _configuration(service: str, hubs: Collection[str]) -> int | None:
    named = max((h for h in hubs if service.startswith(f"{h}_")), key=len, default=None)
    if named is not None:
        found = _LISTING.fullmatch(service, len(named))
    else:
        numbers = _NUMBERS.search(service)
        found = None if numbers is None else _RENAMED_LISTING.fullmatch(numbers[0])
    return None if found is None else int(found[1])


def _listings(snapshot: Snapshot) -> Iterator[tuple[str, int | UnplacedListing]]:
    hubs: dict[str, list[str]] = {}
    for name, wire in snapshot.edges.items():
        if (logical := _logical_id(wire.record)) is not None:
            hubs.setdefault(logical, []).append(name)
    for row in snapshot.services:
        name = row.get("name")
        if row.get("type") != "edgeHub" or not isinstance(name, str):
            continue
        logical = _logical_id(row.get("data"))
        found = [] if logical is None else hubs.get(logical, [])
        configuration = _configuration(name, found)
        for hub in found:
            yield hub, UnplacedListing(name) if configuration is None else configuration


def _listing(
    configuration: int | UnplacedListing,
    by_id: Mapping[int, str],
    managed: Collection[ResourceKey],
) -> Referrer | None:
    if isinstance(configuration, UnplacedListing):
        return configuration
    profile = by_id.get(configuration)
    if profile is None:
        return Configuration(configuration)
    key = ResourceKey("Profile", profile)
    return None if key in managed else key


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
        if (listing := _listing(configuration, by_id, managed)) is not None:
            found.setdefault(listing, set()).add(ResourceKey("Edge", hub))
    return {key: frozenset(refs) for key, refs in found.items() if refs}
