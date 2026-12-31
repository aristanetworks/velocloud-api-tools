"""The abstract state the offline check steps through.

State: which resources exist and, per resource and binding field, the value the
field holds: observed, desired, both (applied while some of its leaves stayed held
or drifted: the references of both values are checked, and a map has the entries that
were written and those left in place), empty (created and not yet written) or held
(unknown); and per resource the `KeysOf` keys a cascade dropped.
"""

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Final, Literal

from pydantic import BaseModel

from pyvelo.manage.compare import FieldChange
from pyvelo.manage.flatten import FieldPath, entry_of, overlaps, path_order
from pyvelo.manage.markers import MarkerSite, map_keys, marker_sites
from pyvelo.manage.model import Resource, ResourceKey
from pyvelo.manage.ownership import KeysOf
from pyvelo.manage.steps import binding_field

type FieldState = Literal["observed", "desired", "both", "empty", "held"]
type Side = Literal["desired", "observed"]
type _Sites = Mapping[FieldPath, tuple[MarkerSite, ...]]

_SIDES: Final[Mapping[Side, frozenset[FieldState]]] = {
    "desired": frozenset({"both", "desired"}),
    "observed": frozenset({"both", "observed"}),
}


def _grouped(value: BaseModel | None) -> _Sites:
    found: dict[FieldPath, list[MarkerSite]] = {}
    for site in marker_sites(value) if value is not None else ():
        found.setdefault(binding_field(site.path), []).append(site)
    return {f: tuple(sites) for f, sites in found.items()}


@dataclass
class State:
    """The abstract state after the steps so far."""

    desired: Mapping[ResourceKey, Resource]
    observed: Mapping[ResourceKey, Resource]
    held: dict[ResourceKey, tuple[FieldPath, ...]]
    exists: set[ResourceKey]
    base: dict[ResourceKey, FieldState]
    fields: dict[ResourceKey, dict[FieldPath, FieldState]] = field(init=False)
    dropped: dict[tuple[ResourceKey, FieldPath], frozenset[str]] = field(init=False)
    written: dict[ResourceKey, list[FieldChange]] = field(init=False)
    waiting: dict[tuple[ResourceKey, FieldPath], list[FieldPath]] = field(init=False)
    """The changes of a field in state both that no write has made yet."""
    grouped: Mapping[tuple[ResourceKey, Side], _Sites] = field(init=False)
    referrers: Mapping[ResourceKey, frozenset[ResourceKey]] = field(init=False)

    def __post_init__(self) -> None:
        """Start with nothing applied; index each desired and observed value's sites."""
        self.fields, self.dropped, self.written, self.waiting = {}, {}, {}, {}
        self.grouped = {
            (k, side): _grouped(v)
            for side in _SIDES
            for k, v in self._values(side).items()
        }
        self.referrers = _referrers(self.grouped.items())

    def _values(self, side: Side) -> Mapping[ResourceKey, Resource]:
        return self.desired if side == "desired" else self.observed

    def touched(self, key: ResourceKey) -> set[ResourceKey]:
        """*key* and every resource whose desired or observed value refers to it."""
        return {key, *self.referrers.get(key, ())}

    def field_state(self, key: ResourceKey, at: FieldPath) -> FieldState:
        """The state of binding field *at* of *key*."""
        if at in self.fields.get(key, {}):
            return self.fields[key][at]
        held = self.held.get(key, ())
        if any(overlaps(at, p) for p in held):
            return "held"
        return self.base.get(key, "empty")

    def _sites(self, key: ResourceKey, side: Side) -> _Sites:
        return self.grouped.get((key, side), {})

    def sites(self, key: ResourceKey, at: FieldPath) -> Iterator[MarkerSite]:
        """The marker sites of binding field *at* of *key* as the state holds it."""
        held_as = self.field_state(key, at)
        for side, counted in _SIDES.items():
            if held_as in counted:
                yield from self._sites(key, side).get(at, ())

    def binding_fields(self, key: ResourceKey) -> list[FieldPath]:
        """Every binding field of *key* with a marker site in desired or observed."""
        return sorted(
            {f for side in _SIDES for f in self._sites(key, side)}, key=path_order
        )

    def map_keys(self, key: ResourceKey, path: FieldPath) -> frozenset[str] | None:
        """The keys of the map at *path* of *key*; None when held.

        In a field in state both, an entry that a write changed is as desired, and any
        other entry as observed. A new entry counts once no change of it waits.
        """
        at = binding_field(path)
        held_as = self.field_state(key, at)
        if held_as == "held":
            return None
        desired, observed = (
            frozenset(map_keys(self._values(side).get(key), path))
            if held_as in counted
            else frozenset[str]()
            for side, counted in _SIDES.items()
        )
        if held_as != "both":
            return desired | observed
        changed = {entry_of(c.path, path) for c in self.written.get(key, ())}
        waiting = {entry_of(p, path) for p in self.waiting.get((key, at), ())}
        unfinished = waiting - observed
        return ((desired - unfinished) & changed) | (observed - changed)

    def via(self, key: ResourceKey, marker: KeysOf) -> Iterator[ResourceKey]:
        """The resources the `Ref` field *marker.via* of *key* names."""
        for site in self.sites(key, (marker.via,)):
            if (target := site.referenced) is not None:
                yield target

    def create(self, key: ResourceKey, base: FieldState) -> None:
        """*key* exists with every field in state *base*."""
        self.remove(key)
        self.exists.add(key)
        self.base[key] = base

    def remove(self, key: ResourceKey) -> None:
        """Remove *key* and its state."""
        self.exists.discard(key)
        self.fields.pop(key, None)
        self.held.pop(key, None)
        self.written.pop(key, None)
        self.dropped = {d: k for d, k in self.dropped.items() if d[0] != key}
        self.waiting = {w: p for w, p in self.waiting.items() if w[0] != key}

    def set(self, key: ResourceKey, at: FieldPath, state: FieldState) -> None:
        """Binding field *at* of *key* holds *state*."""
        self.fields.setdefault(key, {})[at] = state
        if state == "desired":
            self.dropped.pop((key, at), None)

    def covered(self, key: ResourceKey, change: FieldChange) -> bool:
        """Whether a cascade already removed what *change* removes."""
        at = binding_field(change.path)
        dropped = self.dropped.get((key, at), frozenset())
        return change.path[len(at) : len(at) + 1] in {(k,) for k in dropped}


def _referrers(
    grouped: Iterable[tuple[tuple[ResourceKey, Side], _Sites]],
) -> dict[ResourceKey, frozenset[ResourceKey]]:
    found: dict[ResourceKey, set[ResourceKey]] = {}
    for (key, _), sites in grouped:
        for site in (s for group in sites.values() for s in group):
            if (target := site.referenced) is not None:
                found.setdefault(target, set()).add(key)
    return {target: frozenset(keys) for target, keys in found.items()}
