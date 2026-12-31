"""What a write of a profile's device settings does to its edges' VLANs.

effect = the paths of an edge's VLANs that the write changes, and their new values;
entry = an edge's building file with an effect, kept until each VLAN is settled:
    recorded as landed, or dropped.
"""

from collections.abc import Callable, Collection, Iterable, Mapping
from typing import Final, NamedTuple

from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.checks.edge_reader import is_on
from pyvelo.manage.compare import same_at
from pyvelo.manage.flatten import (
    FieldPath,
    Flat,
    Leaves,
    entry_of,
    flatten,
    overlaps,
    under,
)
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.model.edge_overrides import (
    LOCAL_VLANS,
    VLAN_MAPS,
    VLAN_OVERRIDES,
)
from pyvelo.manage.model.vlan import (
    VLANS_FIELD,
    serves_dhcp_at,
    shared_address_at,
    vlan_names_at,
)
from pyvelo.manage.read import (
    Observation,
    Seen,
    observed_flat,
    read_edge,
    read_resource,
)
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.state import Building, Sending, State, taken_at
from pyvelo.manage.state_store import Store

_PROFILE: Final[FieldPath] = ("profile",)


def _taken_out(leaves: dict[FieldPath, Json], at: FieldPath) -> Leaves:
    """The leaves under *at*, by their path from there, removed from *leaves*."""
    found = under(leaves, (at,))
    for path in found:
        del leaves[path]
    return {path[len(at) :]: value for path, value in found.items()}


def _put(leaves: dict[FieldPath, Json], at: FieldPath, values: Leaves) -> None:
    leaves.update({(*at, *path): value for path, value in values.items()})


def edge_after(edge: Leaves, before: Leaves, after: Leaves) -> dict[FieldPath, Json]:
    """An edge's settings once the VCO has changed its profile from *before* to *after*.

    *edge* holds them as read before the write. Of what the edge has, the VCO changes
    only its VLANs, which it pairs with the profile's by VLAN ID.
    """
    now = dict(edge)
    had, has = (vlan_names_at(VLANS_FIELD, leaves) for leaves in (before, after))
    for vlan_id in had.keys() | has.keys():
        entry = str(vlan_id)
        own, taken = (*VLANS_FIELD, entry), (*VLAN_OVERRIDES, entry)
        local = (*LOCAL_VLANS, entry)
        if vlan_id not in has:
            _ = _taken_out(now, own)
            if whole := _taken_out(now, taken):
                _put(now, local, {**whole, ("name",): had[vlan_id].name})
        elif vlan_id not in had:
            whole = _taken_out(now, local)
            _put(now, taken, {p: v for p, v in whole.items() if p != ("name",)})
        elif shared_address_at(own, after) is not None:
            _ = _taken_out(now, own)
        elif address := shared_address_at(own, before):
            if not under(now, (taken,)):
                _put(now, own, {("address",): address, ("fixed",): []})
        elif under(now, (own,)) and not serves_dhcp_at(own, after):
            _put(now, own, {("fixed",): []})
    return now


def _by_vlan(paths: Iterable[FieldPath]) -> dict[str, set[FieldPath]]:
    """Those of *paths* that lie in a VLAN of an edge, by VLAN ID."""
    found: dict[str, set[FieldPath]] = {}
    for path in paths:
        for at in VLAN_MAPS:
            if (vlan_id := entry_of(path, at)) is not None:
                found.setdefault(vlan_id, set()).add(path)
    return found


def _is_held(vlan_id: str, held: Collection[FieldPath]) -> bool:
    """Whether any of what an edge may have for the VLAN could not be read."""
    return any(overlaps((*at, vlan_id), path) for at in VLAN_MAPS for path in held)


def effect_on(
    edge: Leaves,
    recorded: Leaves,
    before: Leaves,
    after: Leaves,
    *,
    held: Collection[FieldPath] = (),
) -> Sending | None:
    """What changing its profile from *before* to *after* does to an edge's VLANs.

    *edge* is its reading before the write, without the *held* paths, and *recorded*
    its last applied values. Left out is each VLAN with a held path or with a recorded
    value that changed outside, and each value that comes from one not recorded.
    """
    then, ours = (edge_after(leaves, before, after) for leaves in (edge, recorded))
    outside = _by_vlan(p for p in recorded if not same_at(p, edge, recorded))
    fields = frozenset(
        path
        for vlan_id, paths in _by_vlan(edge.keys() | then.keys()).items()
        if vlan_id not in outside and not _is_held(vlan_id, held)
        for path in paths
        if not same_at(path, edge, then)
        and same_at(path, edge, recorded)
        and same_at(path, then, ours)
    )
    if not fields:
        return None
    return Sending(fields, {p: then[p] for p in fields if p in then})


def _part(effect: Sending, fields: frozenset[FieldPath]) -> Sending:
    return Sending(fields, {p: v for p, v in effect.leaves.items() if p in fields})


class Settled(NamedTuple):
    """An effect sorted by VLAN: what the edge shows, and what cannot be told yet."""

    landed: frozenset[FieldPath]
    unknown: frozenset[FieldPath]


type Proof = Callable[[str], bool | None]
"""Whether the profile's VLAN with an ID was written; None when that is unknown."""


def settled(
    effect: Sending, edge: Observation, written: Proof = lambda _: True
) -> Settled:
    """What the reading *edge* shows of *effect* in the VLANs that were *written*.

    A VLAN counts whole or not at all: part of one is no valid value to record.
    """
    now = observed_flat(edge).leaves
    landed, unknown = set[FieldPath](), set[FieldPath]()
    for vlan_id, paths in _by_vlan(effect.fields).items():
        proof = written(vlan_id)
        if proof is None or _is_held(vlan_id, edge.held):
            unknown |= paths
        elif proof and all(same_at(p, now, effect.leaves) for p in paths):
            landed |= paths
    return Settled(frozenset(landed), frozenset(unknown))


def settled_since(
    entry: Building, effect: Sending, seen: Seen, state: State, edge: Observation
) -> Settled:
    """What landed of *effect*, which a run before this one stored in *entry*.

    The proof is the profile that *entry* names: its VLAN is no longer as *state* has
    it. The edge alone is none, since a person can make the same change to it.
    """
    on = ResourceKey("Profile", str(entry.reading.get(_PROFILE)))
    profile, recorded = seen.get(on), state.previous.get(on)
    if profile is None or recorded is None:
        return Settled(frozenset(), frozenset())
    now = observed_flat(profile).leaves

    def written(vlan_id: str) -> bool | None:
        at = (*VLANS_FIELD, vlan_id)
        if any(overlaps(at, path) for path in profile.held):
            return None
        paths = under(now, (at,)).keys() | under(recorded.leaves, (at,)).keys()
        return any(not same_at(path, now, recorded.leaves) for path in paths)

    return settled(effect, edge, written)


def settle(
    store: Store, key: ResourceKey, stored: Flat, entry: Building, found: Settled
) -> Flat:
    """Record what landed of *entry*, and keep of it only what is unknown."""
    effect = entry.sending
    rest = None
    if effect is not None and found.unknown:
        rest = Building(entry.reading, _part(effect, found.unknown))
    if effect is not None and found.landed:
        flat = taken_at(stored, effect.leaves, found.landed)
        store.record(key, flat, rest=rest)
        return flat
    if rest is None:
        store.drop_building(key)
    else:
        store.write_building(key, rest)
    return stored


class EdgeEffect(NamedTuple):
    """What a profile's write does to one edge, as the store gets it."""

    entry: Building
    earlier: Building | None
    """The edge's entry before it, of an earlier write that is not settled yet."""


def _with_earlier(effect: Sending | None, earlier: Building | None) -> Sending | None:
    """*effect* with the VLANs of *earlier* that it does not have."""
    if earlier is None or (before := earlier.sending) is None:
        return effect
    if effect is None:
        return before
    has = _by_vlan(effect.fields)
    kept = [
        p for v, paths in _by_vlan(before.fields).items() if v not in has for p in paths
    ]
    more = _part(before, frozenset(kept))
    return Sending(effect.fields | more.fields, {**more.leaves, **effect.leaves})


def effects_of_write(
    profile: ResourceKey,
    value: Profile,
    snapshot: Snapshot,
    recorded: Mapping[ResourceKey, Flat],
    earlier: Callable[[ResourceKey], Building | None],
) -> dict[ResourceKey, EdgeEffect]:
    """What writing *value* does to each *recorded* edge that it changes.

    *snapshot* is what the VCO holds before the write, which also gives the edges that
    are on the profile then. *earlier* gives an edge's entry of an earlier write: its
    VLANs are settled with this one.
    """
    names = Names.of(snapshot)
    read = read_resource(snapshot, profile, names)
    if read is None or any(overlaps(VLANS_FIELD, path) for path in read.held):
        return {}
    before, after = (
        under(leaves, (VLANS_FIELD,))
        for leaves in (observed_flat(read).leaves, flatten(value).leaves)
    )
    if before == after:
        return {}
    found: dict[ResourceKey, EdgeEffect] = {}
    for name, wire in snapshot.edges.items():
        key = ResourceKey("Edge", name)
        if key not in recorded or not is_on(wire, snapshot, profile):
            continue
        edge = read_edge(wire, names)
        leaves = observed_flat(edge).leaves
        old = earlier(key)
        effect = _with_earlier(
            effect_on(leaves, recorded[key].leaves, before, after, held=edge.held), old
        )
        if effect is not None:
            reading = {**leaves, _PROFILE: profile.name}
            found[key] = EdgeEffect(Building(reading, effect), old)
    return found
