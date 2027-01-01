"""What a write of a profile's device settings does to its edges' VLANs.

effect = the paths of an edge's VLANs that the write changes, and their new values;
entry = an edge's building file with an effect, kept until each VLAN is recorded as
    landed or dropped; its reading is the profile's name, and the profile's VLANs with
    those IDs as the write leaves them (none for a removed one).
own write = the first of two writes of the edge itself. An entry may have one as well,
    of other VLANs; its reading is then what the edge had at each field of it.
"""

from collections.abc import Callable, Collection, Iterable, Mapping
from typing import Final, NamedTuple

from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.checks.edge_reader import is_on
from pyvelo.manage.compare import FieldChange, differences, same_at
from pyvelo.manage.flatten import (
    FieldPath,
    Flat,
    Leaves,
    entry_of,
    flatten,
    overlaps,
    under,
    within,
)
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.model.edge_overrides import (
    LOCAL_VLANS,
    VLAN_MAPS,
    VLAN_OVERRIDES,
)
from pyvelo.manage.model.vlan import (
    VLANS_FIELD,
    dhcp_serves,
    shared_address_at,
    vlan_names_at,
)
from pyvelo.manage.outgrown_take_overs import showing
from pyvelo.manage.read import (
    Observation,
    Seen,
    observed_flat,
    read_edge,
    read_resource,
)
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.state import Building, Sending, taken_at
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
        elif under(now, (own,)) and not dhcp_serves(after.get((*own, "dhcp"))):
            _put(now, own, {("fixed",): []})
    return now


def changes_after(
    edge: Leaves, wanted: Leaves, before: Leaves, after: Leaves
) -> tuple[FieldChange, ...]:
    """What gives an edge the VLANs of *wanted* once its profile changed.

    *edge*, *before* and *after* are as in `edge_after`.
    """
    then = edge_after(edge, before, after)
    return tuple(differences(under(wanted, VLAN_MAPS), under(then, VLAN_MAPS)))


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


def _is_own(path: FieldPath, reading: Leaves) -> bool:
    """Whether *path*, in an entry with *reading*, is of the edge's own write.

    That write changes ports, and VLANs the edge had an address on. An effect changes
    only VLANs, and has its profile's in the reading, which state no such address.
    """
    vlan_id = next((v for at in VLAN_MAPS if (v := entry_of(path, at))), None)
    return vlan_id is None or (*VLANS_FIELD, vlan_id, "address") in reading


def with_own_write(
    edge: Leaves, sending: Sending, earlier: Building | None
) -> Building | None:
    """*earlier* with an own write of *edge* added; None if both change one VLAN."""
    own = {path: edge[path] for path in sending.fields if path in edge}
    if earlier is None or (before := earlier.sending) is None:
        return Building(own, sending)
    if before.fields & sending.fields:
        return None
    if _by_vlan(before.fields).keys() & _by_vlan(sending.fields).keys():
        return None
    return Building(
        {**earlier.reading, **own},
        Sending(before.fields | sending.fields, {**before.leaves, **sending.leaves}),
    )


def _part(effect: Sending, fields: frozenset[FieldPath]) -> Sending:
    return Sending(fields, {p: v for p, v in effect.leaves.items() if p in fields})


class Landing(NamedTuple):
    """An effect sorted by VLAN: what landed, and what cannot be told yet."""

    landed: frozenset[FieldPath]
    unknown: frozenset[FieldPath]


NOTHING_LANDED: Final = Landing(frozenset(), frozenset())


def landing(entry: Building, edge: Observation, seen: Seen) -> Landing:
    """What the reading *edge* shows of the effect and of the own write in *entry*."""
    sending = entry.sending
    if sending is None:
        return NOTHING_LANDED
    edge = showing(edge, edge.outgrown)
    own = frozenset(p for p in sending.fields if _is_own(p, entry.reading))
    ours = _own_landing(_part(sending, own), edge)
    effect = _part(sending, sending.fields - own)
    theirs = _effect_landing(effect, entry.reading, edge, seen)
    return Landing(ours.landed | theirs.landed, ours.unknown | theirs.unknown)


def _own_landing(sent: Sending, edge: Observation) -> Landing:
    """What *edge* shows of its own write: all of it or nothing.

    Part of it is no proof, since a person can make the same change.
    """
    if any(overlaps(path, held) for path in sent.fields for held in edge.held):
        return Landing(frozenset(), sent.fields)
    now = observed_flat(edge).leaves
    landed = all(same_at(path, now, sent.leaves) for path in sent.fields)
    return Landing(sent.fields, frozenset()) if landed else NOTHING_LANDED


def _effect_landing(
    effect: Sending, reading: Leaves, edge: Observation, seen: Seen
) -> Landing:
    """What *edge* shows of an *effect* whose entry has *reading*.

    The proof is the profile that *reading* names: *seen* must show its VLAN as the
    write left it. The edge alone is none, since a person can make the same change to
    it. A VLAN counts whole or not at all: part of one is no valid value to record.
    """
    profile = seen.get(ResourceKey("Profile", str(reading.get(_PROFILE))))
    if profile is None:
        return NOTHING_LANDED
    now, on = observed_flat(edge).leaves, observed_flat(profile).leaves
    landed, unknown = set[FieldPath](), set[FieldPath]()
    for vlan_id, paths in _by_vlan(effect.fields).items():
        at = (*VLANS_FIELD, vlan_id)
        if _is_held(vlan_id, edge.held) or any(overlaps(at, p) for p in profile.held):
            unknown |= paths
            continue
        written = under(reading, (at,))
        if all(
            same_at(p, on, written) for p in written.keys() | under(on, (at,)).keys()
        ) and all(same_at(p, now, effect.leaves) for p in paths):
            landed |= paths
    return Landing(frozenset(landed), frozenset(unknown))


def record_landing(
    store: Store, key: ResourceKey, stored: Flat, entry: Building, found: Landing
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


def _with_earlier(entry: Building | None, earlier: Building | None) -> Building | None:
    """*entry* with the VLANs of *earlier* that it does not have."""
    if entry is None or earlier is None:
        return entry or earlier
    effect, before = entry.sending, earlier.sending
    if effect is None or before is None:
        return entry
    again = [(*at, v) for v in _by_vlan(effect.fields) for at in VLAN_MAPS]
    more = _part(before, frozenset(p for p in before.fields if not within(p, again)))
    read = {p: v for p, v in earlier.reading.items() if not within(p, again)}
    return Building(
        {**read, **entry.reading},
        Sending(effect.fields | more.fields, {**more.leaves, **effect.leaves}),
    )


def effects_of_write(
    profile: ResourceKey,
    value: Profile,
    snapshot: Snapshot,
    recorded: Mapping[ResourceKey, Flat],
    earlier: Callable[[ResourceKey], Building | None],
) -> dict[ResourceKey, EdgeEffect]:
    """What writing *value* does to each *recorded* edge that it changes.

    *snapshot* is what the VCO holds before the write, which also gives the edges that
    are on the profile then. *earlier* gives an edge's entry of an earlier write,
    which goes on in the new one.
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
        effect = effect_on(leaves, recorded[key].leaves, before, after, held=edge.held)
        new = None
        if effect is not None:
            changed = [(*VLANS_FIELD, vlan_id) for vlan_id in _by_vlan(effect.fields)]
            written = under(after, changed)
            new = Building({_PROFILE: profile.name, **written}, effect)
        old = earlier(key)
        if (entry := _with_earlier(new, old)) is not None:
            found[key] = EdgeEffect(entry, old)
    return found
