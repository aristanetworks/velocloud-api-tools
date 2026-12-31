"""An edge's changes that wait for a VLAN which a held profile change gives up.

Kept VLAN: a profile VLAN whose removal or new name is held, so that the VCO still
    has its VLAN ID and its old name.
Waiting entry: a local VLAN that needs a kept VLAN's ID or name, a port that needs such
    a local VLAN, or what a waiting entry still has or uses in the VCO.
"""

from collections.abc import Iterator, Mapping
from dataclasses import replace
from typing import NamedTuple

from pyvelo.manage.compare import FieldOutcome, ResourceComparison
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model import Edge, Profile, ResourceKey, Wanted
from pyvelo.manage.model.edge import stays_on
from pyvelo.manage.model.edge_overrides import LOCAL_VLANS, PORT_OVERRIDES
from pyvelo.manage.model.profile import vlans_carried
from pyvelo.manage.model.vlan import NameKey, name_key
from pyvelo.manage.read import Seen, held_in
from pyvelo.manage.steps import (
    Hold,
    HoldCause,
    KeptWith,
    WaitedVlan,
    kept_changes,
    written_changes,
)
from pyvelo.manage.units import unit_of


class KeptVlan(NamedTuple):
    """A kept VLAN, and the held field of its profile that keeps it."""

    vlan: WaitedVlan
    field: FieldPath


type _Waiting = dict[FieldPath, KeptVlan]


def _kept_vlans(
    comparison: ResourceComparison, wanted: Wanted, observed: Seen
) -> dict[int, KeptVlan]:
    """Each kept VLAN of the profile of *comparison*, by VLAN ID."""
    key = comparison.key
    after, seen = wanted.get(key), observed.get(key)
    if not isinstance(after, Profile) or seen is None:
        return {}
    if not isinstance(before := seen.value, Profile):
        return {}
    found: dict[int, KeptVlan] = {}
    for change, field in kept_changes(comparison, seen.held):
        match change.path:
            case ("vlans", number, "name") if (vlan_id := int(number)) in before.vlans:
                what = "new name" if vlan_id in after.vlans else "removal"
                was = before.vlans[vlan_id]
                vlan = WaitedVlan(vlan_id, was.name, was.segment, what)
                found[vlan_id] = KeptVlan(vlan, field)
            case _:
                pass
    return found


def kept_vlans_by_profile(
    comparisons: Mapping[ResourceKey, ResourceComparison],
    wanted: Wanted,
    observed: Seen,
) -> dict[str, dict[int, KeptVlan]]:
    """The kept VLANs of each profile that has any, by the profile's name."""
    return {
        key.name: kept
        for key, comparison in comparisons.items()
        if key.kind == "Profile" and (kept := _kept_vlans(comparison, wanted, observed))
    }


def local_vlans_waiting(
    edge: Edge, kept: Mapping[int, KeptVlan], names: Mapping[NameKey, KeptVlan]
) -> Iterator[tuple[int, KeptVlan]]:
    """Each local VLAN of *edge* that needs a VLAN ID in *kept* or a name in *names*."""
    for vlan_id, local in edge.local_vlans.items():
        if (why := kept.get(vlan_id) or names.get(name_key(local))) is not None:
            yield vlan_id, why


def by_name(kept: Mapping[int, KeptVlan]) -> dict[NameKey, KeptVlan]:
    """*kept* by the name that the VCO still has, in its segment."""
    return {name_key(each.vlan): each for each in kept.values()}


def _local(vlan_id: int) -> FieldPath:
    return (*LOCAL_VLANS, str(vlan_id))


def _more(
    edge: Edge, stored: Edge, kept: Mapping[int, KeptVlan], waiting: _Waiting
) -> _Waiting:
    """What waits given that *waiting* does, by its path in the file or the VCO."""
    still = {
        name_key(local): why
        for vlan_id, local in stored.local_vlans.items()
        if (why := waiting.get(_local(vlan_id))) is not None
    }
    found = {
        _local(vlan_id): why
        for vlan_id, why in local_vlans_waiting(edge, kept, still | by_name(kept))
        if edge.local_vlans[vlan_id] != stored.local_vlans.get(vlan_id)
    }
    for port, mode in edge.port_overrides.items():
        for vlan_id in vlans_carried(mode):
            why = waiting.get(_local(vlan_id))
            if why is not None and vlan_id not in stored.local_vlans:
                found[*PORT_OVERRIDES, port] = why
    for port, mode in stored.port_overrides.items():
        if (why := waiting.get((*PORT_OVERRIDES, port))) is not None:
            for vlan_id in vlans_carried(mode):
                if vlan_id in stored.local_vlans.keys() - edge.local_vlans.keys():
                    found[_local(vlan_id)] = why
    return found


def _waiting(edge: Edge, stored: Edge, kept: Mapping[int, KeptVlan]) -> _Waiting:
    waiting: _Waiting = {}
    while (found := _more(edge, stored, kept, waiting)).keys() != waiting.keys():
        waiting = found
    return waiting


def _entry(path: FieldPath) -> FieldPath:
    """The path of what *path* lies in, for a port that of its override."""
    unit = unit_of("Edge", path)
    return path[:2] if unit is None else unit.overridden


def waiting_changes(
    comparisons: Mapping[ResourceKey, ResourceComparison],
    wanted: Wanted,
    observed: Seen,
) -> dict[ResourceKey, list[Hold]]:
    """The changes of each edge that wait for a kept VLAN of its profile, by edge."""
    found: dict[ResourceKey, list[Hold]] = {}
    given_up = kept_vlans_by_profile(comparisons, wanted, observed)
    for key, comparison in comparisons.items():
        edge, seen = wanted.get(key), observed.get(key)
        if not isinstance(edge, Edge) or seen is None:
            continue
        kept = given_up.get(edge.profile)
        if (
            kept is None
            or not isinstance(seen.value, Edge)
            or not stays_on(edge.profile, seen.value, seen.held)
        ):
            continue
        profile = ResourceKey("Profile", edge.profile)
        waiting = _waiting(edge, seen.value, kept)
        reasons = held_in(observed, profile)
        for change in written_changes(comparison, seen.held):
            entry = _entry(change.path)
            if (why := waiting.get(entry)) is None:
                continue
            unsent = replace(
                change, outcome=FieldOutcome.HELD, reason=reasons[why.field]
            )
            kept_with = KeptWith(profile, entry, why.vlan)
            hold = Hold(
                key, unsent, HoldCause.KEPT_WITH_OTHER, why.field, kept_with=kept_with
            )
            found.setdefault(key, []).append(hold)
    return found
