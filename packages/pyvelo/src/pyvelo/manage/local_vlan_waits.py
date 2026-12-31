"""An edge's changes that wait for a VLAN which a held profile change gives up.

Kept VLAN: a profile VLAN whose removal or new VLAN ID is held, so that the VCO still
    has its name and VLAN ID.
Waiting entry: a local VLAN that needs a kept VLAN's name or ID, a port that needs such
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


def kept_vlans(
    comparison: ResourceComparison, wanted: Wanted, observed: Seen
) -> dict[str, KeptVlan]:
    """Each kept VLAN of the profile of *comparison*, by name."""
    key = comparison.key
    after, seen = wanted.get(key), observed.get(key)
    if not isinstance(after, Profile) or seen is None:
        return {}
    if not isinstance(before := seen.value, Profile):
        return {}
    found: dict[str, KeptVlan] = {}
    for change, field in kept_changes(comparison, seen.held):
        match change.path:
            case ("vlans", name, "vlan_id") if name in before.vlans:
                what = "new VLAN ID" if name in after.vlans else "removal"
                vlan = WaitedVlan(name, before.vlans[name].vlan_id, what)
                found[name] = KeptVlan(vlan, field)
            case _:
                pass
    return found


def local_vlans_waiting(
    edge: Edge, kept: Mapping[str, KeptVlan], taken: Mapping[int, KeptVlan]
) -> Iterator[tuple[str, KeptVlan]]:
    """Each local VLAN of *edge* that needs a name in *kept* or a VLAN ID in *taken*."""
    for name, local in edge.local_vlans.items():
        if (why := kept.get(name) or taken.get(local.vlan_id)) is not None:
            yield name, why


def by_vlan_id(kept: Mapping[str, KeptVlan]) -> dict[int, KeptVlan]:
    """*kept* by VLAN ID."""
    return {each.vlan.vlan_id: each for each in kept.values()}


def _more(
    edge: Edge, stored: Edge, kept: Mapping[str, KeptVlan], waiting: _Waiting
) -> _Waiting:
    """What waits given that *waiting* does, by its path in the file or the VCO."""
    still = {
        local.vlan_id: waiting[*LOCAL_VLANS, name]
        for name, local in stored.local_vlans.items()
        if (*LOCAL_VLANS, name) in waiting
    }
    found = {
        (*LOCAL_VLANS, name): why
        for name, why in local_vlans_waiting(edge, kept, still | by_vlan_id(kept))
        if edge.local_vlans[name] != stored.local_vlans.get(name)
    }
    for port, mode in edge.port_overrides.items():
        for name in vlans_carried(mode):
            why = waiting.get((*LOCAL_VLANS, name))
            if why is not None and name not in stored.local_vlans:
                found[*PORT_OVERRIDES, port] = why
    for port, mode in stored.port_overrides.items():
        if (why := waiting.get((*PORT_OVERRIDES, port))) is not None:
            for name in vlans_carried(mode):
                if name in stored.local_vlans.keys() - edge.local_vlans.keys():
                    found[*LOCAL_VLANS, name] = why
    return found


def _waiting(edge: Edge, stored: Edge, kept: Mapping[str, KeptVlan]) -> _Waiting:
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
    given_up = {
        key.name: kept
        for key, comparison in comparisons.items()
        if key.kind == "Profile" and (kept := kept_vlans(comparison, wanted, observed))
    }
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
