"""The profile writes that go before an edge's, and what the edge's then starts from.

Freed VLAN: a profile VLAN that a write removes; its VLAN ID and name are free after it.
VLAN at odds: one that an edge has as no file can state it: a take-over of a VLAN that
    the profile lacks or shares, or a local VLAN with the ID of a profile's.
VLAN given up: one at odds after the profile's write, that the edge's own write after it
    settles. A stopped run may have put it at odds.
"""

from collections.abc import Iterable, Mapping
from dataclasses import replace
from typing import NamedTuple, Self

from pyvelo.manage.compare import Action
from pyvelo.manage.flatten import FieldPath, Leaves, entry_of, overlaps, under, within
from pyvelo.manage.model import Edge, Profile, Resource, ResourceKey, Wanted
from pyvelo.manage.model.edge_overrides import (
    LOCAL_VLANS,
    VLAN_MAPS,
    VLAN_OVERRIDES,
    PortOverride,
)
from pyvelo.manage.model.profile import Disabled, vlans_carried
from pyvelo.manage.model.vlan import (
    VLANS_FIELD,
    NamedVlan,
    same_vlan,
    shared_address_at,
    vlan_names_at,
    vlans_lost,
)
from pyvelo.manage.profile_effects import changes_after
from pyvelo.manage.read import Seen, is_read_on, observed_flat
from pyvelo.manage.safety import ScheduleInputs, removed_keys
from pyvelo.manage.schedule_cascade import Found, profile_write, seen_value, users_of
from pyvelo.manage.state import with_changes
from pyvelo.manage.steps import ResourceSteps, Write
from pyvelo.manage.validate_networks import reuses_a_network

type _Freed = Mapping[int, NamedVlan]


def _freed(write: Write, inputs: ScheduleInputs, observed: Seen) -> _Freed:
    """The VLANs that *write* removes from a profile, by VLAN ID."""
    stored = seen_value(observed, write.resource)
    if not isinstance(stored, Profile):
        return {}
    gone = removed_keys(write, VLANS_FIELD, inputs.comparisons.get(write.resource))
    return {n: vlan for n, vlan in stored.vlans.items() if str(n) in gone}


def _takes_one(
    freed: _Freed,
    profile: str,
    edges: Iterable[ResourceKey],
    inputs: ScheduleInputs,
    observed: Seen,
) -> bool:
    """Whether one of *edges* has the VLAN ID, name or network of one *freed*."""
    before = seen_value(observed, ResourceKey("Profile", profile))
    for key in edges:
        edge, stored = inputs.wanted.get(key), seen_value(observed, key)
        if not isinstance(edge, Edge) or edge.profile != profile:
            continue
        had = stored.local_vlans if isinstance(stored, Edge) else {}
        local = {**had, **edge.local_vlans}
        if any(same_vlan(n, vlan, freed) is not None for n, vlan in local.items()):
            return True
        if (
            isinstance(stored, Edge)
            and isinstance(before, Profile)
            and reuses_a_network(edge, stored, before, freed)
        ):
            return True
    return False


def _may_carry(port: PortOverride, freed: _Freed) -> bool:
    """Whether *port* has one of *freed*; a disabled port does not show its VLANs."""
    return isinstance(port, Disabled) or any(n in freed for n in vlans_carried(port))


def _carries_one(edge: Edge, freed: _Freed) -> bool:
    """Whether a port of *edge* may have one of *freed* it does not take over.

    The VCO refuses to remove such a VLAN from the edge's profile.
    """
    left = {n: vlan for n, vlan in freed.items() if n not in edge.vlan_overrides}
    return bool(left) and any(
        _may_carry(port, left) for port in edge.port_overrides.values()
    )


def _at_odds(edge: Leaves, profile: Leaves) -> dict[int, FieldPath]:
    """Where *edge* has each VLAN that is at odds with those of *profile*."""
    has = vlan_names_at(VLANS_FIELD, profile)
    found: dict[int, FieldPath] = {}
    for path in edge:
        if (entry := entry_of(path, VLAN_OVERRIDES)) is not None:
            shared = shared_address_at((*VLANS_FIELD, entry), profile) is not None
            if int(entry) not in has or shared:
                found[int(entry)] = (*VLAN_OVERRIDES, entry)
        elif (entry := entry_of(path, LOCAL_VLANS)) is not None and int(entry) in has:
            found[int(entry)] = (*LOCAL_VLANS, entry)
    return found


class _Around(NamedTuple):
    """The settings of a resource before and after its write."""

    before: Leaves
    after: Leaves

    @classmethod
    def of(cls, write: Write, observed: Seen, *, keeps: Write | None = None) -> Self:
        """Around *write*, which *keeps* goes before if it is the second of two."""
        stored = observed_flat(observed.get(write.resource))
        earlier = () if keeps is None else keeps.changes
        return cls(
            with_changes(stored, earlier).leaves,
            with_changes(stored, write.changes).leaves,
        )

    def without(self, gone: Iterable[int]) -> Self:
        """These settings of an edge, less the VLANs *gone* from its profile after."""
        at = [(*VLANS_FIELD, str(vlan_id)) for vlan_id in gone]
        after = {p: v for p, v in self.after.items() if not within(p, at)}
        return self._replace(after=after)


class _GivenUp(NamedTuple):
    write: Write
    """The edge's own write."""
    vlans: frozenset[int]
    edge: _Around
    profile: _Around


def _given_up(
    key: ResourceKey, found: Found, wanted: Wanted, observed: Seen
) -> _GivenUp | None:
    """The VLANs given up by edge *key*, if its profile's write goes first.

    An edge that is moving, or whose profile cannot be read, gives up none.
    """
    edge, seen = wanted.get(key), observed.get(key)
    steps = found.get(key, ResourceSteps())
    if not isinstance(edge, Edge) or seen is None:
        return None
    keeps = steps.keeping_write
    if not is_read_on(seen, edge.profile) or (steps.first and keeps is None):
        return None
    write, before = steps.settings_write, profile_write(edge, found)
    if write is None or before is None:
        return None
    profile = _Around.of(before, observed)
    own = _Around.of(write, observed, keeps=keeps).without(vlans_lost(*profile))
    odd = _at_odds(own.before, profile.after)
    vlans = frozenset(
        vlan_id
        for vlan_id, at in odd.items()
        if not under(own.after, (at,))
        and not any(
            overlaps((*map_path, str(vlan_id)), path)
            for map_path in VLAN_MAPS
            for path in seen.held
        )
    )
    return _GivenUp(write, vlans, own, profile) if vlans else None


def vlans_given_up(
    key: ResourceKey, found: Found, wanted: Wanted, observed: Seen
) -> frozenset[int]:
    """The VLANs given up by edge *key*, when the steps in *found* are in that order."""
    given_up = _given_up(key, found, wanted, observed)
    if given_up is None or not _goes_first(wanted[key], found):
        return frozenset()
    return given_up.vlans


def _goes_first(edge: Resource, found: Found) -> bool:
    """Whether the write of *edge*'s profile goes before those of its edges."""
    if not isinstance(edge, Edge):
        return False
    return (write := profile_write(edge, found)) is not None and write.phase == "build"


def after_their_profile(found: Found, wanted: Wanted, observed: Seen) -> Found:
    """*found* with each edge that gives VLANs up written from what its profile leaves.

    Its write then also removes what the profile's write makes of them on the edge.
    """
    moved: Found = {}
    for key, steps in found.items():
        given_up = _given_up(key, found, wanted, observed)
        if given_up is None or not _goes_first(wanted[key], found):
            continue
        write, vlans, own, profile = given_up
        changed = {change.path for change in write.changes}
        entries = [(*at, str(n)) for at in VLAN_MAPS for n in vlans]
        more = tuple(
            change
            for change in changes_after(own.before, own.after, *profile)
            if change.path not in changed and within(change.path, entries)
        )
        whole = replace(write, changes=(*write.changes, *more))
        moved[key] = replace(
            steps,
            build=tuple(whole if step is write else step for step in steps.build),
            remove=tuple(whole if step is write else step for step in steps.remove),
        )
    return found | moved


def _gives_one_up(
    profile: str, key: ResourceKey, found: Found, inputs: ScheduleInputs, observed: Seen
) -> bool:
    edge = inputs.wanted.get(key)
    return (
        isinstance(edge, Edge)
        and edge.profile == profile
        and _given_up(key, found, inputs.wanted, observed) is not None
    )


def in_build_phase(steps: ResourceSteps) -> ResourceSteps:
    """A profile's *steps* with its removals of settings before its edges' writes."""
    write = steps.settings_write
    if write is None or write.phase == "build":
        return steps
    return replace(
        steps,
        build=(*steps.build, replace(write, phase="build")),
        remove=tuple(step for step in steps.remove if step is not write),
    )


def freed_first(found: Found, inputs: ScheduleInputs, observed: Seen) -> Found:
    """*found* with each removal of a VLAN before the edge writes that need it gone."""
    moved: Found = {}
    for key, steps in found.items():
        write = steps.settings_write
        if write is None or write.phase == "build":
            continue
        freed = _freed(write, inputs, observed)
        if not _takes_one(freed, key.name, found, inputs, observed) and not any(
            _gives_one_up(key.name, edge, found, inputs, observed) for edge in found
        ):
            continue
        moved[key] = in_build_phase(steps)
    return found | moved


def deleted_first(found: Found, inputs: ScheduleInputs, observed: Seen) -> Found:
    """*found* with each deletion of an edge that a profile's write needs gone.

    The edge's port may carry a VLAN that a write in the build phase removes.
    An edge that another resource refers to stays last, as that must change first.
    """
    moved: Found = {}
    for key, comparison in inputs.comparisons.items():
        edge = seen_value(observed, key)
        if comparison.action is not Action.REMOVE or not isinstance(edge, Edge):
            continue
        write = profile_write(edge, found)
        if write is None or write.phase != "build" or key not in found:
            continue
        freed = _freed(write, inputs, observed)
        if _carries_one(edge, freed) and not users_of(key, observed):
            steps = found[key]
            moved[key] = replace(steps, first=steps.remove, remove=())
    return found | moved
