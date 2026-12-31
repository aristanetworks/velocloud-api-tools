"""The edge writes that go before their profile's to keep a port on its VLAN."""

from dataclasses import replace

from pyvelo.core.json import ABSENT
from pyvelo.manage.flatten import entry_of
from pyvelo.manage.markers import references
from pyvelo.manage.model import Edge, Profile, ResourceKey, Wanted
from pyvelo.manage.model.edge_overrides import (
    OWN_PORTS,
    PORTS_TAKEN_OVER,
    VLAN_MAPS,
    VLAN_OVERRIDES,
)
from pyvelo.manage.model.profile import Disabled, vlans_carried
from pyvelo.manage.model.vlan import VLANS_FIELD, PerEdge, same_vlan
from pyvelo.manage.operations import is_rename
from pyvelo.manage.port_vlans import visits
from pyvelo.manage.read import Seen
from pyvelo.manage.schedule_cascade import Found, profile_write, seen_value
from pyvelo.manage.steps import Call, ResourceSteps, Write


def _renames(steps: ResourceSteps) -> bool:
    return any(isinstance(s, Call) and is_rename(s.operation) for s in steps.build)


def _fits(edge: Edge, write: Write, profile: Profile, observed: Seen) -> bool:
    """Whether the VCO can take *write*, which makes *edge*, while it has *profile*."""
    entries = (entry_of(change.path, VLAN_OVERRIDES) for change in write.changes)
    taken_over = {int(entry) for entry in entries if entry is not None}
    per_edge = {
        n for n, v in profile.vlans.items() if isinstance(v.addressing, PerEdge)
    }
    carried = {n for port in edge.port_overrides.values() for n in vlans_carried(port)}
    return (
        references(edge) <= observed.keys()
        and taken_over <= profile.vlans.keys()
        and taken_over & edge.vlan_overrides.keys() <= per_edge
        and carried <= profile.vlans.keys() | edge.local_vlans.keys()
        and all(
            same_vlan(n, vlan, profile.vlans) is None
            for n, vlan in edge.local_vlans.items()
        )
    )


def _ports_changed(write: Write, family: str) -> set[str]:
    at = ("models", family, "interfaces")
    entries = (entry_of(change.path, at) for change in write.changes)
    return {port for port in entries if port is not None}


def _only_ports_and_vlans(edge: Edge, write: Write, before: Write) -> bool:
    """Whether *write* has nothing that may need what *before* gives the profile."""
    taken_over = edge.port_overrides.keys() | edge.lag_of.keys()
    own = _ports_changed(before, edge.model) - taken_over
    return all(
        any(
            entry_of(change.path, at) is not None
            for at in (*PORTS_TAKEN_OVER, *VLAN_MAPS)
        )
        or entry_of(change.path, OWN_PORTS) not in {None, *own}
        for change in write.changes
    )


def _hides_a_removed_vlan(edge: Edge, profile: Profile, before: Write) -> bool:
    """Whether a port that *edge* disables would keep a VLAN that *before* removes.

    The VCO copies the VLANs of the profile's port to the disabled one.
    """
    ports = (
        profile.models[edge.model].interfaces if edge.model in profile.models else {}
    )
    copied = {
        n
        for port, own in edge.port_overrides.items()
        if isinstance(own, Disabled) and port in ports
        for n in vlans_carried(ports[port])
    }
    removed = (
        entry_of(change.path, VLANS_FIELD)
        for change in before.changes
        if change.desired is ABSENT
    )
    return any(entry is not None and int(entry) in copied for entry in removed)


def _only_removes_vlans(write: Write) -> bool:
    """Whether *write* adds and changes no VLAN.

    After such a change the run sends an edge's own rows of the VLAN once more.
    """
    return all(
        change.desired is ABSENT
        for change in write.changes
        if entry_of(change.path, VLANS_FIELD) is not None
    )


def edges_first(found: Found, wanted: Wanted, observed: Seen) -> Found:
    """*found* with each edge written first that keeps a port on its VLAN that way."""
    moved: Found = {}
    for key, steps in found.items():
        edge, stored = wanted.get(key), seen_value(observed, key)
        write = steps.settings_write
        if write is None or not isinstance(edge, Edge) or not isinstance(stored, Edge):
            continue
        on = ResourceKey("Profile", edge.profile)
        profile, before = seen_value(observed, on), profile_write(edge, found)
        if before is None or not isinstance(profile, Profile):
            continue
        if _renames(steps) or _renames(found[on]):
            continue
        if (
            visits(key, edge, (before, write), observed)
            and not visits(key, edge, (write, before), observed)
            and _only_removes_vlans(before)
            and _only_ports_and_vlans(edge, write, before)
            and not _hides_a_removed_vlan(edge, profile, before)
            and _fits(edge, write, profile, observed)
        ):
            moved[key] = replace(
                steps,
                first=(write,),
                build=tuple(step for step in steps.build if step is not write),
                remove=tuple(step for step in steps.remove if step is not write),
            )
    return found | moved
