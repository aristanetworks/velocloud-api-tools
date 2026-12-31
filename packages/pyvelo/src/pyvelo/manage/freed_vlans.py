"""The profile writes that go before an edge's, as the edge takes a VLAN they remove.

Freed VLAN: a profile VLAN that a write removes; its VLAN ID and name are free after it.
"""

from collections.abc import Iterable, Mapping
from dataclasses import replace

from pyvelo.manage.compare import Action
from pyvelo.manage.model import Edge, Profile, ResourceKey
from pyvelo.manage.model.edge_overrides import PortOverride
from pyvelo.manage.model.profile import Disabled, vlans_carried
from pyvelo.manage.model.vlan import VLANS_FIELD, NamedVlan, same_vlan
from pyvelo.manage.read import Seen
from pyvelo.manage.safety import ScheduleInputs, removed_keys
from pyvelo.manage.schedule_cascade import Found, seen_value
from pyvelo.manage.steps import Write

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
    """Whether a local VLAN of one of *edges* has the VLAN ID or name of one *freed*."""
    for key in edges:
        edge, stored = inputs.wanted.get(key), seen_value(observed, key)
        if not isinstance(edge, Edge) or edge.profile != profile:
            continue
        had = stored.local_vlans if isinstance(stored, Edge) else {}
        local = {**had, **edge.local_vlans}
        if any(same_vlan(n, vlan, freed) is not None for n, vlan in local.items()):
            return True
    return False


def _may_carry(port: PortOverride, freed: _Freed) -> bool:
    """Whether *port* has one of *freed*; a disabled port does not show its VLANs."""
    return isinstance(port, Disabled) or any(n in freed for n in vlans_carried(port))


def _carried_until_deleted(
    freed: _Freed, profile: str, inputs: ScheduleInputs, observed: Seen
) -> bool:
    """Whether an own port of an edge that the run deletes may carry one of *freed*."""
    return any(
        _may_carry(port, freed)
        for key, comparison in inputs.comparisons.items()
        if comparison.action is Action.REMOVE
        and isinstance(edge := seen_value(observed, key), Edge)
        and edge.profile == profile
        for port in edge.port_overrides.values()
    )


def freed_first(found: Found, inputs: ScheduleInputs, observed: Seen) -> Found:
    """*found* with each removal of a VLAN that an edge's write needs gone before it.

    The VCO refuses the removal while an edge's own port carries the VLAN, so it stays
    after the deletion of an edge with such a port.
    """
    moved: Found = {}
    for key, steps in found.items():
        write = steps.settings_write
        if write is None or write.phase == "build":
            continue
        freed = _freed(write, inputs, observed)
        if not _takes_one(freed, key.name, found, inputs, observed):
            continue
        if _carried_until_deleted(freed, key.name, inputs, observed):
            continue
        moved[key] = replace(
            steps,
            build=(*steps.build, replace(write, phase="build")),
            remove=tuple(step for step in steps.remove if step is not write),
        )
    return found | moved
