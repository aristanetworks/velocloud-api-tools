"""An edge's take-overs of VLANs that its profile has shared since.

outgrown take-over = one that the VCO kept as its VLAN became shared. No file can state
    it, so it is held; it is shown only to record it, or for a run that settles it.
"""

from collections.abc import Collection, Mapping
from dataclasses import replace

from pyvelo.manage.flatten import FieldPath, Flat, under
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Edge, Profile, ResourceKey
from pyvelo.manage.model.edge_overrides import VLAN_OVERRIDES, EdgeOverrides
from pyvelo.manage.model.vlan import VLANS_FIELD, PerEdge, shared_address_at
from pyvelo.manage.read import Observation, Seen, held_in, is_read_on
from pyvelo.manage.steps import holding


def _at(vlan_id: int) -> FieldPath:
    return (*VLAN_OVERRIDES, str(vlan_id))


def showing(edge: Observation, vlan_ids: Collection[int]) -> Observation:
    """The reading *edge* with its outgrown take-overs of *vlan_ids* as any other."""
    vlans = {n: vlan for n, vlan in edge.outgrown.items() if n in vlan_ids}
    if not vlans or () in edge.held or not isinstance(edge.value, Edge):
        return edge
    overrides = edge.value.overrides or EdgeOverrides()
    shown = overrides.model_copy(update={"vlans": {**overrides.vlans, **vlans}})
    hidden = {_at(vlan_id) for vlan_id in vlans}
    return replace(
        edge,
        value=edge.value.model_copy(update={"overrides": shown}),
        held={path: why for path, why in edge.held.items() if path not in hidden},
        outgrown={n: vlan for n, vlan in edge.outgrown.items() if n not in vlans},
    )


def _stays_shared(vlan_id: int, profile: Profile | None, applied: Flat | None) -> bool:
    """Whether *profile*'s VLAN, shared in the VCO, is still so after the run.

    One that was shared outside pyvelo, and not as *applied*, is drift the run leaves.
    """
    at = (*VLANS_FIELD, str(vlan_id))
    vlan = None if profile is None else profile.vlans.get(vlan_id)
    return (
        vlan is None
        or not isinstance(vlan.addressing, PerEdge)
        or applied is None
        or shared_address_at(at, applied.leaves) is None
    )


def with_settled(
    seen: Seen, desired: Documents, previous: Mapping[ResourceKey, Flat]
) -> dict[ResourceKey, Observation]:
    """*seen* showing each recorded outgrown take-over that the files settle.

    They drop it, or no longer share its VLAN in a profile that the run then writes.
    """
    found = dict(seen)
    for name, edge in desired.edges.items():
        key, on = ResourceKey("Edge", name), ResourceKey("Profile", edge.profile)
        reading, recorded = seen.get(key), previous.get(key)
        if reading is None or recorded is None:
            continue
        writable = (
            is_read_on(reading, edge.profile)
            and holding("Profile", held_in(seen, on), "deviceSettings") is None
        )
        profile = desired.profiles.get(edge.profile) if writable else None
        settled = {
            vlan_id
            for vlan_id in reading.outgrown
            if under(recorded.leaves, (_at(vlan_id),))
            and not (
                vlan_id in edge.vlans.keys() | edge.vlan_overrides.keys()
                and _stays_shared(vlan_id, profile, previous.get(on))
            )
        }
        found[key] = showing(reading, settled)
    return found
