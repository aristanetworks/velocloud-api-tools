"""An edge's take-overs of VLANs that its profile has shared since.

outgrown take-over = one that the VCO kept as its VLAN became shared. No file can state
    it, so it is held; it is shown only to record it, or to give it back.
"""

from collections.abc import Collection, Mapping
from dataclasses import replace

from pyvelo.manage.flatten import FieldPath, Flat, under
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Edge, ResourceKey
from pyvelo.manage.model.edge_overrides import VLAN_OVERRIDES, EdgeOverrides
from pyvelo.manage.read import Observation, Seen


def _at(vlan_id: int) -> FieldPath:
    return (*VLAN_OVERRIDES, str(vlan_id))


def showing(edge: Observation, vlan_ids: Collection[int]) -> Observation:
    """The reading *edge* with its outgrown take-overs of *vlan_ids* as any other."""
    if not vlan_ids or () in edge.held or not isinstance(edge.value, Edge):
        return edge
    overrides = edge.value.overrides or EdgeOverrides()
    vlans = {n: vlan for n, vlan in edge.outgrown.items() if n in vlan_ids}
    shown = overrides.model_copy(update={"vlans": {**overrides.vlans, **vlans}})
    hidden = {_at(vlan_id) for vlan_id in vlans}
    return replace(
        edge,
        value=edge.value.model_copy(update={"overrides": shown}),
        held={path: why for path, why in edge.held.items() if path not in hidden},
        outgrown={n: vlan for n, vlan in edge.outgrown.items() if n not in vlans},
    )


def with_given_back(
    seen: Seen, desired: Documents, previous: Mapping[ResourceKey, Flat]
) -> dict[ResourceKey, Observation]:
    """*seen* showing each outgrown take-over that pyvelo made and the files drop."""
    found = dict(seen)
    for name, edge in desired.edges.items():
        key = ResourceKey("Edge", name)
        reading, recorded = seen.get(key), previous.get(key)
        if reading is None or recorded is None:
            continue
        dropped = {
            vlan_id
            for vlan_id in reading.outgrown.keys() - edge.vlan_overrides.keys()
            if under(recorded.leaves, (_at(vlan_id),))
        }
        found[key] = showing(reading, dropped)
    return found
