"""The VLANs that a change gives another VLAN ID, as a person sees them."""

from collections.abc import Mapping

from pyvelo.core.json import Json
from pyvelo.manage.flatten import Leaves
from pyvelo.manage.model.edge_overrides import LOCAL_VLANS, VLAN_MAPS
from pyvelo.manage.model.vlan import NamedVlan, name_key, vlan_names_at

type _Vlans = Mapping[int, NamedVlan]


def own_address(edge: Leaves, vlan_id: int) -> Json:
    """The address that *edge* has of its own on VLAN *vlan_id*, or None."""
    found = (edge.get((*at, str(vlan_id), "address")) for at in VLAN_MAPS)
    return next((address for address in found if address is not None), None)


def renumbered(
    edge_before: Leaves, edge_after: Leaves, had: _Vlans, has: _Vlans
) -> dict[int, int]:
    """The new ID of each VLAN of an edge that a run gives another, by its old ID.

    *had* and *has* are its profile's VLANs before and after the run. A VLAN is the same
    one when it keeps its name in its segment, or else its address on the edge.
    """
    before: _Vlans = {**had, **vlan_names_at(LOCAL_VLANS, edge_before)}
    after: _Vlans = {**has, **vlan_names_at(LOCAL_VLANS, edge_after)}
    added = {n: vlan for n, vlan in after.items() if n not in before}
    by_name = {name_key(vlan): n for n, vlan in added.items()}
    by_address = {own_address(edge_after, n): n for n in added}
    by_address.pop(None, None)
    found: dict[int, int] = {}
    for vlan_id, vlan in before.items():
        if vlan_id in after:
            continue
        new = by_name.get(
            name_key(vlan), by_address.get(own_address(edge_before, vlan_id))
        )
        if new is not None:
            found[vlan_id] = new
    return found
