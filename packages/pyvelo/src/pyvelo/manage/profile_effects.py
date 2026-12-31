"""What a write of a profile's device settings does to its edges' VLANs."""

from pyvelo.core.json import Json
from pyvelo.manage.flatten import FieldPath, Leaves, under
from pyvelo.manage.model.edge_overrides import LOCAL_VLANS, VLAN_OVERRIDES
from pyvelo.manage.model.vlan import (
    VLANS_FIELD,
    serves_dhcp_at,
    shared_address_at,
    vlan_names_at,
)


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
