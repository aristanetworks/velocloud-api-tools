"""Writes of the VLANs an edge takes over and of its local VLANs, each row whole."""

from collections.abc import Callable

from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.edge_interfaces_put import edge_family_of
from pyvelo.config.bindings.edge_vlans_get import ProfileVlans, profile_vlans
from pyvelo.config.bindings.edge_vlans_put import vlan_ports
from pyvelo.config.bindings.helpers import rows_at
from pyvelo.config.bindings.put_helpers import lan_block, segment_id, with_module
from pyvelo.config.bindings.vlan_override_rows import (
    inherited_vlan_row,
    local_base,
    taken_over_row,
)
from pyvelo.config.bindings.vlans_get import vlan_id_of
from pyvelo.config.model.edge_overrides import EdgeOverrides
from pyvelo.config.model.edge_vlans import LocalVlan, VlanOverride
from pyvelo.config.model.vlan import PerEdge
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Absent, Json

type _Row = dict[str, Json]


def vlans_taken_over(value: EdgeOverrides | None) -> dict[str, VlanOverride]:
    """The profile VLANs *value* takes over, by VLAN name."""
    return {} if value is None else value.vlans


def _profile(wire: EdgeWire, ctx: Desired) -> ProfileVlans:
    found = profile_vlans(wire, ctx.names)
    if found is None:
        raise PutError("the edge has no profile")
    if isinstance(found, Unrepresentable):
        raise PutError(found.reason)
    return found


def _with_row(
    wire: EdgeWire,
    matches: Callable[[_Row], bool],
    write: Callable[[_Row | None], _Row | None],
) -> EdgeWire:
    """*wire* with the VLAN row *matches* takes rewritten; None drops the row."""

    def change(module: dict[str, Json]) -> None:
        lan = lan_block(module)
        rows = rows_at(lan, "networks")
        row = next((r for r in rows if matches(r)), None)
        new = write(row)
        kept = [r for r in rows if r is not row]
        if new is None:
            lan["networks"] = list[Json](kept)
        elif row is None:
            lan["networks"] = [*kept, new]
        else:
            lan["networks"] = [new if r is row else r for r in rows]

    return with_module(wire, "deviceSettings", change)


def put_override_vlan(
    wire: EdgeWire, name: str, want: VlanOverride | Absent, ctx: Desired
) -> EdgeWire:
    """*wire* with VLAN *name*'s row taking over the profile's row as *want* states.

    Absent gives a row the edge takes over back to the profile, keeping its address.
    """
    taken = next(
        (v for v in _profile(wire, ctx).by_id.values() if v.name == name), None
    )
    if taken is None:
        raise PutError(f"the profile has no VLAN {name}")
    vlan_id, made = taken.vlan.vlan_id, taken.made
    per_edge = isinstance(taken.vlan.addressing, PerEdge)
    if not isinstance(want, Absent) and not per_edge:
        raise PutError(f"VLAN {name}: overriding a shared VLAN is not supported yet")

    def write(row: _Row | None) -> _Row | None:
        if isinstance(want, Absent):
            if row is None or row.get("override") is not True:
                return row
            return inherited_vlan_row(made, stored=row, per_edge=per_edge)
        segment = segment_id(wire, want.segment)
        if row is not None:
            return taken_over_row(made, want, segment, stored=row)
        ports = vlan_ports_of(wire, vlan_id)
        return taken_over_row(made, want, segment, stored={"interfaces": ports})

    return _with_row(wire, lambda row: vlan_id_of(row) == vlan_id, write)


def vlan_ports_of(wire: EdgeWire, vlan_id: int) -> list[Json]:
    """The edge's ports that carry *vlan_id*, from its profile's switched ports."""
    if wire.profile is None:
        raise PutError("the edge has no profile")
    return list[Json](vlan_ports(wire.profile, edge_family_of(wire), vlan_id))


def put_local_vlan(
    wire: EdgeWire, name: str, want: LocalVlan | Absent, ctx: Desired
) -> EdgeWire:
    """*wire* with local VLAN *name*'s row made *want*, or dropped when absent."""
    found = _profile(wire, ctx)
    if not isinstance(want, Absent) and want.vlan_id in found.by_id:
        raise PutError(f"local VLAN {name}: the profile has VLAN ID {want.vlan_id}")

    def matches(row: _Row) -> bool:
        local = row.get("override") is True and found.of(row) is None
        return local and row.get("name") == name

    def write(row: _Row | None) -> _Row | None:
        if isinstance(want, Absent):
            return None
        stored = row or {"interfaces": vlan_ports_of(wire, want.vlan_id)}
        base = local_base(name, want.vlan_id, row or {})
        return taken_over_row(base, want, segment_id(wire, want.segment), stored=stored)

    return _with_row(wire, matches, write)
