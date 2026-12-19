"""Writes of an edge's own addresses on its profile's VLANs into its LAN networks.

A row with `override` true is the overrides' or local VLANs' put's, unless the file
lists its VLAN here: then it is given back to the profile.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.edge_vlans_get import (
    ProfileVlans,
    profile_vlans,
    unaddressed_prefix,
)
from pyvelo.config.bindings.helpers import rows_at
from pyvelo.config.bindings.put_helpers import lan_block, put_keyed, with_module
from pyvelo.config.bindings.switched_rows import vlan_ports
from pyvelo.config.bindings.vlan_dhcp_get import dhcp_pool
from pyvelo.config.bindings.vlan_override_rows import (
    fixed_ip_rows,
    fixed_ips,
    inherited_vlan_row,
    own_keys,
)
from pyvelo.config.bindings.vlans_get import networks, vlan_id_of
from pyvelo.config.model.edge_vlans import EdgeVlan, FixedIp
from pyvelo.config.model.vlan import DhcpServer, PerEdge
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json, copy_json


@dataclass(frozen=True)
class _Wanted:
    name: str
    made: dict[str, Json]
    length: int | None
    address: EdgeVlan | None
    served: bool


def _stores_fixed(row: dict[str, Json], fixed: tuple[FixedIp, ...]) -> bool:
    stored = fixed_ips("edge row", row)
    return not isinstance(stored, Unrepresentable) and stored == fixed


def profile_vlans_to_put(wire: EdgeWire, ctx: Desired) -> ProfileVlans:
    """The VLANs of the edge's profile, or PutError when they cannot be read."""
    found = profile_vlans(wire, ctx.names)
    if found is None:
        raise PutError("the edge has no profile")
    if isinstance(found, Unrepresentable):
        raise PutError(found.reason)
    return found


def _wanted(
    wire: EdgeWire, value: Mapping[str, EdgeVlan], ctx: Desired
) -> dict[int, _Wanted]:
    vlans = profile_vlans_to_put(wire, ctx).by_id.values()
    if unknown := sorted(set(value) - {vlan.name for vlan in vlans}):
        raise PutError(f"the profile has no VLAN {', '.join(unknown)}")
    found: dict[int, _Wanted] = {}
    for name, vlan, made in vlans:
        addressing = vlan.addressing
        length = addressing.prefix_length if isinstance(addressing, PerEdge) else None
        if name in value and length is None:
            raise PutError(f"VLAN {name!r} is shared: the edge has no own address")
        address = value.get(name)
        served = isinstance(vlan.dhcp, DhcpServer)
        if address is not None and address.fixed and not served:
            raise PutError(f"VLAN {name!r}: fixed IPs need the profile's DHCP server")
        found[vlan.vlan_id] = _Wanted(name, made, length, address, served)
    return found


def _patch(row: dict[str, Json], wanted: _Wanted) -> None:
    if wanted.length is None:
        return
    if (address := wanted.address) is None:
        prefix = row.get("cidrPrefix")
        if not unaddressed_prefix(prefix, wanted.made, wanted.length):
            prefix = wanted.made.get("cidrPrefix")
        row |= {"cidrIp": None, "cidrPrefix": prefix}
        row |= dhcp_pool(wanted.length).wire()
    else:
        row |= own_keys(address)
    fixed = () if address is None else address.fixed
    if wanted.served and not _stores_fixed(row, fixed):
        row["fixedIp"] = fixed_ip_rows(fixed)


def _patched(row: dict[str, Json], wanted: _Wanted) -> dict[str, Json]:
    if row.get("override") is True:
        found = inherited_vlan_row(
            wanted.made, stored=row, per_edge=wanted.length is not None
        )
    else:
        found = copy_json(row)
    _patch(found, wanted)
    return found


def _created(wire: EdgeWire, vlan_id: int, wanted: _Wanted) -> dict[str, Json]:
    row = copy_json(wanted.made) | {"override": False}
    row["interfaces"] = [*vlan_ports(wire, vlan_id)]
    _patch(row, wanted)
    return row


def _kept_taken_over(
    rows: list[dict[str, Json]],
    found: Mapping[int, _Wanted],
    value: Mapping[str, EdgeVlan],
) -> set[int]:
    """The profile VLANs the edge takes over that *value* does not give back."""
    taken: set[int] = set()
    for row in rows:
        vlan_id = vlan_id_of(row)
        if vlan_id is None or row.get("override") is not True:
            continue
        one = found.get(vlan_id)
        if one is not None and one.name not in value:
            taken.add(vlan_id)
    return taken


def put_edge_vlans(
    wire: EdgeWire, value: Mapping[str, EdgeVlan], ctx: Desired
) -> EdgeWire:
    """*wire* with its rows for the profile's VLANs addressed as *value*.

    A row the edge takes over is left, unless *value* gives it back.
    """
    found = _wanted(wire, value, ctx)
    rows = networks(wire)
    taken = _kept_taken_over(rows, found, value)
    wanted = {i: w for i, w in found.items() if i not in taken}

    def key(row: dict[str, Json]) -> int | None:
        vlan_id = vlan_id_of(row)
        return vlan_id if vlan_id in wanted else None

    held = {vlan_id_of(row) for row in rows}
    missing = [str(w.made.get("name")) for i, w in wanted.items() if i not in held]
    plain = {vlan_id_of(row) for row in rows if row.get("override") is not True}
    if unknown := sorted(i for i in plain if isinstance(i, int) and i not in found):
        ids = ", ".join(map(str, unknown))
        raise PutError(f"the edge has a row for VLAN {ids} the profile lacks")
    if rows and missing:
        raise PutError(f"the edge has no row for VLAN {', '.join(missing)}")

    def stamp(vlan_id: int, one: _Wanted) -> dict[str, Json]:
        return _created(wire, vlan_id, one)

    def change(module: dict[str, Json]) -> None:
        lan = lan_block(module)
        lan["networks"] = list[Json](
            put_keyed(
                rows_at(lan, "networks"),
                wanted,
                key,
                lambda row, one: _patched(row, one) == row,
                lambda row, one: _replace(row, _patched(row, one)),
                stamp,
                ordered=False,
            )
        )

    return with_module(wire, "deviceSettings", change)


def _replace(row: dict[str, Json], new: dict[str, Json]) -> None:
    row.clear()
    row.update(new)
