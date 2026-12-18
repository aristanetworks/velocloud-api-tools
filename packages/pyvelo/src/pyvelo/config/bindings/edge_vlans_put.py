"""Writes of an edge's own addresses on its profile's VLANs into its LAN networks."""

from collections.abc import Mapping
from dataclasses import dataclass

from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.edge_vlans_get import fixed_ips, unaddressed_prefix
from pyvelo.config.bindings.helpers import as_list, as_object, module_data, rows_at
from pyvelo.config.bindings.put_helpers import lan_block, put_keyed, with_module
from pyvelo.config.bindings.resources_get import edge_family
from pyvelo.config.bindings.vlan_dhcp_get import dhcp_pool
from pyvelo.config.bindings.vlans_get import VLANS, networks, vlan_id_of
from pyvelo.config.model.edge import EdgeVlan, FixedIp
from pyvelo.config.model.vlan import DhcpServer, PerEdge
from pyvelo.config.snapshot import EdgeWire, ProfileWire
from pyvelo.core.json import Json, copy_json, is_dict


@dataclass(frozen=True)
class _Wanted:
    made: dict[str, Json]
    length: int | None
    address: EdgeVlan | None
    served: bool


def _fixed_ip_row(fixed: FixedIp) -> dict[str, Json]:
    return {
        "macAddress": fixed.mac,
        "lanIp": str(fixed.address),
        "description": fixed.description,
    }


def _stores_fixed(row: dict[str, Json], fixed: tuple[FixedIp, ...]) -> bool:
    stored = fixed_ips("edge row", row)
    return not isinstance(stored, Unrepresentable) and stored == fixed


def vlan_ports(profile: ProfileWire, family: str, vlan_id: int) -> list[str]:
    """The profile's enabled switched ports of *family* carrying *vlan_id*, in order."""
    block = as_object(module_data(profile, "deviceSettings").get("models")).get(family)
    if not is_dict(block):
        raise PutError(f"the profile has no {family} ports")
    return [
        name
        for row in rows_at(block, "lan", "interfaces")
        if isinstance(name := row.get("name"), str)
        and row.get("disabled") is not True
        and vlan_id in as_list(row.get("vlanIds"))
    ]


def _wanted(
    profile: ProfileWire, value: Mapping[str, EdgeVlan], ctx: Desired
) -> dict[int, _Wanted]:
    vlans = VLANS.get(profile, ctx.names)
    if isinstance(vlans, Unrepresentable):
        raise PutError(f"the profile's VLANs cannot be read: {vlans.reason}")
    if unknown := sorted(set(value) - set(vlans)):
        raise PutError(f"the profile has no VLAN {', '.join(unknown)}")
    made = {vlan_id_of(row): row for row in networks(profile)}
    found: dict[int, _Wanted] = {}
    for name, vlan in vlans.items():
        addressing = vlan.addressing
        length = addressing.prefix_length if isinstance(addressing, PerEdge) else None
        if name in value and length is None:
            raise PutError(f"VLAN {name!r} is shared: the edge has no own address")
        address = value.get(name)
        if address is not None and address.address.network.prefixlen != length:
            raise PutError(f"VLAN {name!r}: the profile's prefix length is {length}")
        served = isinstance(vlan.dhcp, DhcpServer)
        if address is not None and address.fixed and not served:
            raise PutError(f"VLAN {name!r}: fixed IPs need the profile's DHCP server")
        found[vlan.vlan_id] = _Wanted(made[vlan.vlan_id], length, address, served)
    return found


def _inherit(row: dict[str, Json], made: Mapping[str, Json]) -> None:
    row["override"] = False
    if is_dict(dhcp := row.get("dhcp")):
        dhcp["override"] = False
    if is_dict(ospf := made.get("ospf")):
        row["ospf"] = copy_json(ospf) | {"override": False}


def _patch(row: dict[str, Json], wanted: _Wanted) -> None:
    if wanted.length is None:
        return
    pool = dhcp_pool(wanted.length)
    if (address := wanted.address) is None:
        prefix = row.get("cidrPrefix")
        if not unaddressed_prefix(prefix, wanted.made, wanted.length):
            prefix = wanted.made.get("cidrPrefix")
        row |= {"cidrIp": None, "cidrPrefix": prefix}
    else:
        if row.get("cidrIp") is None:
            _inherit(row, wanted.made)
            row.setdefault("fixedIp", [])
        row |= {"cidrIp": str(address.address.ip), "cidrPrefix": wanted.length}
    fixed = () if address is None else address.fixed
    if wanted.served and not _stores_fixed(row, fixed):
        row["fixedIp"] = list[Json](_fixed_ip_row(f) for f in fixed)
    row |= pool.wire()


def _patched(row: dict[str, Json], wanted: _Wanted) -> dict[str, Json]:
    found = copy_json(row)
    _patch(found, wanted)
    return found


def _created(
    profile: ProfileWire, family: str, vlan_id: int, wanted: _Wanted
) -> dict[str, Json]:
    row = copy_json(wanted.made) | {"override": False}
    if wanted.length is not None:
        _inherit(row, wanted.made)
    row["interfaces"] = list[Json](vlan_ports(profile, family, vlan_id))
    _patch(row, wanted)
    return row


def put_edge_vlans(
    wire: EdgeWire, value: Mapping[str, EdgeVlan], ctx: Desired
) -> EdgeWire:
    """*wire* with its rows for the profile's VLANs addressed as *value*."""
    profile = wire.profile
    if profile is None:
        raise PutError("the edge has no profile")
    wanted = _wanted(profile, value, ctx)
    rows = networks(wire)
    held = {vlan_id_of(row) for row in rows}
    missing = [str(w.made.get("name")) for i, w in wanted.items() if i not in held]
    if unknown := sorted(i for i in held if isinstance(i, int) and i not in wanted):
        ids = ", ".join(map(str, unknown))
        raise PutError(f"the edge has a row for VLAN {ids} the profile lacks")
    if rows and missing:
        raise PutError(f"the edge has no row for VLAN {', '.join(missing)}")

    def stamp(vlan_id: int, found: _Wanted) -> dict[str, Json]:
        family = edge_family(wire)
        if isinstance(family, Unrepresentable):
            raise PutError(family.reason)
        return _created(profile, family, vlan_id, found)

    def change(module: dict[str, Json]) -> None:
        lan = lan_block(module)
        lan["networks"] = list[Json](
            put_keyed(
                rows_at(lan, "networks"),
                wanted,
                vlan_id_of,
                lambda row, found: _patched(row, found) == row,
                _patch,
                stamp,
                ordered=False,
            )
        )

    return with_module(wire, "deviceSettings", change)
