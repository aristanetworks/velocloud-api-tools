"""Writes of a profile's VLANs into its device settings' LAN networks."""

from collections.abc import Mapping

from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.helpers import as_object, rows_at, segment_ids
from pyvelo.config.bindings.put_helpers import (
    put_keyed,
    segment_id,
    stamped,
    with_module,
)
from pyvelo.config.bindings.vlans_get import (
    dhcp_pool,
    prefix_length,
    read_vlan,
)
from pyvelo.config.model.profile import PerEdge, Vlan
from pyvelo.config.snapshot import ProfileWire
from pyvelo.config.supported import SUPPORTED_VLAN_PREFIXES
from pyvelo.core.json import Json, is_dict

type _Named = tuple[str, Vlan]


def _patch(wire: ProfileWire, row: dict[str, Json], named: _Named) -> None:
    name, vlan = named
    length = prefix_length(vlan.addressing)
    if length not in SUPPORTED_VLAN_PREFIXES:
        raise PutError(f"vlan {name!r}: a /{length} prefix is not supported yet")
    pool = dhcp_pool(length)
    row |= {
        "name": name,
        "segmentId": segment_id(wire, vlan.segment),
        "netmask": pool.netmask,
        "baseDhcpAddr": pool.base,
        "numDhcpAddr": pool.count,
        "staticReserved": pool.static_reserved,
    }
    dhcp = as_object(row.get("dhcp"))
    row["dhcp"] = dhcp | {"leaseTimeSeconds": int(vlan.dhcp.lease.total_seconds())}
    if isinstance(vlan.addressing, PerEdge):
        kept = row.get("cidrPrefix") in (None, length)
        row |= {
            "bindEdgeAddress": False,
            "cidrIp": None,
            "cidrPrefix": row.get("cidrPrefix") if kept else None,
            "advertise": True,
        }
    else:
        row |= {
            "bindEdgeAddress": True,
            "cidrIp": str(vlan.addressing.address.ip),
            "cidrPrefix": length,
            "advertise": False,
        }


def vlan_id_of(row: dict[str, Json]) -> int | None:
    """The VLAN row's ID, the key VLAN puts match rows by."""
    found = row.get("vlanId")
    return found if isinstance(found, int) and not isinstance(found, bool) else None


def put_vlans(
    wire: ProfileWire, value: Mapping[str, Vlan], ctx: Desired
) -> ProfileWire:
    """*wire* with its VLAN rows made *value*; port rows are left as they are."""
    del ctx
    segments = segment_ids(wire)

    def stamp(vlan_id: int, named: _Named) -> dict[str, Json]:
        per_edge = isinstance(named[1].addressing, PerEdge)
        row = stamped(
            "per_edge_vlan_row" if per_edge else "shared_vlan_row", vlanId=vlan_id
        )
        _patch(wire, row, named)
        return row

    def change(module: dict[str, Json]) -> None:
        lan = as_object(module.get("data")).get("lan")
        if not is_dict(lan):
            raise PutError("device settings have no lan block")
        lan["networks"] = list[Json](
            put_keyed(
                rows_at(lan, "networks"),
                {vlan.vlan_id: (name, vlan) for name, vlan in value.items()},
                vlan_id_of,
                lambda row, named: read_vlan(row, segments) == named,
                lambda row, named: _patch(wire, row, named),
                stamp,
                ordered=False,
            )
        )

    return with_module(wire, "deviceSettings", change)
