from typing import Final

from put_frame_rows import Rows, without
from pyvelo.core.json import Json, copy_json, is_dict
from pyvelo.manage.bindings.helpers import rows_at
from pyvelo.manage.bindings.interfaces_put import PORT_TEMPLATES
from pyvelo.manage.model.common import lan_ports
from pyvelo.wire.families import FAMILIES, ignored
from pyvelo.wire.routed_rows import ROLES

PORT_LISTS: Final = (("lan", "interfaces"), ("routedInterfaces",))
VLAN_KEYS: Final = frozenset(
    {
        "name",
        "segmentId",
        "bindEdgeAddress",
        "cidrIp",
        "cidrPrefix",
        "netmask",
        "baseDhcpAddr",
        "numDhcpAddr",
        "staticReserved",
        "advertise",
        "pingResponse",
        "dnsProxy",
        "dhcp.enabled",
        "dhcp.dhcpRelay",
        "dhcp.leaseTimeSeconds",
        "dhcp.options",
    }
)
PORT_KEYS: Final = frozenset(
    {
        "portMode",
        "vlanIds",
        "untaggedVlan",
        "disabled",
        "wanOverlay",
        "v6Detail.wanOverlay",
        "addressing.type",
        "segmentId",
        "natDirect",
        "edgeToEdgeEncryption",
        "advertise",
        "underlayAccounting",
        "pingResponse",
        "dnsProxy",
        "trusted",
        "rpf",
        "l2.lldp",
        "description",
    }
)
EDGE_VLAN_KEYS: Final = frozenset(
    {
        "cidrIp",
        "cidrPrefix",
        "netmask",
        "baseDhcpAddr",
        "numDhcpAddr",
        "staticReserved",
        "fixedIp",
    }
)
EDGE_INTERFACE_KEYS: Final = frozenset(
    {
        "addressing.cidrIp",
        "addressing.cidrPrefix",
        "addressing.netmask",
        "addressing.gateway",
        "override",
        "dhcpServer",
        "v6Detail.dhcpServer.ip",
        "v6Detail.dhcpServer.options",
        "v6Detail.dhcpServer.prefixDelegation",
    }
)


def vlan_rows(data: dict[str, Json]) -> Rows:
    return {row.get("vlanId"): row for row in rows_at(data, "lan", "networks")}


def without_vlans(data: dict[str, Json]) -> Json:
    return without(data, frozenset({"lan.networks"}))


def _blocks(data: dict[str, Json]) -> dict[str, dict[str, Json]]:
    models = data.get("models")
    found = models if is_dict(models) else {}
    return {f: b for f, b in found.items() if is_dict(b) and f in FAMILIES}


def _rebuilt_role(family: str, row: dict[str, Json]) -> Json:
    role = ROLES.get(row.get("wanOverlay"))
    kind = "routed_lan" if role == "lan" else "routed_wan"
    if role is None or (kind, family) not in PORT_TEMPLATES:
        return None
    return role


def port_rows(data: dict[str, Json]) -> Rows:
    return {
        (family, ".".join(path), name, _rebuilt_role(family, row)): row
        for family, block in _blocks(data).items()
        for path in PORT_LISTS
        for row in rows_at(block, *path)
        if (name := row.get("name")) in lan_ports(family)
    }


def _drop_ignored_blocks(data: dict[str, Json]) -> None:
    if is_dict(models := data.get("models")):
        for family in [f for f in models if ignored(f) is not None]:
            del models[family]


def ignored_blocks_deleted(module: dict[str, Json]) -> dict[str, Json]:
    kept = copy_json(module)
    if is_dict(data := kept.get("data")):
        _drop_ignored_blocks(data)
    return kept


def without_ports(data: dict[str, Json]) -> Json:
    kept = copy_json(data)
    _drop_ignored_blocks(kept)
    for family, block in _blocks(kept).items():
        for *parents, last in PORT_LISTS:
            at: Json = block
            for key in parents:
                at = at.get(key) if is_dict(at) else None
            if is_dict(at) and isinstance(rows := at.get(last), list):
                at[last] = [
                    r
                    for r in rows
                    if not (is_dict(r) and r.get("name") in lan_ports(family))
                ]
    return kept


def routed_rows(data: dict[str, Json]) -> Rows:
    return {row.get("name"): row for row in rows_at(data, "routedInterfaces")}


def inherited_routed_rows(data: dict[str, Json]) -> Rows:
    return {
        name: row
        for name, row in routed_rows(data).items()
        if row.get("override") is not True
    }


def inherited_vlan_rows(data: dict[str, Json]) -> Rows:
    return {k: r for k, r in vlan_rows(data).items() if r.get("override") is not True}


def inherited_rows(data: dict[str, Json]) -> Rows:
    found: Rows = {("vlan", k): r for k, r in inherited_vlan_rows(data).items()}
    found |= {("port", k): r for k, r in inherited_routed_rows(data).items()}
    return found


def without_routed_or_vlans(data: dict[str, Json]) -> Json:
    return without(data, frozenset({"routedInterfaces", "lan.networks"}))


def without_edge_ports(data: dict[str, Json]) -> Json:
    return without(data, frozenset(map(".".join, PORT_LISTS)))


def without_routed(data: dict[str, Json]) -> Json:
    return without(data, frozenset({"routedInterfaces"}))
