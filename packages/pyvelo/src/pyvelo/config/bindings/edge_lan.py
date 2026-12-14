"""Reads of an edge's own addresses: on the profile's per-edge VLANs and its ports."""

import json
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface
from typing import Final, TypedDict, override

from pyvelo.config.bindings.base import EdgeBinding, Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import (
    cidr,
    expect,
    lacks,
    module_data,
    segment_ids,
    typed,
)
from pyvelo.config.bindings.interfaces import (
    ADDRESSING,
    INTERFACES,
    TYPICAL_ADDRESSING,
    UNMODELLED_TYPES,
)
from pyvelo.config.bindings.vlans import VLANS, networks, read_vlan
from pyvelo.config.model.common import lan_ports
from pyvelo.config.model.edge import EdgeInterface, EdgeVlan
from pyvelo.config.model.profile import PerEdge, Routed, Vlan
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.wire.families import FAMILIES, family_of


class _EdgeNetwork(TypedDict):
    vlanId: int
    override: bool
    cidrIp: str | None
    cidrPrefix: int | None


class _Addressing(TypedDict):
    type: str
    cidrIp: str | None
    cidrPrefix: int | None
    gateway: str | None
    netmask: str | None


_ADDRESSING_KEYS: Final = _Addressing.__required_keys__


class _EdgeRouted(TypedDict):
    name: str
    override: bool
    addressing: dict[str, Json]


def _overrides(label: str, value: Json) -> Unrepresentable | None:
    if value is False:
        return None
    return Unrepresentable(
        f"{label}: override is {json.dumps(value)}; the edge overrides the profile"
    )


def _address(label: str, ip: str | None, prefix: int | None) -> Read[IPv4Interface]:
    try:
        return cidr(str(ip), str(prefix))
    except ValueError:
        return Unrepresentable(f"{label}: {ip}/{prefix} is not an IPv4 address")


def _protected(label: str, value: Json) -> Unrepresentable | None:
    if value is True:
        return Unrepresentable(
            f"{label}: override is true; the row is protected from profile writes,"
            " and edge overrides are not supported yet"
        )
    return _overrides(label, value)


def _with(row: dict[str, Json], made: dict[str, Json], *keys: str) -> dict[str, Json]:
    kept = {key: value for key, value in row.items() if key not in keys}
    return kept | {key: made[key] for key in keys if key in made}


def _differs(
    label: str,
    raw: dict[str, Json],
    made: dict[str, Json],
    segments: dict[int, str],
    vlan: tuple[str, Vlan],
) -> Unrepresentable | None:
    own = ("cidrIp", "cidrPrefix") if isinstance(vlan[1].addressing, PerEdge) else ()
    row = _with(raw, made, *own, "interfaces", "override")
    for key in ("dhcp", "ospf"):
        if is_dict(inner := raw.get(key)) and is_dict(made_inner := made.get(key)):
            row[key] = _with(inner, made_inner, "override")
    if read_vlan(row, segments) == vlan:
        return None
    return Unrepresentable(
        f"{label}: the row differs from the profile's;"
        " the next profile write will rewrite it"
    )


def _vlan_address(label: str, row: _EdgeNetwork, length: int) -> Read[EdgeVlan]:
    address = _address(label, row["cidrIp"], row["cidrPrefix"])
    if isinstance(address, Unrepresentable):
        return address
    if address.network.prefixlen != length:
        return Unrepresentable(
            f"{label}: cidrPrefix is {row['cidrPrefix']}, not the profile's {length}"
        )
    return EdgeVlan(address=address)


type _ByVlanId = dict[int, tuple[str, Vlan, dict[str, Json]]]


def _edge_vlan(
    raw: dict[str, Json], by_id: _ByVlanId, segments: dict[int, str]
) -> Read[tuple[str, EdgeVlan | None]]:
    label = f"VLAN {raw.get('vlanId')}"
    if problem := lacks(label, raw, _EdgeNetwork.__required_keys__):
        return problem
    row = typed(raw, _EdgeNetwork)
    if row["vlanId"] not in by_id:
        return Unrepresentable(f"{label}: the profile has no such VLAN")
    name, vlan, made = by_id[row["vlanId"]]
    label = f"{label} {name!r}"
    if problem := _protected(label, raw["override"]) or _differs(
        label, raw, made, segments, (name, vlan)
    ):
        return problem
    if not isinstance(vlan.addressing, PerEdge):
        return name, None
    own = _vlan_address(label, row, vlan.addressing.prefix_length)
    return own if isinstance(own, Unrepresentable) else (name, own)


@dataclass
class EdgeVlans(EdgeBinding[dict[str, EdgeVlan]]):
    """Reads the edge's addresses on per-edge VLANs; one bad row holds them all."""

    field: str = "vlans"

    @override
    def get(self, wire: EdgeWire, names: Names) -> Read[dict[str, EdgeVlan]]:
        """The edge's per-edge VLAN addresses by VLAN name, or why not."""
        rows = networks(wire)
        if wire.profile is None:
            return (
                Unrepresentable("the edge has VLAN rows but no profile") if rows else {}
            )
        profile_vlans = VLANS.get(wire.profile, names)
        if isinstance(profile_vlans, Unrepresentable):
            return Unrepresentable("the profile's VLANs cannot be read")
        made = {row.get("vlanId"): row for row in networks(wire.profile)}
        by_id: _ByVlanId = {
            vlan.vlan_id: (name, vlan, made[vlan.vlan_id])
            for name, vlan in profile_vlans.items()
        }
        segments = segment_ids(wire.profile)
        seen: set[str] = set()
        found: dict[str, EdgeVlan] = {}
        for raw in rows:
            read = _edge_vlan(raw, by_id, segments)
            if isinstance(read, Unrepresentable):
                return read
            name, own = read
            if name in seen:
                return Unrepresentable(f"VLAN {raw['vlanId']} {name!r}: listed twice")
            seen.add(name)
            if own is not None:
                found[name] = own
        if missing := sorted(set(profile_vlans) - seen):
            return Unrepresentable(_not_carried(missing))
        return found


def _not_carried(missing: list[str]) -> str:
    if len(missing) == 1:
        return f"the edge does not carry VLAN {missing[0]}: it has no row for it"
    return (
        f"the edge does not carry VLANs {', '.join(missing)}: it has no rows for them"
    )


def _rows(wire: EdgeWire, *path: str) -> list[dict[str, Json]]:
    found: Json = module_data(wire, "deviceSettings")
    for key in path:
        found = found.get(key) if is_dict(found) else None
    return [row for row in found if is_dict(row)] if is_list(found) else []


def _family_ports(wire: EdgeWire) -> Read[tuple[str, frozenset[str]]]:
    model = str(wire.record.get("modelNumber"))
    family = family_of(model)
    if family not in FAMILIES:
        return Unrepresentable(f"modelNumber {model!r} is no known family")
    lan = frozenset(lan_ports(family))
    switched = sorted(
        str(row["name"])
        for row in _rows(wire, "lan", "interfaces")
        if row.get("type") not in UNMODELLED_TYPES and row.get("name") in lan
    )
    if switched:
        return Unrepresentable(
            f"edge sets switched port {', '.join(switched)}:"
            " edge overrides are not supported"
        )
    return family, lan


def _profile_addressing(
    wire: EdgeWire, names: Names, family: str, port: str
) -> Read[str]:
    models = INTERFACES.get(wire.profile, names) if wire.profile else None
    if models is None or isinstance(models, Unrepresentable):
        return Unrepresentable(f"port {port}: the profile's ports cannot be read")
    if family not in models:
        return Unrepresentable(f"port {port}: the profile has no {family} ports")
    made = models[family].interfaces[port]
    return made.addressing if isinstance(made, Routed) else made.mode


def _static(label: str, addressing: _Addressing) -> Read[EdgeInterface]:
    ip, prefix = addressing["cidrIp"], addressing["cidrPrefix"]
    if ip is None and prefix is None:
        if problem := expect(label, addressing, TYPICAL_ADDRESSING):
            return problem
        return EdgeInterface()
    address = _address(label, ip, prefix)
    if isinstance(address, Unrepresentable):
        return address
    if addressing["netmask"] != str(address.netmask):
        return Unrepresentable(
            f"{label}: netmask is {addressing['netmask']}, not {address.netmask}"
        )
    gateway = addressing["gateway"]
    try:
        return EdgeInterface(
            address=address, gateway=None if gateway is None else IPv4Address(gateway)
        )
    except ValueError:
        return Unrepresentable(f"{label}: gateway {gateway} is not an IPv4 address")


def _port(label: str, raw: dict[str, Json], made: str) -> Read[EdgeInterface]:
    if problem := (
        lacks(label, raw, _EdgeRouted.__required_keys__)
        or _overrides(label, raw["override"])
        or lacks(label, typed(raw, _EdgeRouted)["addressing"], _ADDRESSING_KEYS)
    ):
        return problem
    addressing = typed(typed(raw, _EdgeRouted)["addressing"], _Addressing)
    kind = ADDRESSING.get(addressing["type"])
    if kind != made:
        return Unrepresentable(
            f"{label}: addressing.type {addressing['type']} overrides the profile's"
            f" {made}"
        )
    if kind == "static":
        return _static(label, addressing)
    return expect(label, addressing, TYPICAL_ADDRESSING) or EdgeInterface()


@dataclass
class EdgeInterfaces(EdgeBinding[dict[str, EdgeInterface]]):
    """Reads the edge's own port addresses; one bad row holds them all."""

    field: str = "interfaces"

    @override
    def get(self, wire: EdgeWire, names: Names) -> Read[dict[str, EdgeInterface]]:
        """Every port of the edge's family, with its own address, or why not."""
        ports = _family_ports(wire)
        if isinstance(ports, Unrepresentable):
            return ports
        family, lan = ports
        found = dict.fromkeys(lan_ports(family), EdgeInterface())
        owned: set[str] = set()
        for raw in _rows(wire, "routedInterfaces"):
            if "override" not in raw or raw.get("type") in UNMODELLED_TYPES:
                continue
            port = raw.get("name")
            label = f"port {port}"
            if not isinstance(port, str) or port not in lan:
                return Unrepresentable(f"{label}: no {family} port has this name")
            if port in owned:
                return Unrepresentable(f"{label}: listed twice")
            owned.add(port)
            made = _profile_addressing(wire, names, family, port)
            if isinstance(made, Unrepresentable):
                return made
            interface = _port(label, raw, made)
            if isinstance(interface, Unrepresentable):
                return interface
            found[port] = interface
        return found


EDGE_VLANS: Final = EdgeVlans()
EDGE_INTERFACES: Final = EdgeInterfaces()
