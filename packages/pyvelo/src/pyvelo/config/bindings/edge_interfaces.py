"""Reads of an edge's own addresses on its ports."""

from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Final, TypedDict, override

from pyvelo.config.bindings.base import EdgeBinding, Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import (
    built,
    expect,
    ipv4_interface,
    lacks,
    module_data,
    overrides,
    typed,
)
from pyvelo.config.bindings.interfaces import (
    ADDRESSING,
    IF_PRESENT_ADDRESSING,
    INTERFACES,
    TYPICAL_ADDRESSING,
    UNMODELLED_TYPES,
)
from pyvelo.config.model.common import lan_ports
from pyvelo.config.model.edge import EdgeInterface
from pyvelo.config.model.profile import Routed
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.wire.families import FAMILIES, family_of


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
    address = ipv4_interface(label, ip, prefix)
    if isinstance(address, Unrepresentable):
        return address
    if addressing["netmask"] != str(address.netmask):
        return Unrepresentable(
            f"{label}: netmask is {addressing['netmask']}, not {address.netmask}"
        )
    gateway = addressing["gateway"]
    try:
        via = None if gateway is None else IPv4Address(gateway)
    except ValueError:
        return Unrepresentable(f"{label}: gateway {gateway} is not an IPv4 address")
    return built(label, lambda: EdgeInterface(address=address, gateway=via))


def _port(label: str, raw: dict[str, Json], made: str) -> Read[EdgeInterface]:
    if problem := (
        lacks(label, raw, _EdgeRouted.__required_keys__)
        or overrides(label, raw["override"])
        or lacks(label, typed(raw, _EdgeRouted)["addressing"], _ADDRESSING_KEYS)
        or expect(
            label, typed(raw, _EdgeRouted)["addressing"], {}, IF_PRESENT_ADDRESSING
        )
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


EDGE_INTERFACES: Final = EdgeInterfaces()
