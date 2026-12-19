"""Reads of an edge's own addresses on its ports."""

from collections.abc import Mapping
from ipaddress import IPv4Address
from typing import Final, TypedDict

from pyvelo.config.bindings.base import Binding, Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import (
    UNSUPPORTED,
    built,
    expect,
    ipv4_interface,
    module_data,
    overrides,
    rows_at,
    typed,
)
from pyvelo.config.bindings.interface_rows import (
    ADDRESSING,
    IF_PRESENT_ADDRESSING,
    TYPICAL_ADDRESSING,
    UNMODELLED_TYPES,
)
from pyvelo.config.bindings.interfaces_get import INTERFACES
from pyvelo.config.bindings.resources_get import edge_family
from pyvelo.config.model.common import lan_ports
from pyvelo.config.model.edge_overrides import EdgeInterface
from pyvelo.config.model.profile import Interface, Routed
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json


class _Addressing(TypedDict):
    type: str
    cidrIp: str | None
    cidrPrefix: int | str | None
    gateway: str | int | None
    netmask: str | None


class _EdgeRouted(TypedDict):
    name: str
    override: Json
    addressing: dict[str, Json]


class _Addressed(TypedDict):
    addressing: _Addressing


def _rows(wire: EdgeWire, *path: str) -> list[dict[str, Json]]:
    return rows_at(module_data(wire, "deviceSettings"), *path)


def _family_ports(wire: EdgeWire) -> Read[tuple[str, frozenset[str]]]:
    family = edge_family(wire)
    if isinstance(family, Unrepresentable):
        return family
    lan = frozenset(lan_ports(family))
    switched = sorted(
        str(row["name"])
        for row in _rows(wire, "lan", "interfaces")
        if row.get("type") not in UNMODELLED_TYPES and row.get("name") in lan
    )
    if switched:
        return Unrepresentable(
            f"edge sets switched port {', '.join(switched)}: {UNSUPPORTED}"
        )
    return family, lan


def _profile_ports(
    wire: EdgeWire, names: Names, family: str
) -> Read[Mapping[str, Interface]]:
    models = INTERFACES.get(wire.profile, names) if wire.profile else None
    if models is None or isinstance(models, Unrepresentable):
        return Unrepresentable("the profile's ports cannot be read")
    if family not in models:
        return Unrepresentable(f"the profile has no {family} ports")
    return models[family].interfaces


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


def read_port(label: str, raw: dict[str, Json], made: Interface) -> Read[EdgeInterface]:
    """The edge's own address on routed row *raw*, whose profile port is *made*."""
    expected = made.addressing if isinstance(made, Routed) else made.mode
    row = typed(label, raw, _EdgeRouted)
    if isinstance(row, Unrepresentable):
        return row
    addressed = overrides(label, row["override"]) or typed(label, raw, _Addressed)
    if isinstance(addressed, Unrepresentable):
        return addressed
    addressing = addressed["addressing"]
    if problem := expect(label, addressing, {}, IF_PRESENT_ADDRESSING):
        return problem
    kind = ADDRESSING.get(addressing["type"])
    if kind != expected:
        return Unrepresentable(
            f"{label}: addressing.type {addressing['type']} overrides the profile's"
            f" {expected}"
        )
    if kind == "static":
        return _static(label, addressing)
    return expect(label, addressing, TYPICAL_ADDRESSING) or EdgeInterface()


def _edge_interfaces(wire: EdgeWire, names: Names) -> Read[dict[str, EdgeInterface]]:
    """Every port of the edge's family with its own address; one bad row holds all."""
    ports = _family_ports(wire)
    if isinstance(ports, Unrepresentable):
        return ports
    family, lan = ports
    profile = _profile_ports(wire, names, family)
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
        if isinstance(profile, Unrepresentable):
            return Unrepresentable(f"{label}: {profile.reason}")
        interface = read_port(label, raw, profile[port])
        if isinstance(interface, Unrepresentable):
            return interface
        found[port] = interface
    return found


EDGE_INTERFACES: Final = Binding[EdgeWire, dict[str, EdgeInterface]](
    "interfaces", _edge_interfaces, "deviceSettings"
)
