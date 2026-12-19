"""Reads of an edge's own addresses on its ports."""

from collections.abc import Collection, Mapping
from typing import Final, TypedDict

from pyvelo.config.bindings.base import (
    KeyedBinding,
    Names,
    PerKey,
    Read,
    Unrepresentable,
)
from pyvelo.config.bindings.edge_overrides_get import override_ports
from pyvelo.config.bindings.helpers import (
    UNSUPPORTED,
    expect,
    module_data,
    overrides,
    rows_at,
    typed,
)
from pyvelo.config.bindings.interface_rows import TYPICAL_ADDRESSING, UNMODELLED_TYPES
from pyvelo.config.bindings.interfaces_get import INTERFACES
from pyvelo.config.bindings.override_rows import read_address
from pyvelo.config.bindings.resources_get import edge_family
from pyvelo.config.model.common import lan_ports
from pyvelo.config.model.edge_overrides import EdgeInterface
from pyvelo.config.model.profile import Interface, Routed
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json
from pyvelo.wire.routed_rows import IF_PRESENT_ADDRESSING


class _EdgeRouted(TypedDict):
    name: str
    override: Json
    addressing: dict[str, Json]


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


def read_port(label: str, raw: dict[str, Json], made: Interface) -> Read[EdgeInterface]:
    """The edge's own address on routed row *raw*, whose profile port is *made*.

    The row's addressing type is not read: the VCO takes the profile's.
    """
    row = typed(label, raw, _EdgeRouted)
    if isinstance(row, Unrepresentable):
        return row
    addressing = overrides(label, row["override"]) or row["addressing"]
    if isinstance(addressing, Unrepresentable):
        return addressing
    if problem := expect(label, addressing, {}, IF_PRESENT_ADDRESSING):
        return problem
    if isinstance(made, Routed) and made.addressing == "static":
        return read_address(label, addressing)
    return expect(label, addressing, TYPICAL_ADDRESSING) or EdgeInterface()


def _edge_interfaces(wire: EdgeWire, names: Names) -> PerKey[EdgeInterface]:
    """Every port of the edge's family with its own address, but those taken over.

    A port whose take-over the edge's overrides cannot state is held here too.
    """
    ports = _family_ports(wire)
    if isinstance(ports, Unrepresentable):
        return ports
    family, lan = ports
    taken = override_ports(wire, names)
    if isinstance(taken, Unrepresentable):
        return taken
    found: dict[str, Read[EdgeInterface]] = {
        port: EdgeInterface() for port in lan_ports(family) if port not in taken
    }
    found |= {
        port: Unrepresentable(f"port {port} is taken over: {override.reason}")
        for port, override in taken.items()
        if isinstance(override, Unrepresentable) and port in lan
    }
    owned = _owned(wire, names, family, lan, taken.keys())
    return owned if isinstance(owned, Unrepresentable) else found | owned


def _owned(
    wire: EdgeWire,
    names: Names,
    family: str,
    lan: frozenset[str],
    taken: Collection[str],
) -> Read[dict[str, EdgeInterface]]:
    profile = _profile_ports(wire, names, family)
    found: dict[str, EdgeInterface] = {}
    for raw in _rows(wire, "routedInterfaces"):
        port = raw.get("name")
        if (
            "override" not in raw
            or raw.get("type") in UNMODELLED_TYPES
            or port in taken
        ):
            continue
        label = f"port {port}"
        if not isinstance(port, str) or port not in lan:
            return Unrepresentable(f"{label}: no {family} port has this name")
        if port in found:
            return Unrepresentable(f"{label}: listed twice")
        if isinstance(profile, Unrepresentable):
            return Unrepresentable(f"{label}: {profile.reason}")
        interface = read_port(label, raw, profile[port])
        if isinstance(interface, Unrepresentable):
            return interface
        found[port] = interface
    return found


EDGE_INTERFACES: Final = KeyedBinding[EdgeWire, EdgeInterface](
    "interfaces", _edge_interfaces, "deviceSettings"
)
