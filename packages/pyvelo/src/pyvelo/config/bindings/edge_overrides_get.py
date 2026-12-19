"""Reads of the ports and VLANs an edge takes over from its profile."""

from collections.abc import Callable
from typing import Final

from pyvelo.config.bindings.base import (
    KeyedBinding,
    KeyedMaps,
    Names,
    PerKey,
    Read,
    Unrepresentable,
)
from pyvelo.config.bindings.edge_vlan_overrides_get import vlan_overrides
from pyvelo.config.bindings.helpers import module_data, rows_at, segment_ids
from pyvelo.config.bindings.interface_rows import UNMODELLED_TYPES, RowContext
from pyvelo.config.bindings.interfaces_put import ROUTED
from pyvelo.config.bindings.override_rows import (
    NOT_YET,
    is_sfp,
    profile_row,
    read_override,
)
from pyvelo.config.bindings.resources_get import edge_family
from pyvelo.config.bindings.switched_rows import (
    capability_refusal,
    edge_switched_rows,
    port_vlan_names,
    profile_switched_row,
    read_switched_override,
)
from pyvelo.config.model.common import lan_ports
from pyvelo.config.model.edge_overrides import PortOverride
from pyvelo.config.model.edge_vlans import VlanOverride
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json

type _Reader = Callable[[str, dict[str, Json]], Read[PortOverride]]


def override_ports(wire: EdgeWire, names: Names) -> PerKey[PortOverride]:
    """Each port the edge's rows take over, by name; a row it cannot state is held."""
    del names
    family = edge_family(wire)
    if isinstance(family, Unrepresentable):
        return family
    data = module_data(wire, "deviceSettings")
    segments, at = segment_ids(wire), RowContext(port_vlan_names(wire), {})
    readers: tuple[tuple[list[dict[str, Json]], _Reader], ...] = (
        (
            [row for row in rows_at(data, *ROUTED) if row.get("override") is True],
            lambda port, raw: _routed(wire, family, port, raw, segments),
        ),
        (
            edge_switched_rows(data),
            lambda port, raw: _switched(wire, family, port, raw, at),
        ),
    )
    lan = lan_ports(family)
    found: dict[str, Read[PortOverride]] = {}
    for rows, read in readers:
        for raw in rows:
            port = raw.get("name")
            if not isinstance(port, str):
                return Unrepresentable(f"an override row's name is {port!r}")
            label = f"port {port}"
            if port in found:
                found[port] = Unrepresentable(f"{label}: listed twice")
            elif raw.get("type") in UNMODELLED_TYPES or port not in lan:
                found[port] = Unrepresentable(
                    f"{label}: overriding a port that is not wired or SFP {NOT_YET}"
                )
            else:
                found[port] = read(port, raw)
    return found


def _routed(
    wire: EdgeWire,
    family: str,
    port: str,
    raw: dict[str, Json],
    segments: dict[int, str],
) -> Read[PortOverride]:
    label = f"port {port}"
    if reason := capability_refusal(wire, family, port, "routed"):
        return Unrepresentable(f"{label}: {reason}")
    made = profile_row(wire, family, port)
    return read_override(label, raw, made, segments, sfp=is_sfp(family, port))


def _switched(
    wire: EdgeWire, family: str, port: str, raw: dict[str, Json], at: RowContext
) -> Read[PortOverride]:
    label = f"port {port}"
    made = profile_switched_row(wire, family, port)
    if made is None:
        reason = capability_refusal(wire, family, port, "switched")
        return Unrepresentable(f"{label}: {reason}")
    return read_switched_override(label, raw, made, at)


PORT_OVERRIDES: Final = KeyedBinding[EdgeWire, PortOverride](
    "overrides", override_ports, "deviceSettings", under=("interfaces",)
)
VLAN_OVERRIDES: Final = KeyedBinding[EdgeWire, VlanOverride](
    "overrides", vlan_overrides, "deviceSettings", under=("vlans",)
)
EDGE_OVERRIDES: Final = KeyedMaps[EdgeWire]((PORT_OVERRIDES, VLAN_OVERRIDES))
