"""Reads of the routed ports and VLANs an edge takes over from its profile."""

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
from pyvelo.config.bindings.override_rows import is_sfp, profile_row, read_override
from pyvelo.config.bindings.resources_get import edge_family
from pyvelo.config.model.common import lan_ports
from pyvelo.config.model.edge_overrides import RoutedOverride
from pyvelo.config.model.edge_vlans import VlanOverride
from pyvelo.config.snapshot import EdgeWire


def override_ports(wire: EdgeWire, names: Names) -> PerKey[RoutedOverride]:
    """Each port the edge's rows take over, by name; a row it cannot state is held."""
    del names
    family = edge_family(wire)
    if isinstance(family, Unrepresentable):
        return family
    lan = lan_ports(family)
    segments = segment_ids(wire)
    found: dict[str, Read[RoutedOverride]] = {}
    for raw in rows_at(module_data(wire, "deviceSettings"), "routedInterfaces"):
        if raw.get("override") is not True:
            continue
        port = raw.get("name")
        if not isinstance(port, str):
            return Unrepresentable(f"an override row's name is {port!r}")
        label = f"port {port}"
        if port in found:
            return Unrepresentable(f"{label}: listed twice")
        if port not in lan:
            found[port] = Unrepresentable(
                f"{label}: overriding a port that is not wired or SFP is not"
                " supported yet"
            )
            continue
        made = profile_row(wire, family, port)
        sfp = is_sfp(family, port)
        found[port] = read_override(label, raw, made, segments, sfp=sfp)
    return found


PORT_OVERRIDES: Final = KeyedBinding[EdgeWire, RoutedOverride](
    "overrides", override_ports, "deviceSettings", under=("interfaces",)
)
VLAN_OVERRIDES: Final = KeyedBinding[EdgeWire, VlanOverride](
    "overrides", vlan_overrides, "deviceSettings", under=("vlans",)
)
EDGE_OVERRIDES: Final = KeyedMaps[EdgeWire]((PORT_OVERRIDES, VLAN_OVERRIDES))
