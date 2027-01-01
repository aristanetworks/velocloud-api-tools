"""One edge's original LAN rows, shared by its field readers and writers."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import Final

from pyvelo.manage.bindings.base import (
    FieldRead,
    Names,
    PerKey,
    Read,
    Source,
    Unrepresentable,
    by_key,
    keyed_field,
)
from pyvelo.manage.bindings.edge_interfaces_get import edge_interfaces, override_ports
from pyvelo.manage.bindings.edge_vlan_overrides_get import (
    VlanOverrides,
    take_overs_of_shared,
    vlan_overrides,
)
from pyvelo.manage.bindings.edge_vlans_get import (
    ProfileVlans,
    edge_vlans,
    profile_vlans,
)
from pyvelo.manage.bindings.helpers import built, module_data
from pyvelo.manage.bindings.interfaces_get import edge_profile_ports
from pyvelo.manage.bindings.lag_rows import lag_of_ports, read_lags
from pyvelo.manage.bindings.resources_get import edge_family
from pyvelo.manage.bindings.switched_rows import edge_switched_rows, vlans_in_row
from pyvelo.manage.model.edge_overrides import (
    EdgeInterface,
    EdgeOverrides,
    Lag,
    PortOverride,
)
from pyvelo.manage.model.edge_vlans import EdgeVlan, LocalVlan, VlanOverride
from pyvelo.manage.model.profile import Interface
from pyvelo.manage.model.vlan import VLANS_FIELD
from pyvelo.manage.snapshot import EdgeWire


@dataclass(frozen=True)
class EdgeLan:
    """Interpret every field against the same wire, even during a multi-field edit."""

    wire: EdgeWire
    names: Names

    @cached_property
    def profile_ports(self) -> Read[Mapping[str, Interface]]:
        """The inherited ports for this device family."""
        family = edge_family(self.wire)
        if isinstance(family, Unrepresentable):
            return family
        return edge_profile_ports(self.wire, self.names, family)

    @cached_property
    def profile_vlans(self) -> Read[ProfileVlans] | None:
        """The profile VLANs by ID, or None without a profile."""
        return profile_vlans(self.wire, self.names)

    @property
    def addresses(self) -> Read[dict[int, EdgeVlan]]:
        """The edge addresses on inherited VLANs."""
        return edge_vlans(self.wire, self.profile_vlans)

    @cached_property
    def ports(self) -> PerKey[PortOverride]:
        """The original overrides, including unreadable ports."""
        return override_ports(self.wire, self.lag_of)

    @cached_property
    def lags(self) -> PerKey[Lag]:
        """The LAGs the edge takes over or gives members."""
        return read_lags(self.wire)

    @cached_property
    def lag_of(self) -> Mapping[str, Read[str]]:
        """The LAG each member joins, or why that LAG cannot be read."""
        return lag_of_ports(self.wire, self.lags)

    @cached_property
    def interfaces(self) -> PerKey[EdgeInterface]:
        """The inherited ports and their edge addresses."""
        return edge_interfaces(self.wire, self.profile_ports, self.ports, self.lag_of)

    @cached_property
    def networks(self) -> VlanOverrides:
        """The original local VLANs and profile VLAN overrides."""
        return vlan_overrides(self.wire, self.profile_vlans)

    @property
    def outgrown(self) -> dict[int, VlanOverride]:
        """The take-overs of VLANs that the profile shares now."""
        return take_overs_of_shared(self.wire, self.profile_vlans)

    @property
    def own_port_rows(self) -> dict[str, frozenset[int]]:
        """The VLANs in each switched row that takes a port over, by port name."""
        rows = edge_switched_rows(module_data(self.wire, "deviceSettings"))
        return {
            name: vlans_in_row(row)
            for row in rows
            if isinstance(name := row.get("name"), str)
        }

    def overrides(self) -> FieldRead[Read[EdgeOverrides | None]]:
        """Combine the two typed maps and retain the path of each unreadable key."""
        ports, vlans = self.ports, self.networks.taken
        if isinstance(ports, Unrepresentable):
            return FieldRead(ports, {})
        if isinstance(vlans, Unrepresentable):
            return FieldRead(vlans, {})
        interfaces, networks = by_key(ports), by_key(vlans)
        return FieldRead(
            built(
                "overrides",
                lambda: EdgeOverrides(
                    interfaces=interfaces.value, vlans=networks.value
                ),
            ),
            {
                **{("interfaces", k): v for k, v in interfaces.held.items()},
                **{(*VLANS_FIELD, k): v for k, v in networks.held.items()},
            },
        )


@dataclass(frozen=True)
class EdgeReadingField[T]:
    """An edge field read from the one reading of the edge its other fields share."""

    field: str
    select: Callable[[EdgeLan], FieldRead[Read[T]]]
    source: Source = "deviceSettings"

    def read(self, wire: EdgeWire, names: Names) -> FieldRead[Read[T]]:
        """Read this field alone."""
        return self.select(EdgeLan(wire, names))


EDGE_VLANS: Final = EdgeReadingField[dict[int, EdgeVlan]](
    "vlans", lambda lan: FieldRead(lan.addresses, {})
)
EDGE_INTERFACES: Final = EdgeReadingField[dict[str, EdgeInterface]](
    "interfaces", lambda lan: keyed_field(lan.interfaces)
)
EDGE_LAGS: Final = EdgeReadingField[dict[str, Lag]](
    "lags", lambda lan: keyed_field(lan.lags)
)
EDGE_LOCAL_VLANS: Final = EdgeReadingField[dict[int, LocalVlan]](
    "local_vlans", lambda lan: keyed_field(lan.networks.local)
)
EDGE_OVERRIDES: Final = EdgeReadingField[EdgeOverrides | None](
    "overrides", EdgeLan.overrides
)
