"""Build device settings from one observation and one mutable copy of the module."""

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from functools import cached_property

from pyvelo.core.json import ABSENT, Absent, Json
from pyvelo.manage.bindings.base import PerKeyOf, Unrepresentable
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.edge_interfaces_put import inherit_port, put_override_port
from pyvelo.manage.bindings.edge_lan import EdgeLan
from pyvelo.manage.bindings.edge_vlans_put import VlanRows
from pyvelo.manage.bindings.interfaces_put import refuse_missing_vlans
from pyvelo.manage.bindings.lag_rows import give_back_lag, put_lag
from pyvelo.manage.bindings.put_helpers import with_module
from pyvelo.manage.bindings.switched_rows import (
    port_vlan_names,
    reconcile_vlan_ports,
)
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model.edge_overrides import (
    LAGS,
    LOCAL_VLANS,
    OWN_PORTS,
    PORT_OVERRIDES,
    VLAN_OVERRIDES,
    EdgeInterface,
    EdgeOverrides,
    Lag,
    SwitchedOverride,
    members_of,
)
from pyvelo.manage.model.edge_vlans import EdgeVlan, LocalVlan
from pyvelo.manage.snapshot import EdgeWire


@dataclass(frozen=True)
class LanEdit:
    """Read each field from the edge as fetched; write into one copy of its settings.

    A taken-over or local row the edit leaves unchanged stays as stored, except a
    switched port's, whose VLAN IDs may be stale. A held key is left unless released.
    """

    original: EdgeLan
    module: dict[str, Json]
    released: frozenset[FieldPath]
    _placed: set[str] = field(default_factory=set[str], init=False)

    @cached_property
    def rows(self) -> VlanRows:
        """The profile VLANs required by a VLAN write."""
        found = self.original.profile_vlans
        if found is None:
            raise PutError("the edge has no profile")
        if isinstance(found, Unrepresentable):
            raise PutError(found.reason)
        return VlanRows(self.original.wire, self.module, found)

    def _entries[K: (str, int), T](
        self,
        path: FieldPath,
        before: PerKeyOf[K, T],
        wanted: Mapping[K, T],
    ) -> Iterator[tuple[K, T | Absent]]:
        if isinstance(before, Unrepresentable):
            raise PutError(f"{path[0]}: the read holds it: {before.reason}")
        for key in sorted(before.keys() | wanted.keys()):
            if (
                isinstance(before.get(key), Unrepresentable)
                and (*path, str(key)) not in self.released
            ):
                continue
            yield key, wanted.get(key, ABSENT)

    def _changed[K: (str, int), T](
        self,
        path: FieldPath,
        before: PerKeyOf[K, T],
        wanted: Mapping[K, T],
        *,
        switched_too: bool = False,
    ) -> Iterator[tuple[K, T | Absent]]:
        """The entries whose reading is not the value wanted, or that are switched."""
        for key, want in self._entries(path, before, wanted):
            unchanged = (
                not isinstance(before, Unrepresentable) and before.get(key) == want
            )
            if not unchanged or (switched_too and isinstance(want, SwitchedOverride)):
                yield key, want

    def addresses(self, value: dict[int, EdgeVlan]) -> None:
        """Write addresses on inherited VLANs."""
        self.rows.addresses(value)

    def interfaces(self, value: dict[str, EdgeInterface]) -> None:
        """Give back inherited ports before applying overrides."""
        for port, want in self._entries(OWN_PORTS, self.original.interfaces, value):
            if not isinstance(want, Absent):
                inherit_port(self.original, self.module, port, want)
                self._placed.add(port)

    def lags(self, value: dict[str, Lag]) -> None:
        """Take over and give back LAGs, before a port that leaves one is overridden."""
        for name, lag in self._changed(LAGS, self.original.lags, value):
            if isinstance(lag, Absent):
                give_back_lag(self.original.wire, self.module, name)
                continue
            put_lag(self.original.wire, self.module, name, lag)
            self._placed.update(members_of(lag))

    def local(self, value: dict[int, LocalVlan]) -> None:
        """Add and remove local VLANs before ports carry them."""
        self.rows.local(self._changed(LOCAL_VLANS, self.original.networks.local, value))

    def overrides(self, value: EdgeOverrides | None) -> None:
        """Take over ports and VLANs; a port carries only VLANs the edge then has."""
        wanted = value or EdgeOverrides()
        wire = self.original.wire
        current = replace(wire, modules={**wire.modules, "deviceSettings": self.module})
        vlans = port_vlan_names(current)
        for port, mode in self._changed(
            PORT_OVERRIDES,
            self.original.ports,
            wanted.interfaces,
            switched_too=True,
        ):
            if isinstance(mode, Absent):
                if port not in self._placed:
                    raise PutError(
                        f"port {port}: the edge takes it over, and the file lists it in"
                        " neither interfaces nor overrides.interfaces"
                    )
            else:
                if isinstance(mode, SwitchedOverride):
                    refuse_missing_vlans(mode, vlans)
                put_override_port(wire, self.module, port, mode)
        for vlan_id, vlan in self._changed(
            VLAN_OVERRIDES, self.original.networks.taken, wanted.vlans
        ):
            self.rows.override(vlan_id, vlan)


type LanStep = Callable[[LanEdit], None]


def put_lan[W: EdgeWire](
    wire: W, original: EdgeLan, steps: Iterable[LanStep], released: frozenset[FieldPath]
) -> W:
    """*wire* with *steps* edited into one copy of its device settings.

    Each step reads the edge from *original*, the reading of *wire*.
    """
    if original.wire is not wire:
        raise ValueError("the LAN reading is of another wire")

    def change(module: dict[str, Json]) -> None:
        edit = LanEdit(original, module, released)
        for step in steps:
            step(edit)

    return with_module(wire, "deviceSettings", change)


def list_vlan_ports(edit: LanEdit) -> None:
    """List on each VLAN row the ports that carry it once the edit's ports are set.

    The VCO stores the lists as sent, so a module write ends with this step.
    """
    reconcile_vlan_ports(edit.original.wire, edit.module)
