"""Build device settings from one observation and one mutable copy of the module."""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, replace
from functools import cached_property

from pyvelo.config.bindings.base import PerKey, Unrepresentable
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.bindings.edge_interfaces_put import inherit_port, put_override_port
from pyvelo.config.bindings.edge_lan import EdgeLan
from pyvelo.config.bindings.edge_vlans_put import VlanRows
from pyvelo.config.bindings.switched_rows import port_vlan_names, vlan_ids
from pyvelo.config.flatten import FieldPath
from pyvelo.config.model.edge_overrides import EdgeInterface, EdgeOverrides
from pyvelo.config.model.edge_vlans import EdgeVlan, LocalVlan
from pyvelo.core.json import ABSENT, Absent, Json


@dataclass(frozen=True)
class LanEdit:
    """Read ownership from the original edge, write rows only into module."""

    original: EdgeLan
    module: dict[str, Json]
    released: frozenset[FieldPath]
    inherited: set[str] = field(default_factory=set[str])

    @cached_property
    def rows(self) -> VlanRows:
        """The profile VLANs required by a VLAN write."""
        found = self.original.profile_vlans
        if found is None:
            raise PutError("the edge has no profile")
        if isinstance(found, Unrepresentable):
            raise PutError(found.reason)
        return VlanRows(self.original.wire, self.module, found)

    def _entries[T](
        self, path: FieldPath, before: PerKey[T], wanted: Mapping[str, T]
    ) -> Iterator[tuple[str, T | Absent]]:
        if isinstance(before, Unrepresentable):
            raise PutError(f"{path[0]}: the read holds it: {before.reason}")
        for key in sorted(before.keys() | wanted.keys()):
            if (
                isinstance(before.get(key), Unrepresentable)
                and (*path, key) not in self.released
            ):
                continue
            target = wanted.get(key, ABSENT)
            # A trunk may need new IDs even when its VLAN names are unchanged.
            if path == ("overrides", "interfaces") or before.get(key) != target:
                yield key, target

    def addresses(self, value: dict[str, EdgeVlan]) -> None:
        """Write addresses on inherited VLANs."""
        self.rows.addresses(value)

    def interfaces(self, value: dict[str, EdgeInterface]) -> None:
        """Give back inherited ports before applying overrides."""
        for port, want in self._entries(
            ("interfaces",), self.original.interfaces, value
        ):
            if not isinstance(want, Absent):
                inherit_port(self.original, self.module, port, want)
                self.inherited.add(port)

    def local(self, value: dict[str, LocalVlan]) -> None:
        """Add and remove local VLANs before resolving switched port names."""
        self.rows.local(
            self._entries(("local_vlans",), self.original.networks.local, value)
        )

    def overrides(self, value: EdgeOverrides | None) -> None:
        """Resolve trunks against updated VLANs, preserving original holds."""
        wanted = value or EdgeOverrides()
        wire = self.original.wire
        current = replace(wire, modules={**wire.modules, "deviceSettings": self.module})
        ids = vlan_ids(port_vlan_names(current))
        for port, mode in self._entries(
            ("overrides", "interfaces"), self.original.ports, wanted.interfaces
        ):
            if isinstance(mode, Absent):
                if port not in self.inherited:
                    raise PutError(
                        f"port {port}: the edge takes it over, and the file lists it in"
                        " neither interfaces nor overrides.interfaces"
                    )
            else:
                put_override_port(wire, self.module, port, mode, ids)
        for name, vlan in self._entries(
            ("overrides", "vlans"), self.original.networks.taken, wanted.vlans
        ):
            self.rows.override(name, vlan)
