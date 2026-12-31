"""Write inherited, overridden and local VLANs in the same LAN network list."""

from collections.abc import Iterable, Mapping
from typing import final

from pyvelo.core.json import Absent, Json, copy_json
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.edge_vlans_get import (
    ProfileVlan,
    ProfileVlans,
    unaddressed_prefix,
)
from pyvelo.manage.bindings.helpers import rows_at
from pyvelo.manage.bindings.put_helpers import lan_block, replace_row, segment_id
from pyvelo.manage.bindings.switched_rows import vlan_ports
from pyvelo.manage.bindings.vlan_dhcp_get import dhcp_pool
from pyvelo.manage.bindings.vlan_override_rows import (
    fixed_ip_rows,
    fixed_ips,
    fixed_within,
    inherited_vlan_row,
    local_base,
    own_keys,
    taken_over_row,
)
from pyvelo.manage.bindings.vlans_get import is_local, vlan_id_of
from pyvelo.manage.model.edge_vlans import EdgeVlan, LocalVlan, VlanOverride
from pyvelo.manage.model.vlan import DhcpServer, PerEdge
from pyvelo.manage.snapshot import EdgeWire
from pyvelo.manage.supported import SHARED_VLAN_OVERRIDE

type _Row = dict[str, Json]


def _address(row: _Row, taken: ProfileVlan, address: EdgeVlan | None) -> None:
    name, vlan, made = taken
    if not isinstance(vlan.addressing, PerEdge):
        if address is not None:
            raise PutError(f"VLAN {name!r} is shared: the edge has no own address")
        stored = fixed_ips("edge row", row)
        if isinstance(stored, Unrepresentable):
            return
        kept = fixed_within(stored, vlan.addressing.address.network)
        if kept != stored:
            row["fixedIp"] = fixed_ip_rows(kept)
        return
    length = vlan.addressing.prefix_length
    if address is None:
        prefix = row.get("cidrPrefix")
        if not unaddressed_prefix(prefix, made, length):
            prefix = made.get("cidrPrefix")
        row |= {"cidrIp": None, "cidrPrefix": prefix}
        row |= dhcp_pool(length).wire()
    else:
        row |= own_keys(address)
    fixed = () if address is None else address.fixed
    if isinstance(vlan.dhcp, DhcpServer):
        if fixed_ips("edge row", row) != fixed:
            row["fixedIp"] = fixed_ip_rows(fixed)
    elif fixed:
        raise PutError(f"VLAN {name!r}: fixed IPs need the profile's DHCP server")


@final
class VlanRows:
    """Index working rows once, keeping their wire order across edits."""

    def __init__(self, wire: EdgeWire, module: _Row, profile: ProfileVlans) -> None:
        """Index the private copy of the LAN rows by VLAN ID."""
        self._wire = wire
        self._profile = profile
        self._lan = lan_block(module)
        self._rows = rows_at(self._lan, "networks")
        self._by_id: dict[int | None, _Row] = {}
        self._store()
        self._by_name = {v.name: v for v in profile.by_id.values()}

    def addresses(self, value: Mapping[str, EdgeVlan]) -> None:
        """Address inherited rows, giving back any VLAN named in the inherited map."""
        if unknown := sorted(value.keys() - self._by_name.keys()):
            raise PutError(f"the profile has no VLAN {', '.join(unknown)}")
        plain = {
            vlan_id_of(row) for row in self._rows if row.get("override") is not True
        }
        vlans = self._profile.by_id
        if extra := sorted(i for i in plain if isinstance(i, int) and i not in vlans):
            ids = ", ".join(map(str, extra))
            raise PutError(f"the edge has a row for VLAN {ids} the profile lacks")
        missing = [v.name for i, v in vlans.items() if i not in self._by_id]
        if self._rows and missing:
            raise PutError(f"the edge has no row for VLAN {', '.join(missing)}")
        for vlan_id, taken in vlans.items():
            row = self._by_id.get(vlan_id)
            if row is None:
                row = copy_json(taken.made)
                row["override"] = False
                row["interfaces"] = [*vlan_ports(self._wire, vlan_id)]
                self._rows.append(row)
                self._by_id[vlan_id] = row
            elif row.get("override") is True:
                if taken.name not in value:
                    continue
                self._inherit(row, taken)
            before = dict(row)
            _address(row, taken, value.get(taken.name))
            if row != before:
                row["bindEdgeAddress"] = taken.made.get("bindEdgeAddress")
        self._store()

    def _store(self) -> None:
        """Write the rows back to the LAN block and index them by their current IDs."""
        self._lan["networks"] = list[Json](self._rows)
        self._by_id = {vlan_id_of(row): row for row in self._rows}

    @staticmethod
    def _inherit(row: _Row, taken: ProfileVlan) -> None:
        replace_row(
            row,
            inherited_vlan_row(
                taken.made,
                stored=row,
                per_edge=isinstance(taken.vlan.addressing, PerEdge),
            ),
        )

    def override(self, name: str, want: VlanOverride | Absent) -> None:
        """Replace a profile VLAN or return it to the profile."""
        if (taken := self._by_name.get(name)) is None:
            raise PutError(f"the profile has no VLAN {name}")
        vlan_id = taken.vlan.vlan_id
        row = self._by_id.get(vlan_id)
        if isinstance(want, Absent):
            if row is not None and row.get("override") is True:
                self._inherit(row, taken)
            return
        if not isinstance(taken.vlan.addressing, PerEdge):
            raise PutError(f"VLAN {name}: {SHARED_VLAN_OVERRIDE}")
        self._replace(row, taken.made, vlan_id, want)

    def local(self, changes: Iterable[tuple[str, LocalVlan | Absent]]) -> None:
        """Match local VLANs by name, even when the VLAN ID changes."""
        local: dict[str, _Row] = {}
        for row in self._rows:
            if is_local(row, self._profile.by_id) and isinstance(
                name := row.get("name"), str
            ):
                _ = local.setdefault(name, row)
        for name, want in changes:
            row = local.get(name)
            if isinstance(want, Absent):
                if row is not None:
                    self._rows.remove(row)
                continue
            if want.vlan_id in self._profile.by_id:
                raise PutError(
                    f"local VLAN {name}: the profile has VLAN ID {want.vlan_id}"
                )
            self._replace(
                row, local_base(name, want.vlan_id, row or {}), want.vlan_id, want
            )
        self._store()

    def _replace(
        self, row: _Row | None, base: _Row, vlan_id: int, want: VlanOverride
    ) -> None:
        stored: _Row = (
            row
            if row is not None
            else {"interfaces": [*vlan_ports(self._wire, vlan_id)]}
        )
        updated = taken_over_row(
            base, want, segment_id(self._wire, want.segment), stored=stored
        )
        if row is None:
            self._rows.append(updated)
            self._store()
        else:
            replace_row(row, updated)
