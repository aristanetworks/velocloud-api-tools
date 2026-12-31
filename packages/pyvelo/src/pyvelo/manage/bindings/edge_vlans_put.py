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
from pyvelo.manage.bindings.vlans_get import is_local, networks, row_name, vlan_id_of
from pyvelo.manage.model.edge_vlans import EdgeVlan, LocalVlan, VlanOverride
from pyvelo.manage.model.vlan import (
    DhcpServer,
    PerEdge,
    local_vlan_label,
    numbered_vlan,
    vlan_label,
)
from pyvelo.manage.snapshot import EdgeWire
from pyvelo.manage.supported import SHARED_VLAN_OVERRIDE

type _Row = dict[str, Json]


def _address(
    row: _Row, vlan_id: int, taken: ProfileVlan, address: EdgeVlan | None
) -> None:
    vlan, made = taken
    label = vlan_label(vlan_id, vlan.name)
    if not isinstance(vlan.addressing, PerEdge):
        if address is not None:
            raise PutError(f"{label} is shared: the edge has no own address")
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
        raise PutError(f"{label}: fixed IPs need the profile's DHCP server")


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
        self._stored_fixed = {
            vlan_id_of(row): row["fixedIp"]
            for row in networks(wire)
            if "fixedIp" in row
        }
        self._store()

    def addresses(self, value: Mapping[int, EdgeVlan]) -> None:
        """Address inherited rows, giving back any VLAN stated in the inherited map."""
        plain = {
            vlan_id_of(row) for row in self._rows if row.get("override") is not True
        }
        vlans = self._profile.by_id
        if unknown := sorted(value.keys() - vlans.keys()):
            raise PutError(f"the profile has no VLAN {', '.join(map(str, unknown))}")
        if extra := sorted(i for i in plain if isinstance(i, int) and i not in vlans):
            ids = ", ".join(numbered_vlan(i, row_name(self._by_id[i])) for i in extra)
            raise PutError(f"the edge has a row for VLAN {ids} the profile lacks")
        missing = [
            numbered_vlan(i, v.vlan.name)
            for i, v in vlans.items()
            if i not in self._by_id
        ]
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
                if vlan_id not in value:
                    continue
                self._inherit(row, taken)
            before = dict(row)
            _address(row, vlan_id, taken, value.get(vlan_id))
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

    def override(self, vlan_id: int, want: VlanOverride | Absent) -> None:
        """Replace a profile VLAN or return it to the profile."""
        row = self._by_id.get(vlan_id)
        if (taken := self._profile.by_id.get(vlan_id)) is None:
            name = None if row is None else row_name(row)
            raise PutError(f"the profile has no {vlan_label(vlan_id, name)}")
        if isinstance(want, Absent):
            if row is not None and row.get("override") is True:
                self._inherit(row, taken)
                # The VCO refuses the edge's own fixed IPs outside the shared network.
                if not isinstance(taken.vlan.addressing, PerEdge):
                    row["fixedIp"] = []
            return
        if not isinstance(taken.vlan.addressing, PerEdge):
            label = vlan_label(vlan_id, taken.vlan.name)
            raise PutError(f"{label}: {SHARED_VLAN_OVERRIDE}")
        self._replace(row, taken.made, vlan_id, want)

    def local(self, changes: Iterable[tuple[int, LocalVlan | Absent]]) -> None:
        """Write, add and remove local VLANs, matched by VLAN ID."""
        local = {
            vlan_id_of(row): row
            for row in self._rows
            if is_local(row, self._profile.by_id)
        }
        for vlan_id, want in changes:
            row = local.get(vlan_id)
            if isinstance(want, Absent):
                if row is not None:
                    self._rows.remove(row)
                continue
            if (made := self._profile.by_id.get(vlan_id)) is not None:
                label = vlan_label(vlan_id, made.vlan.name)
                local_label = local_vlan_label(vlan_id, want.name)
                raise PutError(f"{local_label}: the profile has {label}")
            base = local_base(want.name, vlan_id, row or {})
            self._replace(row, base, vlan_id, want)
        self._store()

    def _replace(
        self, row: _Row | None, base: _Row, vlan_id: int, want: VlanOverride
    ) -> None:
        stored: _Row = (
            row
            if row is not None
            else {"interfaces": [*vlan_ports(self._wire, vlan_id)]}
        )
        # `addresses` empties the fixed IPs of a row the edge still inherited.
        if vlan_id in self._stored_fixed:
            stored = stored | {"fixedIp": self._stored_fixed[vlan_id]}
        updated = taken_over_row(
            base, want, segment_id(self._wire, want.segment), stored=stored
        )
        if row is None:
            self._rows.append(updated)
            self._store()
        else:
            replace_row(row, updated)
