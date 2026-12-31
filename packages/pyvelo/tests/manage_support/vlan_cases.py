from collections.abc import Mapping, Sequence
from ipaddress import IPv4Address
from typing import Final, NamedTuple

from fill_helpers import rows_by_name
from lab_stages import VLAN_UI, Change, edited, profile_at, readable
from put_context import desired_at
from pyvelo.core.json import Absent, Json, Value
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.helpers import rows_at, segment_ids
from pyvelo.manage.bindings.vlan_dhcp_get import NO_RELAY
from pyvelo.manage.bindings.vlans_get import VLANS, networks, read_vlan, vlan_id_of
from pyvelo.manage.bindings.vlans_put import put_vlans
from pyvelo.manage.model.vlan import Dhcp, DhcpRelay, Vlan
from row_values import with_values

STAGE: Final = "00-setup"
PROFILE: Final = "chk-vlan-p"
NAME: Final = "Corporate"
VLAN_ID: Final = 1
WIRE: Final = profile_at(STAGE, PROFILE, VLAN_UI)
BASE: Final = readable(VLANS.get(*WIRE))[VLAN_ID]
RELAY_STORED: Final[dict[str, Json]] = {
    "servers": ["10.0.0.67"],
    "sourceFromSecondaryIp": False,
}
RELAY: Final = DhcpRelay(mode="relay", servers=(IPv4Address("10.0.0.67"),))


class ReadCase(NamedTuple):
    row: str
    wire: Mapping[str, Value]
    reads: Mapping[str, bool | Dhcp] | str


class WriteCase(NamedTuple):
    row: str
    vlans: Mapping[int, Vlan]
    writes: Mapping[str, Mapping[str, Json]]
    stored: Mapping[str, Value] = {}


def dhcp_table(
    relay: Mapping[str, Json] | Absent = NO_RELAY,
    *,
    enabled: bool = True,
    lease: Json = 86400,
    options: Sequence[Json] = (),
) -> dict[str, Json]:
    table: dict[str, Json] = {
        "enabled": enabled,
        "leaseTimeSeconds": lease,
        "options": list(options),
    }
    if not isinstance(relay, Absent):
        table["dhcpRelay"] = dict(relay)
    return {"dhcp": table}


def with_dhcp(dhcp: Dhcp) -> dict[int, Vlan]:
    return {VLAN_ID: BASE.model_copy(update={"dhcp": dhcp})}


def changed(row: dict[str, Json], fragment: Mapping[str, Value]) -> dict[str, Json]:
    return with_values(row, {(key,): value for key, value in fragment.items()})


def row_changed(vlan_id: int, fragment: Mapping[str, Value]) -> Change:
    def change(modules: Mapping[str, dict[str, Json]]) -> None:
        for row in rows_at(modules["deviceSettings"], "data", "lan", "networks"):
            if vlan_id_of(row) == vlan_id:
                stored = changed(row, fragment)
                row.clear()
                row.update(stored)

    return change


def check_read(case: ReadCase) -> None:
    (row,) = networks(WIRE[0])
    found = read_vlan(changed(row, case.wire), segment_ids(WIRE[0]))
    if isinstance(case.reads, str):
        assert found == Unrepresentable(f"VLAN {VLAN_ID} ({NAME}){case.reads}")
    else:
        assert found == (VLAN_ID, BASE.model_copy(update=case.reads))


def check_write(case: WriteCase) -> None:
    stored = edited(WIRE[0], row_changed(VLAN_ID, case.stored))
    written = put_vlans(stored, case.vlans, desired_at(STAGE, VLAN_UI))
    rows = rows_by_name(networks(written))
    found = {
        name: {k: rows[name][k] for k in keys} for name, keys in case.writes.items()
    }
    assert found == case.writes
    assert readable(VLANS.get(written, WIRE[1])) == case.vlans
