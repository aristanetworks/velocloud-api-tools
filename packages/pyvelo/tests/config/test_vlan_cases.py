from collections.abc import Mapping
from ipaddress import IPv4Interface
from typing import Final, NamedTuple

import pytest
from lab_stages import VLAN_UI, profile_at, readable
from put_context import desired_at
from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.helpers import segment_ids
from pyvelo.config.bindings.vlans_get import VLANS, networks, read_vlan
from pyvelo.config.bindings.vlans_put import put_vlans
from pyvelo.config.model.vlan import Shared, Vlan
from pyvelo.core.json import ABSENT, Absent, Json, Value

STAGE: Final = "00-setup"
PROFILE: Final = "chk-vlan-p"
NAME: Final = "Corporate"
ROWS: Final = ("ping response", "DNS proxy", "advertise")
WIRE: Final = profile_at(STAGE, PROFILE, VLAN_UI)
BASE: Final = readable(VLANS.get(*WIRE))[NAME]
SHARED: Final = Vlan(
    vlan_id=30, addressing=Shared(mode="shared", address=IPv4Interface("10.9.30.1/24"))
)


class ReadCase(NamedTuple):
    row: str
    wire: Mapping[str, Value]
    reads: Mapping[str, bool] | str


class WriteCase(NamedTuple):
    row: str
    vlans: Mapping[str, Vlan]
    writes: Mapping[str, Mapping[str, Json]]


def _off(field: str) -> dict[str, Vlan]:
    return {NAME: BASE.model_copy(update={field: False})}


READS: Final = (
    ReadCase("ping response", {"pingResponse": True}, {"ping_response": True}),
    ReadCase("ping response", {"pingResponse": False}, {"ping_response": False}),
    ReadCase("ping response", {"pingResponse": None}, {"ping_response": False}),
    ReadCase("ping response", {"pingResponse": ABSENT}, {"ping_response": False}),
    ReadCase(
        "ping response",
        {"pingResponse": "yes"},
        "pingResponse: Input should be a valid boolean",
    ),
    ReadCase("DNS proxy", {"dnsProxy": True}, {"dns_proxy": True}),
    ReadCase("DNS proxy", {"dnsProxy": False}, {"dns_proxy": False}),
    ReadCase("DNS proxy", {"dnsProxy": ABSENT}, "dnsProxy: Field required"),
    ReadCase("DNS proxy", {"dnsProxy": 1}, "dnsProxy: Input should be a valid boolean"),
    ReadCase("advertise", {"advertise": True}, {"advertise": True}),
    ReadCase("advertise", {"advertise": False}, {"advertise": False}),
    ReadCase("advertise", {"advertise": ABSENT}, "advertise: Field required"),
    ReadCase(
        "advertise", {"advertise": None}, "advertise: Input should be a valid boolean"
    ),
)
WRITES: Final = (
    WriteCase("ping response", _off("ping_response"), {NAME: {"pingResponse": False}}),
    WriteCase("DNS proxy", _off("dns_proxy"), {NAME: {"dnsProxy": False}}),
    WriteCase("advertise", _off("advertise"), {NAME: {"advertise": False}}),
    WriteCase(
        "advertise",
        {NAME: BASE, "sh": SHARED},
        {"sh": {"advertise": True, "pingResponse": True, "dnsProxy": True}},
    ),
    WriteCase(
        "advertise",
        {NAME: BASE, "sh": SHARED.model_copy(update={"advertise": False})},
        {"sh": {"advertise": False}},
    ),
)


def _row(fragment: Mapping[str, Value]) -> dict[str, Json]:
    (row,) = networks(WIRE[0])
    for key, value in fragment.items():
        if isinstance(value, Absent):
            row = {k: v for k, v in row.items() if k != key}
        else:
            row = row | {key: value}
    return row


def test_every_case_table_row_has_a_read_and_a_write_case() -> None:
    assert sorted({c.row for c in READS}) == sorted(ROWS)
    assert sorted({c.row for c in WRITES}) == sorted(ROWS)


@pytest.mark.parametrize("case", READS, ids=lambda c: f"{c.row}-{c.wire}")
def test_vlan_row_reads(case: ReadCase) -> None:
    found = read_vlan(_row(case.wire), segment_ids(WIRE[0]))
    if isinstance(case.reads, str):
        assert found == Unrepresentable(f"vlan {NAME!r}: {case.reads}")
    else:
        assert found == (NAME, BASE.model_copy(update=case.reads))


@pytest.mark.parametrize("case", WRITES, ids=lambda c: f"{c.row}-{c.writes}")
def test_vlan_writes(case: WriteCase) -> None:
    written = put_vlans(WIRE[0], case.vlans, desired_at(STAGE, VLAN_UI))
    rows = {row["name"]: row for row in networks(written)}
    found = {
        name: {k: rows[name][k] for k in keys} for name, keys in case.writes.items()
    }
    assert found == case.writes
    assert readable(VLANS.get(written, WIRE[1])) == case.vlans
