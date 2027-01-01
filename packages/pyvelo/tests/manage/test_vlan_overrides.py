import copy
import dataclasses
import json
from collections.abc import Callable, Mapping
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Interface
from pathlib import Path
from typing import Final

import pytest
from fake_vco_seed import Row
from lab_stages import edge_at, edited, readable, readable_keys
from put_context import desired_at
from pyvelo.core.json import ABSENT, Json, Value
from pyvelo.manage.bindings.base import FieldRead, Names, Unrepresentable
from pyvelo.manage.bindings.edge_lan import EDGE_OVERRIDES, EdgeLan
from pyvelo.manage.bindings.puts import (
    EDGE_LOCAL_VLANS_PUT,
    EDGE_OVERRIDES_PUT,
    EDGE_VLANS_PUT,
)
from pyvelo.manage.bindings.vlans_get import networks
from pyvelo.manage.model.edge_overrides import EdgeOverrides
from pyvelo.manage.model.edge_vlans import EdgeVlan, LocalVlan, Pool, VlanOverride
from pyvelo.manage.model.vlan import Dhcp, DhcpOff, DhcpRelay, DhcpServer
from pyvelo.manage.snapshot import EdgeWire
from row_values import Changes, with_values

ROWS: Final = (
    Path(__file__).parents[1] / "fixtures/lab/7.0.1.2/overrides/vlan_rows.jsonl"
)
CASES: Final = {
    case["case"]: case for case in map(json.loads, ROWS.read_text().splitlines())
}
STAGE: Final = "18-spoke2-guest-override"
SETUP, TAKE_OVER, LEASE_OVER, OFF, AFTER_OFF, UI_LOCAL = CASES


def at(case: str, octet: int, prefix: int = 24) -> IPv4Interface:
    first = "10.1" if case == UI_LOCAL else "10.142"
    return IPv4Interface(f"{first}.{octet}.1/{prefix}")


def lease(seconds: int) -> DhcpServer:
    return DhcpServer(mode="server", lease=timedelta(seconds=seconds))


def wire_of(case: str) -> tuple[EdgeWire, Names]:
    wire, names = edge_at(STAGE, "ut1-spoke-2")

    def rows(found: list[Json]) -> Callable[[Row], None]:
        def change(modules: Row) -> None:
            modules["deviceSettings"]["data"]["lan"]["networks"] = found

        return change

    assert wire.profile is not None
    profile = edited(wire.profile, rows(CASES[case]["profile"]))
    edge = edited(wire, rows(CASES[case]["edge"]))
    return dataclasses.replace(edge, profile=profile), names


CAMS: Final = LocalVlan(
    name="cams",
    address=at(TAKE_OVER, 40, 26),
    pool=Pool(start=10, size=20),
    dhcp=lease(14400),
    advertise=True,
)
GUEST: Final = VlanOverride(
    address=at(TAKE_OVER, 20), dhcp=lease(14400), advertise=True
)
type _Read = tuple[set[int], dict[int, VlanOverride], dict[int, LocalVlan]]
EDGE_ONLY: Final = LocalVlan(name="edgeonly", address=at(UI_LOCAL, 50), advertise=True)
READ: Final[dict[str, _Read]] = {
    SETUP: ({1, 10, 20}, {}, {}),
    TAKE_OVER: ({1, 10}, {20: GUEST}, {40: CAMS}),
    LEASE_OVER: ({1, 10}, {20: GUEST}, {40: CAMS}),
    OFF: ({1, 10, 20}, {}, {40: CAMS}),
    AFTER_OFF: ({1, 10, 20}, {}, {40: CAMS}),
    UI_LOCAL: ({10, 20}, {}, {50: EDGE_ONLY}),
}


@pytest.mark.parametrize("case", READ)
def test_a_captured_edge_reads_its_vlans_overrides_and_local_vlans(case: str) -> None:
    wire, names = wire_of(case)
    inherited, taken_over, local = READ[case]
    assert readable(EdgeLan(wire, names).addresses) == {
        i: EdgeVlan(address=at(case, i)) for i in inherited
    }
    assert readable_keys(EdgeLan(wire, names).networks.taken) == taken_over
    assert readable_keys(EdgeLan(wire, names).networks.local) == local


def put_all(
    wire: EdgeWire,
    vlans: dict[int, EdgeVlan],
    taken_over: dict[int, VlanOverride],
    local: dict[int, LocalVlan],
) -> EdgeWire:
    ctx = desired_at(STAGE)
    wire = EDGE_VLANS_PUT.put(wire, vlans, ctx)
    wire = EDGE_OVERRIDES_PUT.put(wire, EdgeOverrides(vlans=taken_over), ctx)
    return EDGE_LOCAL_VLANS_PUT.put(wire, local, ctx)


def dns_turned[V: VlanOverride](vlans: Mapping[int, V]) -> dict[int, V]:
    return {
        vlan_id: vlan.model_copy(update={"dns_proxy": not vlan.dns_proxy})
        for vlan_id, vlan in vlans.items()
    }


def rows_by_id(wire: EdgeWire) -> dict[Json, Row]:
    return {row["vlanId"]: row for row in networks(wire)}


@pytest.mark.parametrize("case", READ)
def test_a_setting_changed_and_changed_back_restores_each_captured_row(
    case: str,
) -> None:
    wire, names = wire_of(case)
    vlans = readable(EdgeLan(wire, names).addresses)
    _, taken_over, local = READ[case]
    turned = put_all(wire, vlans, dns_turned(taken_over), dns_turned(local))
    assert (rows_by_id(turned) != rows_by_id(wire)) is bool(taken_over or local)
    assert rows_by_id(put_all(turned, vlans, taken_over, local)) == rows_by_id(wire)


def test_an_unchanged_vlan_keeps_its_row_while_another_is_written() -> None:
    wire, names = wire_of(TAKE_OVER)
    unused: Changes = {("ospf", "area"): 7, ("v6Detail", "advertise"): "kept"}
    stored = with_vlan_row(with_vlan_row(wire, 20, unused), 40, unused)
    vlans = readable(EdgeLan(stored, names).addresses)
    before = rows_by_id(stored)
    written = rows_by_id(put_all(stored, vlans, dns_turned({20: GUEST}), {40: CAMS}))
    assert written[20] != before[20]
    assert written[40] == before[40]
    written = rows_by_id(put_all(stored, vlans, {20: GUEST}, dns_turned({40: CAMS})))
    assert written[20] == before[20]
    assert written[40] != before[40]


def test_an_edges_own_vlan_without_an_ipv6_block_gets_a_new_vlans_prefix() -> None:
    wire, names = wire_of(TAKE_OVER)
    stored = with_vlan_row(wire, 40, {("v6Detail",): ABSENT})
    vlans = readable(EdgeLan(stored, names).addresses)
    written = put_all(stored, vlans, {20: GUEST}, dns_turned({40: CAMS}))
    v6 = rows_by_id(written)[40]["v6Detail"]
    assert v6["addressing"]["cidrPrefix"] == 64


def test_a_take_over_writes_the_row_the_api_stored() -> None:
    wire, names = wire_of(SETUP)
    vlans = readable(EdgeLan(wire, names).addresses)
    del vlans[20]
    written = rows_by_id(put_all(wire, vlans, {20: GUEST}, {40: CAMS}))
    stored = rows_by_id(wire_of(TAKE_OVER)[0])
    assert written[20] == stored[20]
    ui_shape = copy.deepcopy(stored[40])
    ui_shape["v6Detail"]["addressing"]["cidrPrefix"] = 64
    assert written[40] == ui_shape


def test_an_override_off_writes_the_row_the_api_stored() -> None:
    wire, names = wire_of(LEASE_OVER)
    vlans = readable(EdgeLan(wire, names).addresses) | {
        20: EdgeVlan(address=at(OFF, 20))
    }
    written = rows_by_id(put_all(wire, vlans, {}, {40: CAMS}))
    assert written == rows_by_id(wire_of(OFF)[0])


def test_an_override_with_a_child_flag_off_is_still_an_override() -> None:
    wire, names = wire_of(TAKE_OVER)

    def child_off(modules: Row) -> None:
        for row in modules["deviceSettings"]["data"]["lan"]["networks"]:
            if row["vlanId"] == 20:
                row["dhcp"]["override"] = False

    found = EdgeLan(edited(wire, child_off), names).networks.taken
    assert readable_keys(found) == {20: GUEST}


def with_vlan_row(wire: EdgeWire, vlan_id: int, changes: Changes) -> EdgeWire:
    def change(modules: Row) -> None:
        rows = modules["deviceSettings"]["data"]["lan"]["networks"]
        (stored,) = (row for row in rows if row["vlanId"] == vlan_id)
        rows[rows.index(stored)] = with_values(stored, changes)

    changed = edited(wire, change)
    assert networks(changed) != networks(wire)
    return changed


OSPF_OFF: Final[dict[str, Changes]] = {
    "area": {("ospf", "area"): 7},
    "only the flag": {("ospf",): {"override": True}},
    "flag off": {("ospf", "override"): False},
    "no flag": {("ospf", "override"): ABSENT},
    "no block": {("ospf",): ABSENT},
    "null block": {("ospf",): None},
}


UNUSED_DHCP: Final[dict[str, Changes]] = {
    "lease": {("dhcp", "leaseTimeSeconds"): 3600},
    "no lease": {("dhcp", "leaseTimeSeconds"): ABSENT},
    "options": {("dhcp", "options"): [{"option": 15, "type": "x", "value": ["y"]}]},
    "no options": {("dhcp", "options"): ABSENT},
}
RELAYS: Final[Changes] = {
    ("dhcp", "dhcpRelay"): {"servers": ["192.0.2.9"], "sourceFromSecondaryIp": False},
}
NOT_SERVED: Final[Mapping[str, tuple[Changes, Dhcp]]] = {
    "off": ({("dhcp", "enabled"): False}, DhcpOff(mode="off")),
    "relay": (RELAYS, DhcpRelay(mode="relay", servers=(IPv4Address("192.0.2.9"),))),
}


@pytest.mark.parametrize("changes", UNUSED_DHCP.values(), ids=UNUSED_DHCP)
@pytest.mark.parametrize("mode", NOT_SERVED)
def test_vlans_without_a_dhcp_server_read_whatever_its_unused_settings_are(
    mode: str, changes: Changes
) -> None:
    wire, names = wire_of(TAKE_OVER)
    turned, dhcp = NOT_SERVED[mode]
    for vlan_id in (20, 40):
        wire = with_vlan_row(wire, vlan_id, {**turned, **changes})
    found = EdgeLan(wire, names).networks
    assert readable_keys(found.taken) == {20: GUEST.model_copy(update={"dhcp": dhcp})}
    assert readable_keys(found.local) == {40: CAMS.model_copy(update={"dhcp": dhcp})}


@pytest.mark.parametrize("changes", OSPF_OFF.values(), ids=OSPF_OFF)
def test_an_override_that_differs_only_in_unused_ospf_keys_reads(
    changes: Changes,
) -> None:
    wire, names = wire_of(TAKE_OVER)
    changed = with_vlan_row(wire, 20, changes)
    assert readable_keys(EdgeLan(changed, names).networks.taken) == {20: GUEST}


@pytest.mark.parametrize("value", [ABSENT, None, False], ids=repr)
@pytest.mark.parametrize("vlan_id", [20, 40], ids=["taken over", "local"])
def test_the_save_marker_of_an_edges_own_vlan_row_is_not_compared(
    vlan_id: int, value: Value
) -> None:
    wire, names = wire_of(TAKE_OVER)
    marker: Changes = {("angularUpdate",): value}
    found = EdgeLan(with_vlan_row(wire, vlan_id, marker), names).networks
    assert readable_keys(found.taken) == {20: GUEST}
    assert readable_keys(found.local) == {40: CAMS}
    differing: Changes = {**marker, ("description",): "lobby"}
    found = EdgeLan(with_vlan_row(wire, vlan_id, differing), names).networks
    held = readable(found.taken if vlan_id == 20 else found.local)
    (reason,) = (v.reason for v in held.values() if isinstance(v, Unrepresentable))
    assert 'description is "lobby"' in reason


def test_an_override_unlike_its_take_over_holds_only_that_vlan() -> None:
    wire, names = wire_of(TAKE_OVER)

    def renamed(modules: Row) -> None:
        for row in modules["deviceSettings"]["data"]["lan"]["networks"]:
            if row["vlanId"] == 20:
                row["name"] = "lobby"

    found = readable(EdgeLan(edited(wire, renamed), names).networks.taken)
    assert found == {
        20: Unrepresentable(
            'VLAN 20 (guest): name is "lobby", not "guest"; an override that'
            " changes it is not supported yet"
        )
    }
    assert readable_keys(EdgeLan(edited(wire, renamed), names).networks.local) == {
        40: CAMS
    }


def test_vlan_overrides_that_cannot_be_read_at_all_hold_every_override() -> None:
    wire, names = wire_of(TAKE_OVER)
    found = EDGE_OVERRIDES.read(dataclasses.replace(wire, profile=None), names)
    assert found == FieldRead(Unrepresentable("the edge has no profile"), {})


@pytest.mark.parametrize(
    ("vlan_id", "name", "reason"),
    [
        (40, "doors", "local VLAN 40 is listed twice: as cams and as doors"),
        (
            41,
            "Cams",
            (
                "local VLAN 40 and local VLAN 41 are both named cams in Global Segment;"
                " give each its own name"
            ),
        ),
    ],
    ids=["one ID", "one name"],
)
def test_two_local_vlans_with_one_id_or_name_hold_the_local_vlans(
    vlan_id: int, name: str, reason: str
) -> None:
    wire, names = wire_of(TAKE_OVER)

    def second(modules: Row) -> None:
        rows = modules["deviceSettings"]["data"]["lan"]["networks"]
        (cams,) = (row for row in rows if row["vlanId"] == 40)
        rows.append(copy.deepcopy(cams) | {"vlanId": vlan_id, "name": name})

    found = EdgeLan(edited(wire, second), names).networks
    assert found.local == Unrepresentable(reason)
    assert readable_keys(found.taken) == {20: GUEST}
