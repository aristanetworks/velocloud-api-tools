import copy
import dataclasses
import json
from collections.abc import Callable
from ipaddress import IPv4Address, IPv4Interface
from typing import Final, TypedDict

import pytest
from fake_vco_seed import Row
from fill_helpers import row_named
from lab_stages import LAB, edge_at, edited, readable
from port_settings import (
    ROLE_KEYS,
    SETTING_CASES,
    SETTING_IDS,
    SettingCase,
    source_check,
    stating,
    with_case,
)
from put_context import desired_at, taking_over, written_at
from put_frames import data_of
from pyvelo.core.json import ABSENT, Json, Value, dig
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.edge_lan import EdgeLan
from pyvelo.manage.bindings.helpers import rows_at
from pyvelo.manage.bindings.interface_rows import wire_overlay
from pyvelo.manage.bindings.override_rows import (
    override_row,
    read_override,
    with_vnf_insertion,
)
from pyvelo.manage.bindings.puts import EDGE_OVERRIDES_PUT
from pyvelo.manage.bindings.wan_links_get import WAN_LINKS, read_link
from pyvelo.manage.model.common import lan_ports
from pyvelo.manage.model.edge import Edge
from pyvelo.manage.model.edge_overrides import (
    AnyRoutedOverride,
    EdgeInterface,
    EdgeOverrides,
    PortOverride,
    RoutedLanOverride,
    RoutedOverride,
    RoutedWanOverride,
)
from pyvelo.manage.model.wan_link import WanLink
from pyvelo.manage.read import Observation, read_edge
from pyvelo.manage.snapshot import EdgeWire, ProfileWire
from pyvelo.wire.fills import completed, completed_edge, newest_fill
from row_values import Changes, with_values

STAGE: Final = "05-hub-edge-ge4-bgp"


class UiTakeover(TypedDict):
    family: str
    port: str
    profile: dict[str, Json]
    ui: dict[str, Json]


UI_TAKEOVERS: Final[list[UiTakeover]] = [
    json.loads(line)
    for line in (LAB / "overrides" / "ui_takeover.jsonl").read_text().splitlines()
]
UI_ADDRESSED: Final = json.loads(
    (LAB / "overrides" / "ui_takeover_addressed.jsonl").read_text()
)
UI_USER_OVERLAY: Final = json.loads(
    (LAB / "overrides" / "ui_user_overlay.jsonl").read_text()
)
UI_WAN_DHCP: Final = RoutedWanOverride(mode="wan", addressing="dhcp", advertise=False)
USER_DEFINED: Final = UI_WAN_DHCP.model_copy(update={"overlay": "user_defined"})
LAN_STATIC: Final = RoutedLanOverride(
    mode="lan",
    addressing="static",
    advertise=True,
    segment="Global Segment",
    address=IPv4Interface("10.141.3.1/24"),
)
UNUSABLE_LLDP: Final = "port GE3: l2.lldp of the profile's row is no object"
HUB_GE4: Final = EdgeInterface(address=IPv4Interface("192.0.2.2/30"))


def device_settings(wire: EdgeWire | ProfileWire) -> Row:
    return data_of(wire, "deviceSettings")


def routed(wire: EdgeWire, port: str) -> Row:
    return row_named(device_settings(wire)["routedInterfaces"], port)


def profile_routed(wire: EdgeWire, port: str) -> Row:
    assert wire.profile is not None
    blocks = device_settings(wire.profile)["models"]
    return row_named(blocks["edge6X0"]["routedInterfaces"], port)


def in_profile(wire: EdgeWire, port: str, change: Callable[[Row], None]) -> EdgeWire:
    assert wire.profile is not None

    def changed(modules: Row) -> None:
        blocks = modules["deviceSettings"]["data"]["models"]
        change(row_named(blocks["edge6X0"]["routedInterfaces"], port))

    return dataclasses.replace(wire, profile=edited(wire.profile, changed))


def change(row: Row, changes: Changes) -> None:
    changed = with_values(row, changes)
    row.clear()
    row.update(changed)


def ge5_static_in_profile(wire: EdgeWire) -> EdgeWire:
    return in_profile(wire, "GE5", lambda row: row["addressing"].update(type="STATIC"))


def read_back(wire: EdgeWire) -> Observation:
    return read_edge(wire, edge_at(STAGE, "ut1-hub-1")[1])


def edge_in(observed: Observation) -> Edge:
    assert isinstance(observed.value, Edge)
    return observed.value


def hub() -> tuple[EdgeWire, Edge]:
    wire = ge5_static_in_profile(edge_at(STAGE, "ut1-hub-1")[0])
    observed = read_back(wire)
    assert observed.held == {}
    return wire, edge_in(observed)


@pytest.mark.parametrize(
    "case", UI_TAKEOVERS, ids=[f"{c['family']}-{c['port']}" for c in UI_TAKEOVERS]
)
def test_a_ui_take_over_reads_and_is_rebuilt_as_the_ui_wrote_it(
    case: UiTakeover,
) -> None:
    of = lan_ports(case["family"])[case["port"]].type
    found = read_override("port", case["ui"], case["profile"], {}, of=of)
    assert found == UI_WAN_DHCP
    assert isinstance(found, RoutedOverride)
    for stored in (case["ui"], {}):
        built = override_row(case["profile"], found, -1, of=of, stored=stored)
        assert with_vnf_insertion(built, case["family"]) == case["ui"]


def test_an_addressed_ui_take_over_reads_and_is_rebuilt() -> None:
    profile, ui = UI_ADDRESSED["profile"], UI_ADDRESSED["ui"]
    found = read_override("port", ui, profile, {0: "Global Segment"}, of="wired")
    assert found == RoutedLanOverride(
        mode="lan",
        addressing="static",
        advertise=True,
        segment="Global Segment",
        address=IPv4Interface("192.0.2.6/30"),
        gateway=IPv4Address("192.0.2.5"),
    )
    assert isinstance(found, RoutedOverride)
    assert override_row(profile, found, 0, of="wired", stored=ui) == ui


def test_a_ui_user_defined_overlay_reads_and_is_rebuilt_with_its_link() -> None:
    profile, ui = UI_USER_OVERLAY["profile"], UI_USER_OVERLAY["ui"]
    found = read_override("port", ui, profile, {}, of="wired")
    assert found == USER_DEFINED
    assert isinstance(found, RoutedOverride)
    assert override_row(profile, found, -1, of="wired", stored=ui) == ui
    link = read_link(UI_USER_OVERLAY["link"])
    assert not isinstance(link, Unrepresentable)
    assert link[1].interfaces == ("GE3",)


def test_an_addressed_take_over_with_null_dhcp_options_reads() -> None:
    profile, ui = UI_ADDRESSED["profile"], copy.deepcopy(UI_ADDRESSED["ui"])
    ui["dhcpServer"]["options"] = None
    found = read_override("port", ui, profile, {0: "Global Segment"}, of="wired")
    assert isinstance(found, RoutedOverride)


V6_DHCP_OF_A_LATER_SAVE: Final = {
    "ip": None,
    "options": None,
    "prefixDelegation": {"enabled": True, "pdlist": []},
}


def test_a_static_override_has_the_dhcp_keys_of_the_uis_first_and_later_save() -> None:
    wire, edge = hub()
    first = written_at(STAGE, wire, taking_over(edge, GE3=LAN_STATIC))
    moved = LAN_STATIC.model_copy(update={"address": IPv4Interface("192.0.2.6/30")})
    later = written_at(STAGE, first, taking_over(edge, GE3=moved))
    server = UI_ADDRESSED["ui"]["dhcpServer"]
    v6 = {
        k: v
        for k, v in UI_ADDRESSED["ui"]["v6Detail"]["dhcpServer"].items()
        if k not in V6_DHCP_OF_A_LATER_SAVE
    }
    row = routed(first, "GE3")
    assert row["dhcpServer"] == server | {"options": None}
    assert row["v6Detail"]["dhcpServer"] == v6
    row = routed(later, "GE3")
    assert row["dhcpServer"] == server | {"options": []}
    assert row["v6Detail"]["dhcpServer"] == v6 | V6_DHCP_OF_A_LATER_SAVE
    for wire_now, port in ((first, LAN_STATIC), (later, moved)):
        assert edge_in(read_back(wire_now)).port_overrides == {"GE3": port}


P1_CASES: Final = {
    "lan-static-over-wan-dhcp": ("GE3", LAN_STATIC),
    "wan-dhcp-over-lan-static": ("GE4", UI_WAN_DHCP),
    "dhcp-over-wan-static": ("GE5", UI_WAN_DHCP),
    "user-defined-over-lan-static": ("GE4", USER_DEFINED),
}
WIRE_OVERLAYS: Final = {
    "DISABLED": LAN_STATIC,
    "AUTO_DISCOVERED": UI_WAN_DHCP,
    "USER_DEFINED": USER_DEFINED,
}


@pytest.mark.parametrize(("port", "override"), P1_CASES.values(), ids=P1_CASES)
def test_an_override_reads_back_as_written(
    port: str, override: AnyRoutedOverride
) -> None:
    wire, edge = hub()
    after = written_at(STAGE, wire, taking_over(edge, **{port: override}))
    observed = read_back(after)
    assert observed.held == {}
    assert edge_in(observed).port_overrides == {port: override}
    assert port not in edge_in(observed).interfaces
    row = routed(after, port)
    assert row["override"] is True
    stated = WIRE_OVERLAYS[row["wanOverlay"]]
    assert wire_overlay(stated) == wire_overlay(override)
    assert row["v6Detail"]["wanOverlay"] == (
        "DISABLED" if override.mode == "lan" else "AUTO_DISCOVERED"
    )
    assert row["segmentId"] == (0 if override.mode == "lan" else -1)


def test_an_override_turned_off_writes_the_profile_row_with_the_edge_address() -> None:
    wire, edge = hub()
    overridden = written_at(STAGE, wire, taking_over(edge, GE4=UI_WAN_DHCP))
    given_back = written_at(STAGE, overridden, edge)
    expected = copy.deepcopy(profile_routed(wire, "GE4"))
    expected["override"] = False
    expected["addressing"] |= {
        "cidrIp": "192.0.2.2",
        "cidrPrefix": 30,
        "netmask": "255.255.255.252",
        "gateway": None,
    }
    assert routed(given_back, "GE4") == expected
    observed = read_back(given_back)
    assert observed.held == {}
    assert edge_in(observed).interfaces["GE4"] == HUB_GE4
    assert edge_in(observed).overrides is None


def pppoe_ge5(wire: EdgeWire) -> EdgeWire:
    ui: Row = override_row(
        profile_routed(wire, "GE5"), UI_WAN_DHCP, -1, of="wired", stored={}
    )
    ui["addressing"]["type"] = "PPPOE"

    def held(modules: Row) -> None:
        rows = modules["deviceSettings"]["data"]["routedInterfaces"]
        rows[rows.index(row_named(rows, "GE5"))] = ui

    return edited(wire, held)


def test_a_held_override_is_left_as_it_is_while_another_port_is_written() -> None:
    wire, edge = hub()
    held = pppoe_ge5(wire)
    observed = read_back(held)
    assert set(observed.held) == {
        ("interfaces", "GE5"),
        ("overrides", "interfaces", "GE5"),
    }
    after = written_at(STAGE, held, taking_over(edge, GE3=LAN_STATIC))
    assert routed(after, "GE5") == routed(held, "GE5")
    assert edge_in(read_back(after)).port_overrides == {"GE3": LAN_STATIC}


@pytest.mark.parametrize(
    "check",
    [source_check("LOOSE", trusted=False), source_check("SPECIFIC", trusted=True)],
    ids=["untrusted loose", "trusted specific"],
)
def test_an_unchanged_override_keeps_its_row_while_another_port_is_written(
    check: Changes,
) -> None:
    wire, edge = hub()
    value = taking_over(edge, GE3=LAN_STATIC)
    unused: Changes = {
        ("l2", "speed"): "1G",
        ("l2", "losDetection"): False,
        **check,
        ("v6Detail", "natDirect"): "kept",
    }

    def as_the_ui_left_it(modules: Row) -> None:
        row = routed_in(modules, "GE3")
        row |= with_values(row, unused)

    stored = edited(written_at(STAGE, wire, value), as_the_ui_left_it)
    assert edge_in(read_back(stored)) == value
    moved = EdgeInterface(
        address=IPv4Interface("192.0.2.130/30"), gateway=IPv4Address("192.0.2.129")
    )
    interfaces = {**value.interfaces, "GE4": moved}
    after = written_at(
        STAGE, stored, value.model_copy(update={"interfaces": interfaces})
    )
    assert routed(after, "GE4")["addressing"]["cidrIp"] == "192.0.2.130"
    assert routed(after, "GE3") == routed(stored, "GE3")


def test_a_static_override_needs_its_address_to_read() -> None:
    wire, edge = hub()
    after = written_at(STAGE, wire, taking_over(edge, GE3=LAN_STATIC))
    routed(after, "GE3")["addressing"] |= {
        "cidrIp": None,
        "cidrPrefix": None,
        "netmask": None,
    }
    found = readable(EdgeLan(after, edge_at(STAGE, "ut1-hub-1")[1]).ports)
    assert isinstance(found["GE3"], Unrepresentable)
    assert "a static port needs an address" in found["GE3"].reason


def test_the_fill_adds_nothing_to_an_override_row_the_put_builds() -> None:
    fill = newest_fill()
    wire, _ = hub()
    assert wire.profile is not None
    profile = completed("deviceSettings", device_settings(wire.profile), fill)
    made = row_named(rows_at(profile, "models", "edge6X0", "routedInterfaces"), "GE3")
    built = override_row(made, LAN_STATIC, 0, of="wired", stored={})
    as_inherited: dict[str, Json] = {**built, "override": False}
    data: dict[str, Json] = {"routedInterfaces": [as_inherited]}
    assert completed_edge("deviceSettings", data, profile, fill) == data


def test_the_fill_leaves_a_held_override_row_as_it_is() -> None:
    wire, _ = hub()
    assert wire.profile is not None
    held = routed(pppoe_ge5(wire), "GE5")
    del held["multicast"]
    data: dict[str, Json] = {"routedInterfaces": [held]}
    profile = device_settings(wire.profile)
    assert completed_edge("deviceSettings", data, profile, newest_fill()) == data


def test_edge_interfaces_hold_a_port_whose_take_over_is_held() -> None:
    wire, _ = hub()
    found = EdgeLan(pppoe_ge5(wire), edge_at(STAGE, "ut1-hub-1")[1]).interfaces
    assert isinstance(found, dict)
    held = found["GE5"]
    assert isinstance(held, Unrepresentable)
    assert held.reason == (
        'port GE5 is taken over: port GE5: addressing.type "PPPOE" is not supported yet'
    )


UNSUPPORTED_ROWS: Final[dict[str, tuple[dict[str, Json], str]]] = {
    "vlan-tag": ({"vlanId": 10}, "a VLAN tag (vlanId 10) is not supported yet"),
    "subinterfaces": (
        {"subinterfaces": [{}]},
        "a port with subinterfaces is not supported yet",
    ),
    "flag": ({"disableV6": False}, "disableV6 is false, not true"),
    "overlay": (
        {"wanOverlay": "SOMETHING"},
        'wanOverlay "SOMETHING" is not supported yet',
    ),
}


@pytest.mark.parametrize(
    ("keys", "reason"), UNSUPPORTED_ROWS.values(), ids=UNSUPPORTED_ROWS
)
def test_a_take_over_the_model_cannot_state_holds_its_port(
    keys: dict[str, Json], reason: str
) -> None:
    wire, edge = hub()
    after = written_at(STAGE, wire, taking_over(edge, GE3=LAN_STATIC))
    routed(after, "GE3").update(keys)
    found = readable(EdgeLan(after, edge_at(STAGE, "ut1-hub-1")[1]).ports)
    assert isinstance(held := found["GE3"], Unrepresentable)
    assert reason in held.reason


FILLER_ROWS: Final[dict[str, Changes]] = {
    "stated": {("l2", "losDetection"): False, ("l2", "probeInterval"): "3"},
    "idle": {("l2", "speed"): "1G", ("rpf",): "LOOSE", ("ospf", "area"): 7},
    "trusted": source_check("SPECIFIC", trusted=True),
    "empty description": {("description",): ""},
    "timer": {("multicast", "pimHelloTimerSeconds"): 30},
    "absent": {("pingResponse",): ABSENT, ("trusted",): None, ("multicast",): ABSENT},
    "no gateway": {("addressing", "gateway"): ABSENT},
}


def ge3_taken_over(changes: Changes) -> Read[PortOverride]:
    wire, edge = hub()
    after = written_at(STAGE, wire, taking_over(edge, GE3=LAN_STATIC))
    row = routed(after, "GE3")
    before = copy.deepcopy(row)
    change(row, changes)
    assert row != before
    return readable(EdgeLan(after, edge_at(STAGE, "ut1-hub-1")[1]).ports)["GE3"]


@pytest.mark.parametrize("changes", FILLER_ROWS.values(), ids=FILLER_ROWS)
def test_an_override_that_differs_only_in_keys_without_effect_reads(
    changes: Changes,
) -> None:
    assert ge3_taken_over(changes) == LAN_STATIC


def test_an_override_without_the_unused_keys_its_profile_row_holds_reads() -> None:
    wire, edge = hub()
    after = written_at(STAGE, wire, taking_over(edge, GE3=LAN_STATIC))
    assert "losDetection" not in routed(after, "GE3")["l2"]
    filler: Row = {"losDetection": False, "probeInterval": "3"}
    after = in_profile(after, "GE3", lambda row: row["l2"].update(filler))
    found = readable(EdgeLan(after, edge_at(STAGE, "ut1-hub-1")[1]).ports)
    assert found["GE3"] == LAN_STATIC


def test_an_override_without_the_dhcp_server_its_profile_row_has_off_reads() -> None:
    wire, edge = hub()
    server: Row = {"enabled": False, "leaseTimeSeconds": 7200, "numDhcpAddr": 99}
    wire = in_profile(wire, "GE3", lambda row: row.update(dhcpServer=server))
    after = written_at(STAGE, wire, taking_over(edge, GE3=LAN_STATIC))
    del routed(after, "GE3")["dhcpServer"]
    found = readable(EdgeLan(after, edge_at(STAGE, "ut1-hub-1")[1]).ports)
    assert found["GE3"] == LAN_STATIC


def test_an_addressed_override_without_a_netmask_is_held() -> None:
    found = ge3_taken_over({("addressing", "netmask"): ABSENT})
    assert found == Unrepresentable("port GE3: netmask is None, not 255.255.255.0")


def test_an_override_with_loss_detection_on_is_held() -> None:
    found = ge3_taken_over({("l2", "losDetection"): True})
    assert isinstance(found, Unrepresentable)
    assert "l2.losDetection is true, not false" in found.reason


def test_a_lan_override_without_advertise_reads_as_not_advertised() -> None:
    found = ge3_taken_over({("advertise",): ABSENT})
    assert found == LAN_STATIC.model_copy(update={"advertise": False})


def test_an_override_whose_advertise_is_no_boolean_is_held() -> None:
    found = ge3_taken_over({("advertise",): "no"})
    assert isinstance(found, Unrepresentable)
    assert found.reason == 'port GE3: advertise is "no", not true or false'


def test_an_override_with_an_unknown_reverse_path_forwarding_is_held() -> None:
    found = ge3_taken_over({("trusted",): True, ("rpf",): "STRICT"})
    assert found == Unrepresentable(
        'port GE3: rpf is "STRICT", not "SPECIFIC", "LOOSE" or "DISABLED"'
    )


def test_an_override_without_nat_direct_is_held() -> None:
    assert ge3_taken_over({("natDirect",): ABSENT}) == Unrepresentable(
        "port GE3: natDirect is absent, not true or false"
    )


def ge3_read(wire: EdgeWire) -> Read[PortOverride]:
    return readable(EdgeLan(wire, edge_at(STAGE, "ut1-hub-1")[1]).ports)["GE3"]


@pytest.mark.parametrize("port", [LAN_STATIC, UI_WAN_DHCP], ids=["lan", "wan"])
@pytest.mark.parametrize("case", SETTING_CASES, ids=SETTING_IDS)
def test_an_override_setting_reads_back_as_written(
    port: AnyRoutedOverride, case: SettingCase
) -> None:
    wire, edge = hub()
    stated = with_case(port, case)
    after = written_at(STAGE, wire, taking_over(edge, GE3=stated))
    row = routed(after, "GE3")
    assert {path: dig(row, *path) for path in case.wire} == case.wire
    assert ge3_read(after) == stated


PROFILE_SETTINGS: Final[Changes] = {
    ("trusted",): True,
    ("rpf",): "LOOSE",
    ("dnsProxy",): True,
    ("pingResponse",): False,
    ("l2", "lldp"): {"enabled": True},
    ("description",): "of the profile",
    ("natDirect",): False,
    ("edgeToEdgeEncryption",): False,
    ("underlayAccounting",): False,
}


def test_an_override_does_not_take_the_profiles_settings() -> None:
    wire, edge = hub()
    wire = in_profile(
        wire, "GE3", lambda row: row.update(with_values(row, PROFILE_SETTINGS))
    )
    after = written_at(STAGE, wire, taking_over(edge, GE3=UI_WAN_DHCP))
    row = routed(after, "GE3")
    assert {path: dig(row, *path) for path in PROFILE_SETTINGS} == {
        ("trusted",): False,
        ("rpf",): "SPECIFIC",
        ("dnsProxy",): False,
        ("pingResponse",): True,
        ("l2", "lldp"): {"enabled": False},
        ("description",): None,
        ("natDirect",): True,
        ("edgeToEdgeEncryption",): True,
        ("underlayAccounting",): True,
    }
    assert ge3_read(after) == UI_WAN_DHCP


@pytest.mark.parametrize("stored", ["", "of the edge"])
@pytest.mark.parametrize("inherited", [ABSENT, "", "of the profile"])
@pytest.mark.parametrize("stated", ["", "to the core"])
def test_an_override_holds_a_description_only_when_it_states_one(
    stated: str, inherited: Value, stored: str
) -> None:
    wire, edge = hub()
    wire = in_profile(
        wire, "GE3", lambda row: change(row, {("description",): inherited})
    )
    before = taking_over(edge, GE3=stating(UI_WAN_DHCP, description=stored))
    port = stating(UI_WAN_DHCP, description=stated)
    after = written_at(
        STAGE, written_at(STAGE, wire, before), taking_over(edge, GE3=port)
    )
    row = routed(after, "GE3")
    assert row.get("description", ABSENT) == (stated or ABSENT)
    assert ge3_read(after) == port


def test_an_overrides_role_change_moves_the_settings_the_file_leaves_out() -> None:
    wire, edge = hub()
    lan = stating(LAN_STATIC, edge_to_edge_encryption=True)
    taken = written_at(STAGE, wire, taking_over(edge, GE3=lan))
    wan = stating(UI_WAN_DHCP, nat_direct=False)
    after = written_at(STAGE, taken, taking_over(edge, GE3=wan))
    row = routed(after, "GE3")
    assert [row[key] for key in ROLE_KEYS] == [False, True, True]
    assert ge3_read(after) == wan


PASSPHRASE: Final = ("ospf", "authPassphrase")
OSPF: Final[Changes] = {("ospf", "enabled"): True, PASSPHRASE: ""}
OTHER_SECRETS: Final[dict[str, tuple[Changes, Changes, str]]] = {
    "of both rows": (
        {**OSPF, PASSPHRASE: "s3cret-profile"},
        {**OSPF, PASSPHRASE: "s3cret-edge"},
        "port GE3: ospf.authPassphrase differs (secret); an override that",
    ),
    "of the edge's row": (
        OSPF,
        {**OSPF, PASSPHRASE: "s3cret-edge"},
        "port GE3: ospf.authPassphrase differs (secret); an override that",
    ),
    "of PPPoE": (
        {},
        {("addressing", "password"): "s3cret-edge"},
        "port GE3: addressing.password differs (secret); an override that",
    ),
    "in a block of the edge's row": (
        {},
        {("cellular",): {"password": "s3cret-edge", "username": "sim"}},
        "port GE3: cellular.password differs (secret); an override that",
    ),
}


@pytest.mark.parametrize(
    ("inherited", "stored", "reason"), OTHER_SECRETS.values(), ids=OTHER_SECRETS
)
def test_an_override_with_another_secret_is_held_without_showing_it(
    inherited: Changes, stored: Changes, reason: str
) -> None:
    wire, edge = hub()
    after = written_at(STAGE, wire, taking_over(edge, GE3=LAN_STATIC))
    change(routed(after, "GE3"), {**inherited, **stored})
    after = in_profile(after, "GE3", lambda row: change(row, inherited))
    held = ge3_read(after)
    assert isinstance(held, Unrepresentable)
    assert reason in held.reason
    assert "s3cret" not in held.reason


UNTAKEABLE: Final[dict[str, tuple[str, dict[str, Json], str]]] = {
    "vlan-tag": (
        "GE3",
        {"vlanId": 10},
        "port GE3: a VLAN tag (vlanId 10) is not supported yet",
    ),
    "subinterfaces": (
        "GE3",
        {"subinterfaces": [{}]},
        "port GE3: a port with subinterfaces is not supported yet",
    ),
}


@pytest.mark.parametrize(
    ("port", "keys", "reason"), UNTAKEABLE.values(), ids=UNTAKEABLE
)
def test_the_put_refuses_a_take_over_the_ui_cannot_make(
    port: str, keys: dict[str, Json], reason: str
) -> None:
    wire = in_profile(hub()[0], port, lambda row: row.update(keys))
    with pytest.raises(PutError) as refused:
        EDGE_OVERRIDES_PUT.put(
            wire, EdgeOverrides(interfaces={port: UI_WAN_DHCP}), desired_at(STAGE)
        )
    assert str(refused.value) == reason


def test_an_override_over_a_profile_row_with_unusable_lldp_is_held() -> None:
    wire, edge = hub()
    after = written_at(STAGE, wire, taking_over(edge, GE3=LAN_STATIC))
    after = in_profile(after, "GE3", lambda row: row["l2"].update(lldp=True))
    assert ge3_read(after) == Unrepresentable(UNUSABLE_LLDP)


def test_a_take_over_of_a_profile_row_with_unusable_lldp_is_not_written() -> None:
    made = with_values(profile_routed(hub()[0], "GE3"), {("l2", "lldp"): True})
    with pytest.raises(PutError) as refused:
        _ = override_row(made, UI_WAN_DHCP, -1, of="wired", stored={})
    assert str(refused.value) == UNUSABLE_LLDP


def serving_dhcp_on_ge4(wire: EdgeWire) -> EdgeWire:
    def serve(modules: Row) -> None:
        row = routed_in(modules, "GE4")
        row["dhcpServer"] |= {"enabled": True, "numDhcpAddr": 1}
        row["dhcpServer"]["dhcpRelay"] = {"enabled": False, "servers": []}
        row["v6Detail"]["dhcpServer"] = {"enabled": True, "numDhcpAddr": 5}

    return edited(wire, serve)


def routed_in(modules: Row, port: str) -> Row:
    return row_named(modules["deviceSettings"]["data"]["routedInterfaces"], port)


def test_the_edge_dhcp_server_survives_a_take_over_and_a_give_back() -> None:
    wire, edge = hub()
    serving = serving_dhcp_on_ge4(wire)
    stored = copy.deepcopy(routed(serving, "GE4"))
    ge4 = LAN_STATIC.model_copy(update={"address": IPv4Interface("192.0.2.2/30")})
    taken = written_at(STAGE, serving, taking_over(edge, GE4=ge4))
    assert routed(taken, "GE4")["dhcpServer"] == {**stored["dhcpServer"], "options": []}
    v6 = stored["v6Detail"]["dhcpServer"] | V6_DHCP_OF_A_LATER_SAVE
    assert routed(taken, "GE4")["v6Detail"]["dhcpServer"] == v6
    assert edge_in(read_back(taken)).port_overrides == {"GE4": ge4}
    back = routed(written_at(STAGE, taken, edge), "GE4")
    assert back["dhcpServer"] == {**stored["dhcpServer"], "options": []}
    assert back["v6Detail"]["dhcpServer"] == v6


def test_a_later_save_completes_no_dhcp_server_that_lacks_other_keys() -> None:
    wire, edge = hub()
    first = written_at(STAGE, wire, taking_over(edge, GE3=LAN_STATIC))
    partial = {"enabled": True, "dhcpRelay": {"enabled": False, "servers": []}}
    routed(first, "GE3")["dhcpServer"] = partial
    assert edge_in(read_back(first)).port_overrides == {"GE3": LAN_STATIC}
    moved = LAN_STATIC.model_copy(update={"address": IPv4Interface("192.0.2.6/30")})
    later = written_at(STAGE, first, taking_over(edge, GE3=moved))
    assert routed(later, "GE3")["dhcpServer"] == partial | {"options": []}


def test_a_take_over_keeps_the_profiles_vnf_insertion() -> None:
    wire, edge = hub()
    wire = in_profile(wire, "GE3", lambda row: row.update(vnfInsertion=True))
    after = written_at(STAGE, wire, taking_over(edge, GE3=LAN_STATIC))
    assert routed(after, "GE3")["vnfInsertion"] is True


def test_a_take_over_turns_vnf_insertion_off_where_the_row_does_not_state_it() -> None:
    wire, edge = hub()
    assert "vnfInsertion" not in routed(wire, "GE3")
    after = written_at(STAGE, wire, taking_over(edge, GE3=LAN_STATIC))
    assert routed(after, "GE3")["vnfInsertion"] is False
    routed(after, "GE3")["vnfInsertion"] = True
    moved = LAN_STATIC.model_copy(update={"address": IPv4Interface("192.0.2.6/30")})
    later = written_at(STAGE, after, taking_over(edge, GE3=moved))
    assert routed(later, "GE3")["vnfInsertion"] is True


def with_link_on(wire: EdgeWire, port: str) -> EdgeWire:
    link = UI_USER_OVERLAY["link"] | {"interfaces": [port]}
    modules = {**wire.modules, "WAN": {"data": {"links": [link]}}}
    return dataclasses.replace(wire, modules=modules)


def links_of(wire: EdgeWire) -> Read[dict[str, WanLink] | None]:
    return WAN_LINKS.read(wire, edge_at(STAGE, "ut1-hub-1")[1]).value


def test_a_link_reads_on_a_port_the_edge_takes_over_as_wan() -> None:
    wire, edge = hub()
    after = with_link_on(
        written_at(STAGE, wire, taking_over(edge, GE4=USER_DEFINED)), "GE4"
    )
    assert links_of(after) == {"isp-a": WanLink(mode="public", interfaces=("GE4",))}
    assert links_of(with_link_on(wire, "GE4")) == Unrepresentable(
        "WAN link 'isp-a': GE4 is not a routed wan port on the edge"
    )


def test_a_link_reads_on_a_held_override_port_by_its_stored_overlay() -> None:
    wire, _ = hub()
    assert links_of(with_link_on(pppoe_ge5(wire), "GE5")) == {
        "isp-a": WanLink(mode="public", interfaces=("GE5",))
    }


def test_a_link_on_a_held_port_with_an_unknown_overlay_holds_the_links() -> None:
    wire, _ = hub()
    held = pppoe_ge5(wire)
    routed(held, "GE5")["wanOverlay"] = "SOMETHING"
    assert links_of(with_link_on(held, "GE5")) == Unrepresentable(
        "WAN link 'isp-a': port GE5: wanOverlay \"SOMETHING\" is not supported yet"
    )
