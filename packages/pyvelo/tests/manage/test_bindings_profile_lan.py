from collections.abc import Callable, Mapping
from datetime import timedelta
from ipaddress import IPv4Interface
from typing import Any, Final

import pytest
from lab_stages import WRITE_CHECKS, Change, edited, profile_at
from port_settings import SETTING_CASES, SETTING_IDS, SettingCase, stating, with_case
from pyvelo.core.json import ABSENT, Json
from pyvelo.manage.bindings import interface_rows, vlan_dhcp_get
from pyvelo.manage.bindings.base import Names, Read, Unrepresentable
from pyvelo.manage.bindings.helpers import unread_key
from pyvelo.manage.bindings.interfaces_get import INTERFACES
from pyvelo.manage.bindings.vlans_get import VLANS
from pyvelo.manage.model.common import lan_ports
from pyvelo.manage.model.profile import (
    Access,
    Interface,
    ModelSettings,
    Routed,
    RoutedLan,
    RoutedWan,
    Trunk,
)
from pyvelo.manage.model.vlan import DhcpServer, PerEdge, Shared, Vlan
from pyvelo.manage.snapshot import ProfileWire
from pyvelo.wire.families import FAMILIES
from pyvelo.wire.row_tables import ROUTED_ROW, VLAN_ROW, meanings
from row_values import Changes, with_values

WAN: Final = RoutedWan(mode="wan", addressing="dhcp", advertise=False)
DAY: Final = DhcpServer(mode="server", lease=timedelta(hours=24))
PER_EDGE: Final = PerEdge(mode="per_edge", prefix_length=24)
STAGE_10_VLANS: Final = {
    1: Vlan(name="Corporate", addressing=PER_EDGE, dhcp=DAY, advertise=True),
    10: Vlan(name="corp", addressing=PER_EDGE, dhcp=DAY, advertise=True),
    20: Vlan(
        name="guest",
        addressing=PER_EDGE,
        dhcp=DhcpServer(mode="server", lease=timedelta(hours=4)),
        advertise=True,
    ),
    30: Vlan(
        name="voice",
        addressing=Shared(mode="shared", address=IPv4Interface("172.16.30.1/24")),
        dhcp=DAY,
        advertise=False,
    ),
}


def read_vlans(stage: str, name: str) -> Read[dict[int, Vlan]]:
    return VLANS.get(*profile_at(stage, name))


def read_models(stage: str, name: str) -> Read[dict[str, ModelSettings]]:
    return INTERFACES.get(*profile_at(stage, name))


def changed(stage: str, name: str, change: Change) -> tuple[ProfileWire, Names]:
    wire, names = profile_at(stage, name)
    return edited(wire, lambda m: change(m["deviceSettings"]["data"])), names


def row(rows: list[Any], name: str) -> Any:
    return next(r for r in rows if r["name"] == name)


def edge6x0(**ports: Interface) -> dict[str, ModelSettings]:
    defaults = dict.fromkeys(lan_ports("edge6X0"), WAN)
    return {"edge6X0": ModelSettings(interfaces=defaults | ports)}


def rows_of(stage: str, name: str, *path: str) -> Any:
    found: Any = profile_at(stage, name)[0].modules["deviceSettings"]["data"]
    for key in path:
        found = found[key]
    return found


def assert_rows_hold(rows: list[dict[str, Json]], typical: Mapping[str, Json]) -> None:
    for found in rows:
        assert {k: found.get(k) for k in typical} == typical


def test_stage_10_vlans_read() -> None:
    assert read_vlans("10-vlans", "ut1-spoke") == STAGE_10_VLANS


def test_stage_14_drops_corporate_and_keeps_the_others() -> None:
    assert read_vlans("14-delete-vlan1", "ut1-spoke") == {
        k: v for k, v in STAGE_10_VLANS.items() if k != 1
    }


def test_per_edge_vlan_with_a_25_netmask_reads_its_prefix_length() -> None:
    def netmask_25(data: Any) -> None:
        row(data["lan"]["networks"], "corp").update(
            netmask="255.255.255.128", numDhcpAddr=114
        )

    found = VLANS.get(*changed("10-vlans", "ut1-spoke", netmask_25))
    assert found == {
        **STAGE_10_VLANS,
        10: STAGE_10_VLANS[10].model_copy(
            update={"addressing": PerEdge(mode="per_edge", prefix_length=25)}
        ),
    }


def test_a_vlan_whose_pool_does_not_fit_its_prefix_holds() -> None:
    def narrow_pool(data: Any) -> None:
        row(data["lan"]["networks"], "corp")["numDhcpAddr"] = 100

    found = VLANS.get(*changed("10-vlans", "ut1-spoke", narrow_pool))
    assert found == Unrepresentable(
        "VLAN 10 (corp): the DHCP pool is base 13, 100 addresses,"
        " not the 13, 242 a /24 takes"
    )


def test_check_10_vlans_read_at_every_prefix() -> None:
    found = VLANS.get(
        *profile_at("10-vlan-pool-prefixes.1-profile-pools", "chk-10-p", WRITE_CHECKS)
    )
    assert not isinstance(found, Unrepresentable), found
    assert {vlan.name: vlan.addressing for vlan in found.values()} == {
        "Corporate": PerEdge(mode="per_edge", prefix_length=24),
        **{
            f"chk{n}": PerEdge(mode="per_edge", prefix_length=n)
            for n in (16, 20, 23, 25, 28, 30)
        },
        "chk128": Shared(mode="shared", address=IPv4Interface("10.128.0.1/28")),
    }


def test_per_edge_vlan_with_a_non_contiguous_netmask_is_unrepresentable() -> None:
    def netmask_holes(data: Any) -> None:
        row(data["lan"]["networks"], "corp")["netmask"] = "255.0.255.0"

    found = VLANS.get(*changed("10-vlans", "ut1-spoke", netmask_holes))
    assert found == Unrepresentable(
        'VLAN 10 (corp): netmask is "255.0.255.0", not a mask of 1 to 32 bits'
    )


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (
            lambda corp: corp.update(dhcp=None),
            "dhcp: Input should be a valid dictionary",
        ),
        (
            lambda corp: corp.update(segmentId=[0]),
            "segmentId: Input should be a valid integer",
        ),
        (
            lambda corp: corp.update(vlanId=True),
            "vlanId: Input should be a valid integer",
        ),
    ],
)
def test_a_vlan_row_of_another_shape_is_unrepresentable(
    change: Callable[[Any], object], reason: str
) -> None:
    def edit(data: Any) -> None:
        change(row(data["lan"]["networks"], "corp"))

    found = VLANS.get(*changed("10-vlans", "ut1-spoke", edit))
    label = "the VLAN named 'corp'" if "vlanId" in reason else "VLAN 10 (corp)"
    assert found == Unrepresentable(f"{label}: {reason}")


def test_every_stage_10_vlan_row_holds_only_values_pyvelo_reads() -> None:
    found = rows_of("10-vlans", "ut1-spoke", "lan", "networks")
    assert [unread_key("", meanings(r, VLAN_ROW), VLAN_ROW) for r in found] == (
        [None] * len(STAGE_10_VLANS)
    )
    server: dict[str, Json] = {
        "enabled": True,
        "dhcpRelay": dict(vlan_dhcp_get.NO_RELAY),
        "options": [],
    }
    assert_rows_hold([r["dhcp"] for r in found], server)


def test_stage_12_ge2_is_a_trunk() -> None:
    assert read_models("12-ge2-trunk", "ut1-spoke") == edge6x0(
        GE1=Access(mode="access", vlan=1),
        GE2=Trunk(mode="trunk", vlans=(10, 20, 30), untagged="drop"),
    )


def test_stage_13_ge1_moves_to_corp() -> None:
    assert read_models("13-ge1-off-vlan1", "ut1-spoke") == edge6x0(
        GE1=Access(mode="access", vlan=10),
        GE2=Trunk(mode="trunk", vlans=(10, 20, 30), untagged="drop"),
    )


def test_a_switched_port_row_of_another_shape_is_unrepresentable() -> None:
    def no_l2(data: Any) -> None:
        interfaces = data["models"]["edge6X0"]["lan"]["interfaces"]
        row(interfaces, "GE1")["l2"] = None

    wire, names = changed("13-ge1-off-vlan1", "ut1-spoke", no_l2)
    assert INTERFACES.get(wire, names) == Unrepresentable(
        "models.edge6X0 port GE1: l2: Input should be a valid dictionary"
    )


def test_a_true_in_vlan_ids_names_no_vlan() -> None:
    def true_vlan(data: Any) -> None:
        row(data["models"]["edge6X0"]["lan"]["interfaces"], "GE1")["vlanIds"] = [True]

    assert INTERFACES.get(*changed("13-ge1-off-vlan1", "ut1-spoke", true_vlan)) == (
        Unrepresentable("models.edge6X0 port GE1: vlanIds True name no VLAN")
    )


def test_stage_33_ge2_trunk_sends_untagged_frames_to_voice() -> None:
    assert read_models("33-trunk-native-vlan", "ut1-spoke") == edge6x0(
        GE1=Access(mode="access", vlan=10),
        GE2=Trunk(mode="trunk", vlans=(10, 20, 30), untagged=30),
    )


def test_a_trunk_untagged_on_a_vlan_it_does_not_carry_is_unrepresentable() -> None:
    def change(data: Any) -> None:
        row(data["models"]["edge6X0"]["lan"]["interfaces"], "GE2")["vlanIds"] = [10, 20]

    assert INTERFACES.get(*changed("33-trunk-native-vlan", "ut1-spoke", change)) == (
        Unrepresentable(
            "models.edge6X0 port GE2: untaggedVlan is VLAN 30 (voice),"
            " not one of the trunk's VLANs"
        )
    )


def test_a_trunk_untagged_on_an_unknown_vlan_id_is_unrepresentable() -> None:
    def change(data: Any) -> None:
        row(data["models"]["edge6X0"]["lan"]["interfaces"], "GE2")["untaggedVlan"] = 99

    assert INTERFACES.get(*changed("33-trunk-native-vlan", "ut1-spoke", change)) == (
        Unrepresentable("models.edge6X0 port GE2: untaggedVlan 99 names no VLAN")
    )


def test_a_trunk_untagged_on_a_vlan_id_stored_twice_reads_by_its_id() -> None:
    def change(data: Any) -> None:
        row(data["lan"]["networks"], "guest")["vlanId"] = 30
        row(data["models"]["edge6X0"]["lan"]["interfaces"], "GE2")["vlanIds"] = [10, 30]

    wire, names = changed("33-trunk-native-vlan", "ut1-spoke", change)
    assert INTERFACES.get(wire, names) == edge6x0(
        GE1=Access(mode="access", vlan=10),
        GE2=Trunk(mode="trunk", vlans=(10, 30), untagged=30),
    )
    assert VLANS.get(wire, names) == Unrepresentable(
        "VLAN 30 is listed twice: as guest and as voice"
    )


def test_stage_03_hub_ge4_is_a_routed_lan_port() -> None:
    assert read_models("03-hub-ge4-routed", "ut1-hub") == edge6x0(
        GE4=RoutedLan(
            mode="lan",
            addressing="static",
            advertise=True,
            segment="Global Segment",
        )
    )


def test_stage_02_lists_every_family_but_edge1000_with_its_wired_and_sfp_ports() -> (
    None
):
    found = read_models("02-hub-profile-created", "ut1-hub")
    assert not isinstance(found, Unrepresentable)
    assert len(found) == 12
    assert "edge1000" not in found
    assert {f: list(s.interfaces) for f, s in found.items()} == {
        f: list(lan_ports(f)) for f in found
    }
    assert (
        found["edge6X0"]
        == edge6x0(
            GE1=Access(mode="access", vlan=1),
            GE2=Access(mode="access", vlan=1),
        )["edge6X0"]
    )


def test_an_unknown_family_holds_models() -> None:
    def rename(data: Any) -> None:
        data["models"]["edge9000"] = data["models"].pop("edge840")

    assert "edge9000" not in FAMILIES
    wire, names = changed("02-hub-profile-created", "ut1-hub", rename)
    assert INTERFACES.get(wire, names) == Unrepresentable(
        "models: no known device family edge9000"
    )


def test_a_port_without_a_row_is_unrepresentable() -> None:
    def drop_ge3(data: Any) -> None:
        routed = data["models"]["edge6X0"]["routedInterfaces"]
        routed.remove(row(routed, "GE3"))

    wire, names = changed("12-ge2-trunk", "ut1-spoke", drop_ge3)
    assert INTERFACES.get(wire, names) == Unrepresentable(
        "models.edge6X0: no row for GE3"
    )


def test_wireless_rows_are_not_read() -> None:
    def no_wireless(data: Any) -> None:
        lan = data["models"]["edge6X0"]["lan"]
        lan["interfaces"] = [r for r in lan["interfaces"] if r["type"] != "wireless"]

    switched = rows_of("14-delete-vlan1", "ut1-spoke", "models", "edge6X0", "lan")
    wireless = [r for r in switched["interfaces"] if r["type"] == "wireless"]
    assert [(r["name"], r["vlanIds"]) for r in wireless] == [
        ("WLAN1", [1]),
        ("WLAN2", [1]),
    ]
    found = read_models("14-delete-vlan1", "ut1-spoke")
    assert found == INTERFACES.get(
        *changed("14-delete-vlan1", "ut1-spoke", no_wireless)
    )
    assert found == edge6x0(
        GE1=Access(mode="access", vlan=10),
        GE2=Trunk(mode="trunk", vlans=(10, 20, 30), untagged="drop"),
    )


def test_switched_port_on_an_unknown_vlan_is_unrepresentable() -> None:
    def unknown(data: Any) -> None:
        interfaces = data["models"]["edge6X0"]["lan"]["interfaces"]
        row(interfaces, "GE2")["vlanIds"] = [10, 99]

    wire, names = changed("12-ge2-trunk", "ut1-spoke", unknown)
    assert INTERFACES.get(wire, names) == Unrepresentable(
        "models.edge6X0 port GE2: vlanIds 99 name no VLAN"
    )


def test_switched_tables_are_the_stage_12_rows() -> None:
    found = rows_of("12-ge2-trunk", "ut1-spoke", "models", "edge6X0", "lan")
    wired = [r for r in found["interfaces"] if r["type"] == "wired"]
    assert [r["name"] for r in wired] == ["GE1", "GE2"]
    assert_rows_hold(wired, interface_rows.TYPICAL_SWITCHED)
    assert_rows_hold([r["l2"] for r in wired], interface_rows.TYPICAL_L2)


def test_routed_port_with_a_static_wan_reads_static() -> None:
    def static(data: Any) -> None:
        routed = data["models"]["edge6X0"]["routedInterfaces"]
        row(routed, "GE1")["addressing"]["type"] = "STATIC"

    wire, names = changed("03-hub-ge4-routed", "ut1-hub", static)
    assert INTERFACES.get(wire, names) == edge6x0(
        GE1=RoutedWan(mode="wan", addressing="static", advertise=False),
        GE4=RoutedLan(
            mode="lan",
            addressing="static",
            advertise=True,
            segment="Global Segment",
        ),
    )


def test_routed_port_with_a_user_defined_overlay_reads_it() -> None:
    def user_defined(data: Any) -> None:
        routed = data["models"]["edge6X0"]["routedInterfaces"]
        row(routed, "GE1")["wanOverlay"] = "USER_DEFINED"

    wire, names = changed("03-hub-ge4-routed", "ut1-hub", user_defined)
    found = INTERFACES.get(wire, names)
    assert isinstance(found, dict)
    assert found["edge6X0"].interfaces["GE1"] == RoutedWan(
        mode="wan",
        addressing="dhcp",
        advertise=False,
        overlay="user_defined",
    )


def test_routed_port_with_an_unknown_overlay_is_unrepresentable() -> None:
    def unknown(data: Any) -> None:
        routed = data["models"]["edge6X0"]["routedInterfaces"]
        row(routed, "GE1")["wanOverlay"] = "SOMETHING"

    wire, names = changed("03-hub-ge4-routed", "ut1-hub", unknown)
    assert INTERFACES.get(wire, names) == Unrepresentable(
        'models.edge6X0 port GE1: wanOverlay "SOMETHING" is not supported yet'
    )


def test_every_stage_03_routed_row_holds_only_values_pyvelo_reads() -> None:
    routed = rows_of("03-hub-ge4-routed", "ut1-hub", "models", "edge6X0")[
        "routedInterfaces"
    ]
    assert routed
    assert [unread_key("", meanings(r, ROUTED_ROW), ROUTED_ROW) for r in routed] == (
        [None] * len(routed)
    )


def port_read(port: str, changes: Changes) -> Interface | str:
    def change(data: Any) -> None:
        rows = data["models"]["edge6X0"]["routedInterfaces"]
        rows[rows.index(row(rows, port))] = with_values(row(rows, port), changes)

    found = INTERFACES.get(*changed("03-hub-ge4-routed", "ut1-hub", change))
    if isinstance(found, Unrepresentable):
        return found.reason
    return found["edge6X0"].interfaces[port]


LAN: Final = RoutedLan(
    mode="lan",
    addressing="static",
    advertise=True,
    segment="Global Segment",
)
PORT_READS: Final[Mapping[str, tuple[str, Changes, Interface]]] = {
    "keys absent with their usual meaning": (
        "GE3",
        {
            ("advertise",): ABSENT,
            ("underlayAccounting",): ABSENT,
            ("edgeToEdgeEncryption",): ABSENT,
            ("encryptOverlay",): ABSENT,
            ("l2", "lldp"): None,
            ("ospf",): ABSENT,
        },
        WAN,
    ),
    "LAN without advertise": (
        "GE4",
        {("advertise",): ABSENT},
        LAN.model_copy(update={"advertise": False}),
    ),
    "WAN that advertises": (
        "GE3",
        {("advertise",): True},
        WAN.model_copy(update={"advertise": True}),
    ),
    "LAN whose absent encryption and accounting mean on": (
        "GE4",
        {("edgeToEdgeEncryption",): ABSENT, ("underlayAccounting",): ABSENT},
        stating(LAN, edge_to_edge_encryption=True, underlay_accounting=True),
    ),
    "reverse path forwarding of an untrusted port": ("GE3", {("rpf",): "LOOSE"}, WAN),
    "unknown reverse path forwarding of an untrusted port": (
        "GE3",
        {("rpf",): "STRICT"},
        WAN,
    ),
    "trusted port that checks as specific": (
        "GE4",
        {("trusted",): True, ("rpf",): "SPECIFIC"},
        LAN,
    ),
    "trusted port without a reverse path forwarding": (
        "GE3",
        {("trusted",): True, ("rpf",): ABSENT},
        WAN,
    ),
    "null description": ("GE3", {("description",): None}, WAN),
    "VNF insertion": ("GE4", {("vnfInsertion",): True}, LAN),
}
PORT_HOLDS: Final[Mapping[str, tuple[str, Changes, str]]] = {
    "advertise that is no boolean": (
        "GE3",
        {("advertise",): "no"},
        ': advertise is "no", not true or false',
    ),
    "no NAT Direct": (
        "GE3",
        {("natDirect",): ABSENT},
        ": natDirect is absent, not true or false",
    ),
    "null NAT Direct": (
        "GE3",
        {("natDirect",): None},
        ": natDirect is null, not true or false",
    ),
    "a number for a flag": (
        "GE3",
        {("dnsProxy",): 1},
        ": dnsProxy is 1, not true or false",
    ),
    "LLDP that is no boolean": (
        "GE3",
        {("l2", "lldp"): {"enabled": "yes"}},
        ' l2 lldp: enabled is "yes", not true or false',
    ),
    "unknown reverse path forwarding": (
        "GE3",
        {("trusted",): True, ("rpf",): "STRICT"},
        ': rpf is "STRICT", not "SPECIFIC", "LOOSE" or "DISABLED"',
    ),
    "trusted that is no boolean": (
        "GE3",
        {("trusted",): "yes", ("rpf",): "LOOSE"},
        ': trusted is "yes", not false or true',
    ),
    "description that is no text": (
        "GE3",
        {("description",): 5},
        ": description: Input should be a valid string",
    ),
    "no overlay preference": (
        "GE3",
        {("overlayPreference",): ABSENT},
        ': overlayPreference is absent, not "IPv4"',
    ),
    "WAN segment": ("GE3", {("segmentId",): 0}, ": segmentId is 0, not -1"),
    "address": (
        "GE4",
        {("addressing", "cidrIp"): "192.0.2.1"},
        ' addressing: cidrIp is "192.0.2.1", not null',
    ),
    "prefix": (
        "GE4",
        {("addressing", "cidrPrefix"): 24},
        " addressing: cidrPrefix is 24, not null",
    ),
    "netmask": (
        "GE4",
        {("addressing", "netmask"): "255.255.255.0"},
        ' addressing: netmask is "255.255.255.0", not null',
    ),
    "gateway": (
        "GE4",
        {("addressing", "gateway"): "192.0.2.2"},
        ' addressing: gateway is "192.0.2.2", not null',
    ),
}


@pytest.mark.parametrize(
    ("port", "changes", "reads"), PORT_READS.values(), ids=PORT_READS
)
def test_a_routed_port_reads_by_what_its_keys_mean(
    port: str, changes: Changes, reads: Interface
) -> None:
    assert port_read(port, changes) == reads


@pytest.mark.parametrize(
    ("port", "changes", "reason"), PORT_HOLDS.values(), ids=PORT_HOLDS
)
def test_a_routed_port_the_model_cannot_state_is_held(
    port: str, changes: Changes, reason: str
) -> None:
    assert port_read(port, changes) == f"models.edge6X0 port {port}{reason}"


@pytest.mark.parametrize(("port", "usual"), [("GE3", WAN), ("GE4", LAN)])
@pytest.mark.parametrize("case", SETTING_CASES, ids=SETTING_IDS)
def test_a_port_setting_reads_as_stored(
    port: str, usual: Routed, case: SettingCase
) -> None:
    assert port_read(port, case.wire) == with_case(usual, case)


def test_two_vlans_with_one_vlan_id_are_unrepresentable() -> None:
    def guest_on_10(data: Any) -> None:
        row(data["lan"]["networks"], "guest")["vlanId"] = 10

    assert VLANS.get(*changed("10-vlans", "ut1-spoke", guest_on_10)) == (
        Unrepresentable("VLAN 10 is listed twice: as corp and as guest")
    )


def add_second_segment(data: Any) -> None:
    data["segments"].append({"segment": {"segmentId": 1, "name": "Second"}})


def test_one_vlan_id_in_two_segments_is_unrepresentable() -> None:
    def lab_on_10(data: Any) -> None:
        add_second_segment(data)
        row(data["lan"]["networks"], "guest").update(name="lab", vlanId=10, segmentId=1)

    assert VLANS.get(*changed("10-vlans", "ut1-spoke", lab_on_10)) == (
        Unrepresentable("VLAN 10 is listed twice: as corp and as lab")
    )


def test_one_name_in_two_segments_reads_as_two_vlans() -> None:
    def corp_twice(data: Any) -> None:
        add_second_segment(data)
        row(data["lan"]["networks"], "guest").update(name="corp", segmentId=1)

    assert VLANS.get(*changed("10-vlans", "ut1-spoke", corp_twice)) == {
        **STAGE_10_VLANS,
        20: STAGE_10_VLANS[20].model_copy(update={"name": "corp", "segment": "Second"}),
    }


def test_one_name_twice_in_a_segment_is_unrepresentable() -> None:
    def corp_twice(data: Any) -> None:
        row(data["lan"]["networks"], "guest")["name"] = "Corp"

    assert VLANS.get(*changed("10-vlans", "ut1-spoke", corp_twice)) == (
        Unrepresentable(
            "VLAN 10 and VLAN 20 are both named corp in Global Segment;"
            " give each its own name"
        )
    )


def test_an_access_port_reads_the_id_of_a_vlan_named_like_another_id() -> None:
    def named_20(data: Any) -> None:
        networks = data["lan"]["networks"]
        networks.remove(row(networks, "guest"))
        row(networks, "corp")["name"] = "20"
        interfaces = data["models"]["edge6X0"]["lan"]["interfaces"]
        row(interfaces, "GE2")["vlanIds"] = [10, 30]

    wire, names = changed("13-ge1-off-vlan1", "ut1-spoke", named_20)
    found = INTERFACES.get(wire, names)
    assert found == edge6x0(
        GE1=Access(mode="access", vlan=10),
        GE2=Trunk(mode="trunk", vlans=(10, 30), untagged="drop"),
    )


@pytest.mark.parametrize("vlan_id", [0, 4095])
def test_a_vlan_row_with_no_vlan_id_is_unrepresentable(vlan_id: int) -> None:
    def outside(data: Any) -> None:
        row(data["lan"]["networks"], "corp")["vlanId"] = vlan_id

    assert VLANS.get(*changed("10-vlans", "ut1-spoke", outside)) == (
        Unrepresentable(f"VLAN {vlan_id} (corp): vlanId {vlan_id} is no VLAN ID")
    )


def test_a_port_on_a_vlan_id_stored_twice_reads_by_its_id() -> None:
    def corp_on_1(data: Any) -> None:
        row(data["lan"]["networks"], "corp")["vlanId"] = 1

    wire, names = changed("10-vlans", "ut1-spoke", corp_on_1)
    assert INTERFACES.get(wire, names) == read_models("10-vlans", "ut1-spoke")
    assert VLANS.get(wire, names) == Unrepresentable(
        "VLAN 1 is listed twice: as Corporate and as corp"
    )


def test_a_vlan_reads_a_numeric_name_and_a_shared_text_prefix() -> None:
    def spelled(data: Any) -> None:
        row(data["lan"]["networks"], "corp")["name"] = 7
        row(data["lan"]["networks"], "voice")["cidrPrefix"] = "24"

    found = VLANS.get(*changed("10-vlans", "ut1-spoke", spelled))
    corp = STAGE_10_VLANS[10].model_copy(update={"name": "7"})
    assert found == {**STAGE_10_VLANS, 10: corp}


def test_a_port_reads_whatever_disabled_states_when_it_is_not_true() -> None:
    def disabled(data: Any) -> None:
        ports = data["models"]["edge6X0"]
        row(ports["lan"]["interfaces"], "GE1")["disabled"] = "no"
        row(ports["routedInterfaces"], "GE3")["disabled"] = None

    wire, names = changed("13-ge1-off-vlan1", "ut1-spoke", disabled)
    assert INTERFACES.get(wire, names) == read_models("13-ge1-off-vlan1", "ut1-spoke")
