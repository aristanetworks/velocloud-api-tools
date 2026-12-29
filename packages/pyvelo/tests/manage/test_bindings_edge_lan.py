import dataclasses
from ipaddress import IPv4Address, IPv4Interface
from typing import Any, Final

import pytest
from lab_stages import WRITE_CHECKS, Change, edge_at, edited
from pyvelo.core.json import Json
from pyvelo.manage.bindings import interfaces_get
from pyvelo.manage.bindings.base import Binding, Names, PerKey, Read, Unrepresentable
from pyvelo.manage.bindings.edge_lan import EdgeLan
from pyvelo.manage.bindings.interfaces_get import INTERFACES
from pyvelo.manage.model.common import lan_ports
from pyvelo.manage.model.edge_overrides import EdgeInterface
from pyvelo.manage.model.edge_vlans import EdgeVlan, Pool
from pyvelo.manage.model.profile import ModelSettings
from pyvelo.manage.read import read_edge
from pyvelo.manage.snapshot import EdgeWire, ProfileWire

NO_ADDRESSES: Final = dict.fromkeys(lan_ports("edge6X0"), EdgeInterface())
SPOKE_1_VLANS: Final = {
    "corp": EdgeVlan(address=IPv4Interface("10.1.10.1/24")),
    "guest": EdgeVlan(address=IPv4Interface("10.1.20.1/24")),
}
SPOKE_2_VLANS: Final = {
    "corp": EdgeVlan(address=IPv4Interface("10.2.10.1/24")),
    "guest": EdgeVlan(address=IPv4Interface("10.2.20.1/24")),
}
HUB_GE4: Final = EdgeInterface(address=IPv4Interface("192.0.2.2/30"))


def changed(stage: str, name: str, change: Change) -> tuple[EdgeWire, Names]:
    wire, names = edge_at(stage, name)
    return edited(wire, lambda m: change(m["deviceSettings"]["data"])), names


def device_settings(stage: str, name: str) -> Any:
    found: Any = edge_at(stage, name)[0].modules["deviceSettings"]["data"]
    return found


def row(rows: list[Any], key: str, value: object) -> Any:
    return next(r for r in rows if r[key] == value)


def read_vlans(stage: str, name: str) -> Read[dict[str, EdgeVlan]]:
    return EdgeLan(*edge_at(stage, name)).addresses


def read_interfaces(stage: str, name: str) -> PerKey[EdgeInterface]:
    return EdgeLan(*edge_at(stage, name)).interfaces


def test_spoke_edges_read_their_per_edge_vlan_addresses() -> None:
    assert read_vlans("17-spoke-edges", "ut1-spoke-1") == SPOKE_1_VLANS
    assert read_vlans("17-spoke-edges", "ut1-spoke-2") == SPOKE_2_VLANS


def test_a_shared_vlan_copy_on_the_edge_is_not_an_address() -> None:
    networks = device_settings("17-spoke-edges", "ut1-spoke-1")["lan"]["networks"]
    voice = row(networks, "vlanId", 30)
    assert (voice["cidrIp"], voice["override"]) == ("172.16.30.1", False)
    found = read_vlans("17-spoke-edges", "ut1-spoke-1")
    assert not isinstance(found, Unrepresentable)
    assert "voice" not in found


def test_rows_a_profile_write_adds_read_as_no_address_yet() -> None:
    wire, names = edge_at(
        "02-profile-vlan-edge-rows.1-add-vlan-and-change-lease", "chk-2-e", WRITE_CHECKS
    )
    assert EdgeLan(wire, names).addresses == {
        "corp": EdgeVlan(address=IPv4Interface("10.42.10.1/24"))
    }


def test_a_per_edge_row_with_another_prefix_and_no_address_holds_vlans() -> None:
    def half(data: Any) -> None:
        row(data["lan"]["networks"], "vlanId", 10).update(cidrIp=None, cidrPrefix=16)

    found = EdgeLan(*changed("17-spoke-edges", "ut1-spoke-1", half)).addresses
    assert found == Unrepresentable(
        "VLAN 10 'corp': cidrPrefix is 16 but there is no cidrIp"
    )


def test_spoke_edges_list_every_port_with_no_address() -> None:
    assert len(NO_ADDRESSES) == 8
    assert read_interfaces("17-spoke-edges", "ut1-spoke-1") == NO_ADDRESSES
    assert read_interfaces("17-spoke-edges", "ut1-spoke-2") == NO_ADDRESSES


def test_an_overridden_edge_vlan_is_left_to_the_overrides() -> None:
    assert read_vlans("18-spoke2-guest-override", "ut1-spoke-2") == {
        "corp": SPOKE_2_VLANS["corp"]
    }
    assert read_vlans("18-spoke2-guest-override", "ut1-spoke-1") == SPOKE_1_VLANS
    observation = read_edge(*edge_at("18-spoke2-guest-override", "ut1-spoke-2"))
    assert observation.held == {}


def held_vlans(change: Change) -> dict[tuple[str, ...], str]:
    wire, names = changed("17-spoke-edges", "ut1-spoke-1", change)
    return dict(read_edge(wire, names).held)


def test_edge_without_a_row_for_a_profile_vlan_holds_vlans() -> None:
    def no_voice(data: Any) -> None:
        networks = data["lan"]["networks"]
        networks.remove(row(networks, "vlanId", 30))

    assert held_vlans(no_voice) == {
        ("vlans",): "the edge does not carry VLAN voice: it has no row for it"
    }


def test_edge_without_vlan_rows_holds_vlans() -> None:
    def no_rows(data: Any) -> None:
        data["lan"]["networks"] = []

    assert held_vlans(no_rows) == {
        ("vlans",): (
            "the edge does not carry VLANs corp, guest, voice: it has no rows for them"
        )
    }


def test_edge_row_differing_from_the_profile_holds_vlans() -> None:
    def corp_lease(data: Any) -> None:
        corp = row(data["lan"]["networks"], "vlanId", 10)
        assert corp["override"] is False
        corp["dhcp"]["leaseTimeSeconds"] = 3600

    assert held_vlans(corp_lease) == {
        ("vlans",): (
            "VLAN 10 'corp': the row differs from the profile's;"
            " the next profile write will rewrite it"
        )
    }


def test_edge_row_with_another_shared_address_holds_vlans() -> None:
    def voice_address(data: Any) -> None:
        row(data["lan"]["networks"], "vlanId", 30)["cidrIp"] = "172.16.99.1"

    assert held_vlans(voice_address) == {
        ("vlans",): (
            "VLAN 30 'voice': the row differs from the profile's;"
            " the next profile write will rewrite it"
        )
    }


def test_an_edge_prefix_whose_netmask_disagrees_holds_vlans() -> None:
    def corp_25(data: Any) -> None:
        row(data["lan"]["networks"], "vlanId", 10)["cidrPrefix"] = 25

    assert held_vlans(corp_25) == {
        ("vlans",): "VLAN 10 'corp': netmask is \"255.255.255.0\", not 255.255.255.128"
    }


def test_hub_edge_reads_its_ge4_address() -> None:
    assert read_interfaces("05-hub-edge-ge4-bgp", "ut1-hub-1") == {
        **NO_ADDRESSES,
        "GE4": HUB_GE4,
    }


def test_hub_edge_reads_a_ge4_gateway() -> None:
    def gateway(data: Any) -> None:
        row(data["routedInterfaces"], "name", "GE4")["addressing"]["gateway"] = (
            "192.0.2.1"
        )

    found = EdgeLan(*changed("05-hub-edge-ge4-bgp", "ut1-hub-1", gateway)).interfaces
    assert found == {
        **NO_ADDRESSES,
        "GE4": EdgeInterface(
            address=IPv4Interface("192.0.2.2/30"), gateway=IPv4Address("192.0.2.1")
        ),
    }


def ge4_without(key: str) -> PerKey[EdgeInterface]:
    def without(data: Any) -> None:
        del row(data["routedInterfaces"], "name", "GE4")["addressing"][key]

    return EdgeLan(*changed("05-hub-edge-ge4-bgp", "ut1-hub-1", without)).interfaces


def test_an_addressed_port_without_a_gateway_key_has_none() -> None:
    assert ge4_without("gateway") == {**NO_ADDRESSES, "GE4": HUB_GE4}


def test_an_addressed_port_without_a_netmask_is_held() -> None:
    assert ge4_without("netmask") == Unrepresentable(
        "port GE4: netmask is None, not 255.255.255.252"
    )


def test_an_edge_reads_its_profile_ports_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[ProfileWire] = []

    def counted(wire: ProfileWire, names: Names) -> Read[dict[str, ModelSettings]]:
        calls.append(wire)
        return INTERFACES.get(wire, names)

    def own_ge3(data: Any) -> None:
        row(data["routedInterfaces"], "name", "GE3")["override"] = False

    monkeypatch.setattr(
        interfaces_get,
        "INTERFACES",
        Binding(INTERFACES.field, counted, INTERFACES.source),
    )
    found = EdgeLan(*changed("05-hub-edge-ge4-bgp", "ut1-hub-1", own_ge3)).interfaces
    assert found == {**NO_ADDRESSES, "GE4": HUB_GE4}
    assert len(calls) == 1


def test_provisioned_copies_of_the_profile_ports_are_generated() -> None:
    rows = device_settings("04-hub-edge-provisioned", "ut1-hub-1")["routedInterfaces"]
    assert len(rows) == 10
    assert not any("override" in r for r in rows)
    assert row(rows, "name", "GE4")["addressing"]["type"] == "STATIC"
    assert read_interfaces("04-hub-edge-provisioned", "ut1-hub-1") == NO_ADDRESSES


def test_an_activated_spoke_reads_as_before_activation() -> None:
    before, after = "17-spoke-edges", "19-spoke1-activated"
    assert read_vlans(after, "ut1-spoke-1") == read_vlans(before, "ut1-spoke-1")
    assert read_interfaces(after, "ut1-spoke-1") == read_interfaces(
        before, "ut1-spoke-1"
    )
    assert read_vlans(after, "ut1-spoke-1") == SPOKE_1_VLANS
    assert read_interfaces(after, "ut1-spoke-1") == NO_ADDRESSES


def test_edge_row_for_a_vlan_the_profile_lacks_is_unrepresentable() -> None:
    def vlan_77(data: Any) -> None:
        row(data["lan"]["networks"], "vlanId", 10)["vlanId"] = 77

    found = EdgeLan(*changed("17-spoke-edges", "ut1-spoke-1", vlan_77)).addresses
    assert found == Unrepresentable("VLAN 77: the profile has no such VLAN")


def test_an_edge_vlan_row_of_another_shape_is_unrepresentable() -> None:
    def text_prefix(data: Any) -> None:
        row(data["lan"]["networks"], "vlanId", 10)["cidrPrefix"] = "24"

    found = EdgeLan(*changed("17-spoke-edges", "ut1-spoke-1", text_prefix)).addresses
    assert found == Unrepresentable(
        "VLAN 10: cidrPrefix: Input should be a valid integer"
    )


@pytest.mark.parametrize("flag", [{}, {"override": False}])
def test_an_address_left_on_a_dhcp_port_is_no_address(flag: dict[str, Json]) -> None:
    def addressed_ge3(data: Any) -> None:
        rows = data["routedInterfaces"]
        ge3 = row(rows, "name", "GE3")
        ge3["addressing"] = row(rows, "name", "GE4")["addressing"]
        ge3.pop("override", None)
        ge3.update(flag)

    found = EdgeLan(
        *changed("05-hub-edge-ge4-bgp", "ut1-hub-1", addressed_ge3)
    ).interfaces
    assert found == {**NO_ADDRESSES, "GE4": HUB_GE4}


def test_an_inherited_row_keeps_no_addressing_type_of_its_own() -> None:
    def stale_type(data: Any) -> None:
        row(data["routedInterfaces"], "name", "GE4")["addressing"]["type"] = "DHCP"

    found = EdgeLan(*changed("05-hub-edge-ge4-bgp", "ut1-hub-1", stale_type)).interfaces
    assert isinstance(found, dict)
    assert found["GE4"] == HUB_GE4


def test_a_row_taken_over_unlike_the_ui_holds_only_its_port() -> None:
    def override_ge4(data: Any) -> None:
        ge4 = row(data["routedInterfaces"], "name", "GE4")
        ge4["override"] = True
        ge4["encryptOverlay"] = False

    observed = read_edge(*changed("05-hub-edge-ge4-bgp", "ut1-hub-1", override_ge4))
    assert set(observed.held) == {
        ("interfaces", "GE4"),
        ("overrides", "interfaces", "GE4"),
    }
    assert observed.held["overrides", "interfaces", "GE4"].startswith(
        "port GE4: encryptOverlay is false"
    )


@pytest.mark.parametrize("key", ["interfaceAddress", "tagLogicalId"])
def test_an_edge_port_address_with_a_set_key_is_unrepresentable(key: str) -> None:
    def set_key(data: Any) -> None:
        row(data["routedInterfaces"], "name", "GE4")["addressing"][key] = "x"

    found = EdgeLan(*changed("05-hub-edge-ge4-bgp", "ut1-hub-1", set_key)).interfaces
    assert found == Unrepresentable(f'port GE4 addressing: {key} is "x", not null')


def test_a_row_whose_override_is_not_a_flag_is_unrepresentable() -> None:
    def override_ge4(data: Any) -> None:
        row(data["routedInterfaces"], "name", "GE4")["override"] = "yes"

    found = EdgeLan(
        *changed("05-hub-edge-ge4-bgp", "ut1-hub-1", override_ge4)
    ).interfaces
    assert found == Unrepresentable(
        'port GE4: override is "yes"; the edge overrides the profile'
    )


def test_a_port_address_of_another_shape_is_unrepresentable() -> None:
    def numeric_ip(data: Any) -> None:
        row(data["routedInterfaces"], "name", "GE4")["addressing"]["cidrIp"] = 7

    found = EdgeLan(*changed("05-hub-edge-ge4-bgp", "ut1-hub-1", numeric_ip)).interfaces
    assert found == Unrepresentable("port GE4: cidrIp: Input should be a valid string")


def test_a_port_address_with_a_text_prefix_and_a_numeric_gateway_reads() -> None:
    def spelled(data: Any) -> None:
        addressing = row(data["routedInterfaces"], "name", "GE4")["addressing"]
        addressing["cidrPrefix"] = "30"
        addressing["gateway"] = int(IPv4Address("192.0.2.1"))

    found = EdgeLan(*changed("05-hub-edge-ge4-bgp", "ut1-hub-1", spelled)).interfaces
    assert found == {
        **NO_ADDRESSES,
        "GE4": EdgeInterface(
            address=IPv4Interface("192.0.2.2/30"), gateway=IPv4Address("192.0.2.1")
        ),
    }


def test_an_edge_prefix_and_pool_the_profile_lacks_read_as_the_edges() -> None:
    wire, names = edge_at("03-edge-prefix.3-profile-rewrite", "chk-3-e", WRITE_CHECKS)

    def corp_only(modules: Any) -> None:
        networks = modules["deviceSettings"]["data"]["lan"]["networks"]
        networks.remove(row(networks, "vlanId", 1))

    assert wire.profile is not None
    wire = dataclasses.replace(wire, profile=edited(wire.profile, corp_only))
    assert EdgeLan(wire, names).addresses == {
        "corp": EdgeVlan(
            address=IPv4Interface("10.42.10.1/25"), pool=Pool(start=13, size=100)
        )
    }


def test_a_per_edge_vlan_removed_from_the_profile_leaves_the_edge() -> None:
    wire, names = edge_at(
        "02-profile-vlan-edge-rows.2-remove-addressed-per-edge-vlan",
        "chk-2-e",
        WRITE_CHECKS,
    )
    assert EdgeLan(wire, names).addresses == {}
