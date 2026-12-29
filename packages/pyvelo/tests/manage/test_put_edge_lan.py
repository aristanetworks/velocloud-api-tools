import dataclasses
from ipaddress import IPv4Address, IPv4Interface
from typing import Any, Final

import pytest
from fake_vco_ui import ui_drops_override
from fill_helpers import edge_filled, row_named
from lab_pair_rows import provisioned
from lab_pairs import derived_before
from lab_stages import (
    SPOKE_EDGES_STAGE,
    edge_at,
    edited,
    readable,
    readable_keys,
)
from put_context import desired_at
from pyvelo.core.json import Json
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.edge_lan import EdgeLan
from pyvelo.manage.bindings.puts import (
    EDGE_INTERFACES_PUT,
    EDGE_LAGS_PUT,
    EDGE_LOCAL_VLANS_PUT,
    EDGE_OVERRIDES_PUT,
    EDGE_PUTS,
    EDGE_VLANS_PUT,
    HIGH_AVAILABILITY_PUT,
    WAN_LINKS_PUT,
)
from pyvelo.manage.bindings.switched_rows import vlan_ports
from pyvelo.manage.bindings.vlan_dhcp_get import dhcp_pool
from pyvelo.manage.bindings.vlans_get import VLANS, networks
from pyvelo.manage.bindings.vlans_put import put_vlans
from pyvelo.manage.model.edge_overrides import EdgeInterface
from pyvelo.manage.model.edge_vlans import EdgeVlan
from pyvelo.manage.model.vlan import PerEdge
from pyvelo.manage.snapshot import EdgeWire
from schedule_helpers import SPOKE_1
from wire_approx import differences

CORP: Final = EdgeVlan(address=IPv4Interface("10.1.10.1/24"))
GUEST: Final = EdgeVlan(address=IPv4Interface("10.1.20.1/24"))


def spoke_1(stage: str = SPOKE_EDGES_STAGE) -> EdgeWire:
    return edge_at(stage, "ut1-spoke-1")[0]


def hub_1(stage: str) -> EdgeWire:
    return edge_at(stage, "ut1-hub-1")[0]


def row(wire: Any, name: str) -> dict[str, Json]:
    return row_named(networks(wire), name)


def routed(wire: EdgeWire, port: str) -> Any:
    data: Any = wire.modules["deviceSettings"]["data"]
    return row_named(data["routedInterfaces"], port)


def put_vlans_at(wire: EdgeWire, value: dict[str, EdgeVlan], stage: str) -> EdgeWire:
    return EDGE_VLANS_PUT.put(wire, value, desired_at(stage))


def test_vlan_ports_skips_a_port_row_without_a_name() -> None:
    wire, _ = edge_at(SPOKE_EDGES_STAGE, SPOKE_1.name)
    assert vlan_ports(wire, 10) == ["GE1", "GE2"]

    def drop(modules: dict[str, Any]) -> None:
        lan = modules["deviceSettings"]["data"]["models"]["edge6X0"]["lan"]
        del lan["interfaces"][0]["name"]

    assert wire.profile is not None
    profile = edited(wire.profile, drop)
    assert vlan_ports(dataclasses.replace(wire, profile=profile), 10) == ["GE2"]


def test_edge_puts_are_registered() -> None:
    assert EDGE_PUTS == (
        EDGE_VLANS_PUT,
        EDGE_INTERFACES_PUT,
        EDGE_LAGS_PUT,
        EDGE_LOCAL_VLANS_PUT,
        EDGE_OVERRIDES_PUT,
        WAN_LINKS_PUT,
        HIGH_AVAILABILITY_PUT,
    )


def test_new_edge_rows_copy_the_profile_row_and_derive_ports() -> None:
    before = derived_before(provisioned(SPOKE_EDGES_STAGE, SPOKE_1))
    put = put_vlans_at(before, {"corp": CORP, "guest": GUEST}, SPOKE_EDGES_STAGE)
    written, stored = edge_filled(put), edge_filled(spoke_1())
    assert [r["interfaces"] for r in networks(written)] == [
        ["GE1", "GE2"],
        ["GE2"],
        ["GE2"],
    ]
    for name in ("corp", "guest", "voice"):
        assert differences(row(stored, name), row(written, name)) == []


def test_removing_an_address_keeps_the_stored_prefix() -> None:
    wire = spoke_1()
    written = put_vlans_at(wire, {"guest": GUEST}, SPOKE_EDGES_STAGE)
    assert row(written, "corp")["cidrIp"] is None
    assert row(written, "corp")["cidrPrefix"] == row(wire, "corp")["cidrPrefix"] == 24


def test_edge_vlan_put_refuses_an_edge_without_profile() -> None:
    wire = dataclasses.replace(spoke_1(), profile=None)
    with pytest.raises(PutError, match="no profile"):
        put_vlans_at(wire, {"corp": CORP}, SPOKE_EDGES_STAGE)


def with_corp_prefix(wire: EdgeWire, length: int) -> EdgeWire:
    assert wire.profile is not None
    _, names = edge_at(SPOKE_EDGES_STAGE, "ut1-spoke-1")
    vlans = readable(VLANS.get(wire.profile, names))
    narrow = PerEdge(mode="per_edge", prefix_length=length)
    vlans["corp"] = vlans["corp"].model_copy(update={"addressing": narrow})
    profile = put_vlans(wire.profile, vlans, desired_at(SPOKE_EDGES_STAGE))
    return dataclasses.replace(wire, profile=profile)


@pytest.mark.parametrize("length", [25, 28, 30])
def test_edge_rows_carry_the_pool_of_the_profile_prefix(length: int) -> None:
    wire = with_corp_prefix(spoke_1(), length)
    value = {"corp": EdgeVlan(address=IPv4Interface(f"10.1.10.1/{length}"))}
    written = put_vlans_at(wire, value | {"guest": GUEST}, SPOKE_EDGES_STAGE)
    pool = dhcp_pool(length)
    corp = row(written, "corp")
    assert (corp["netmask"], corp["baseDhcpAddr"], corp["numDhcpAddr"]) == (
        pool.netmask,
        pool.base,
        pool.count,
    )
    names = edge_at(SPOKE_EDGES_STAGE, "ut1-spoke-1")[1]
    assert EdgeLan(written, names).addresses == value | {"guest": GUEST}


def test_profile_prefix_change_rewrites_the_edge_pool() -> None:
    wire = with_corp_prefix(spoke_1(), 25)
    assert row(wire, "corp")["numDhcpAddr"] == dhcp_pool(24).count
    value = {"corp": EdgeVlan(address=IPv4Interface("10.1.10.1/25")), "guest": GUEST}
    corp = row(put_vlans_at(wire, value, SPOKE_EDGES_STAGE), "corp")
    pool = dhcp_pool(25)
    assert (corp["netmask"], corp["baseDhcpAddr"], corp["numDhcpAddr"]) == (
        pool.netmask,
        pool.base,
        pool.count,
    )


def test_a_missing_row_on_an_addressed_edge_is_refused() -> None:
    def drop_voice(modules: Any) -> None:
        lan = modules["deviceSettings"]["data"]["lan"]
        lan["networks"] = [r for r in lan["networks"] if r["name"] != "voice"]

    wire = edited(spoke_1(), drop_voice)
    with pytest.raises(PutError, match="voice"):
        put_vlans_at(wire, {"corp": CORP, "guest": GUEST}, SPOKE_EDGES_STAGE)


def test_an_edge_vlan_row_the_profile_lacks_is_refused() -> None:
    def extra(modules: Any) -> None:
        lan = modules["deviceSettings"]["data"]["lan"]
        lan["networks"].append(lan["networks"][0] | {"vlanId": 99, "name": "x99"})

    wire = edited(spoke_1(), extra)
    value = readable(
        EdgeLan(spoke_1(), edge_at(SPOKE_EDGES_STAGE, "ut1-spoke-1")[1]).addresses
    )
    with pytest.raises(
        PutError, match="the edge has a row for VLAN 99 the profile lacks"
    ):
        put_vlans_at(wire, value, SPOKE_EDGES_STAGE)


def test_existing_rows_keep_their_interfaces() -> None:
    stage = "35-scratch-vlan"
    wire, names = edge_at(stage, "ut1-spoke-1")
    value = readable(EdgeLan(wire, names).addresses)
    value["corp"] = EdgeVlan(address=IPv4Interface("10.9.10.1/24"))
    written = put_vlans_at(wire, value, stage)
    assert row(written, "corp")["cidrIp"] == "10.9.10.1"
    assert [r["interfaces"] for r in networks(written)] == [
        r["interfaces"] for r in networks(wire)
    ]
    assert row(written, "scratch")["interfaces"] == ["GE2"]


def interfaces_at(stage: str, **ports: EdgeInterface) -> dict[str, EdgeInterface]:
    wire, names = edge_at(stage, "ut1-hub-1")
    return readable_keys(EdgeLan(wire, names).interfaces) | ports


def test_first_address_on_a_copied_row_is_stamped_as_the_ui_did() -> None:
    stage = "04-hub-edge-provisioned"
    ge4 = EdgeInterface(address=IPv4Interface("192.0.2.2/30"))
    value = interfaces_at(stage, GE4=ge4)
    written = EDGE_INTERFACES_PUT.put(hub_1(stage), value, desired_at(stage))
    assert routed(written, "GE4") == routed(hub_1("05-hub-edge-ge4-bgp"), "GE4")


def test_first_address_on_a_row_given_back_is_stamped_too() -> None:
    stage = "04-hub-edge-provisioned"

    def given_back(modules: Any) -> None:
        rows = modules["deviceSettings"]["data"]["routedInterfaces"]
        row_named(rows, "GE4")["override"] = False

    wire = edited(hub_1(stage), given_back)
    ge4 = EdgeInterface(address=IPv4Interface("192.0.2.2/30"))
    value = interfaces_at(stage, GE4=ge4)
    written = EDGE_INTERFACES_PUT.put(wire, value, desired_at(stage))
    assert routed(written, "GE4") == routed(hub_1("05-hub-edge-ge4-bgp"), "GE4")


def test_ports_without_addresses_are_left_as_provisioning_copied() -> None:
    stage = "04-hub-edge-provisioned"
    wire = hub_1(stage)
    value = dict.fromkeys(interfaces_at(stage), EdgeInterface())
    written = EDGE_INTERFACES_PUT.put(wire, value, desired_at(stage))
    data: Any = wire.modules["deviceSettings"]["data"]
    found: Any = written.modules["deviceSettings"]["data"]
    assert found["routedInterfaces"] == data["routedInterfaces"]


def without_override(modules: Any) -> None:
    ui_drops_override(modules["deviceSettings"]["data"]["routedInterfaces"])


@pytest.mark.parametrize("ui_saved", [False, True])
def test_removing_an_address_from_an_inherited_row_is_refused(
    *, ui_saved: bool
) -> None:
    stage = "05-hub-edge-ge4-bgp"
    value = interfaces_at(stage, GE4=EdgeInterface())
    wire = edited(hub_1(stage), without_override) if ui_saved else hub_1(stage)
    with pytest.raises(PutError, match="GE4"):
        EDGE_INTERFACES_PUT.put(wire, value, desired_at(stage))


def test_a_changed_address_changes_only_the_addressing_of_a_row() -> None:
    stage = "05-hub-edge-ge4-bgp"
    wire = edited(hub_1(stage), without_override)
    value = interfaces_at(
        stage, GE4=EdgeInterface(address=IPv4Interface("192.0.2.6/30"))
    )
    written = EDGE_INTERFACES_PUT.put(wire, value, desired_at(stage))
    before, after = routed(wire, "GE4"), routed(written, "GE4")
    assert after == before | {
        "addressing": before["addressing"] | {"cidrIp": "192.0.2.6"}
    }


@pytest.mark.parametrize(
    ("key", "stored"),
    [("cidrPrefix", "30"), ("gateway", int(IPv4Address("192.0.2.1")))],
    ids=["prefix-as-text", "gateway-as-int"],
)
def test_an_unchanged_port_keeps_its_stored_addressing(key: str, stored: Json) -> None:
    stage = "05-hub-edge-ge4-bgp"

    def restored(modules: Any) -> None:
        data = modules["deviceSettings"]["data"]
        ge4 = row_named(data["routedInterfaces"], "GE4")
        ge4["addressing"][key] = stored

    wire = edited(hub_1(stage), restored)
    names = edge_at(stage, "ut1-hub-1")[1]
    value = readable_keys(EdgeLan(wire, names).interfaces)
    written = EDGE_INTERFACES_PUT.put(wire, value, desired_at(stage))
    assert routed(written, "GE4") == routed(wire, "GE4")


def without_ge4(modules: Any) -> None:
    data = modules["deviceSettings"]["data"]
    data["routedInterfaces"] = [
        r for r in data["routedInterfaces"] if r["name"] != "GE4"
    ]


def test_a_static_port_with_no_edge_row_and_nothing_wanted_is_left() -> None:
    stage = "38-transport-groups"
    wire = edited(hub_1(stage), without_ge4)
    names = edge_at(stage, "ut1-hub-1")[1]
    value = readable_keys(EdgeLan(wire, names).interfaces)
    assert value["GE4"] == EdgeInterface()
    written = EDGE_INTERFACES_PUT.put(wire, value, desired_at(stage))
    assert written.modules == wire.modules


def test_a_static_port_with_no_edge_row_cannot_take_an_address() -> None:
    stage = "38-transport-groups"
    wire = edited(hub_1(stage), without_ge4)
    names = edge_at(stage, "ut1-hub-1")[1]
    value = readable_keys(EdgeLan(wire, names).interfaces)
    value["GE4"] = EdgeInterface(
        address=IPv4Interface("192.0.2.2/30"), gateway=IPv4Address("192.0.2.1")
    )
    with pytest.raises(PutError, match="the edge has no routed row for port GE4"):
        EDGE_INTERFACES_PUT.put(wire, value, desired_at(stage))
