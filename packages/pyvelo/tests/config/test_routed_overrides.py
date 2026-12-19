import copy
import dataclasses
import json
from ipaddress import IPv4Address, IPv4Interface
from typing import Any, Final

import pytest
from fill_helpers import row_named
from lab_stages import LAB, edge_at, edited, readable
from put_context import desired_at
from pyvelo.config.bindings.base import Read, Unrepresentable
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.bindings.edge_interfaces_get import EDGE_INTERFACES
from pyvelo.config.bindings.edge_overrides_get import PORT_OVERRIDES
from pyvelo.config.bindings.edge_overrides_put import put_override_port
from pyvelo.config.bindings.module_writes import put_source
from pyvelo.config.bindings.override_rows import (
    is_sfp,
    override_row,
    read_override,
)
from pyvelo.config.bindings.wan_links_get import WAN_LINKS, read_link
from pyvelo.config.model.edge import Edge
from pyvelo.config.model.edge_overrides import (
    EdgeInterface,
    EdgeOverrides,
    PortOverride,
    RoutedOverride,
)
from pyvelo.config.model.wan_link import WanLink
from pyvelo.config.read import read_edge
from pyvelo.config.snapshot import EdgeWire, ProfileWire
from pyvelo.core.json import Json
from pyvelo.wire.fills import completed, completed_edge, newest_fill

STAGE: Final = "05-hub-edge-ge4-bgp"
UI_TAKEOVERS: Final = [
    json.loads(line)
    for line in (LAB / "overrides" / "ui_takeover.jsonl").read_text().splitlines()
]
UI_ADDRESSED: Final = json.loads(
    (LAB / "overrides" / "ui_takeover_addressed.jsonl").read_text()
)
UI_USER_OVERLAY: Final = json.loads(
    (LAB / "overrides" / "ui_user_overlay.jsonl").read_text()
)
UI_WAN_DHCP: Final = RoutedOverride(mode="routed", role="wan", addressing="dhcp")
USER_DEFINED: Final = UI_WAN_DHCP.model_copy(update={"overlay": "user_defined"})
LAN_STATIC: Final = RoutedOverride(
    mode="routed",
    role="lan",
    addressing="static",
    segment="Global Segment",
    address=IPv4Interface("10.141.3.1/24"),
)
HUB_GE4: Final = EdgeInterface(address=IPv4Interface("192.0.2.2/30"))


def device_settings(wire: EdgeWire | ProfileWire) -> Any:
    found: Any = wire.modules["deviceSettings"]["data"]
    return found


def routed(wire: EdgeWire, port: str) -> Any:
    return row_named(device_settings(wire)["routedInterfaces"], port)


def profile_routed(wire: EdgeWire, port: str) -> Any:
    assert wire.profile is not None
    blocks = device_settings(wire.profile)["models"]
    return row_named(blocks["edge6X0"]["routedInterfaces"], port)


def in_profile(wire: EdgeWire, port: str, change: Any) -> EdgeWire:
    assert wire.profile is not None

    def changed(modules: Any) -> None:
        blocks = modules["deviceSettings"]["data"]["models"]
        change(row_named(blocks["edge6X0"]["routedInterfaces"], port))

    return dataclasses.replace(wire, profile=edited(wire.profile, changed))


def ge5_static_in_profile(wire: EdgeWire) -> EdgeWire:
    return in_profile(wire, "GE5", lambda row: row["addressing"].update(type="STATIC"))


def hub() -> tuple[EdgeWire, Edge]:
    wire, names = edge_at(STAGE, "ut1-hub-1")
    wire = ge5_static_in_profile(wire)
    observed = read_edge(wire, names)
    assert observed.held == {}
    assert isinstance(observed.value, Edge)
    return wire, observed.value


def taking_over(edge: Edge, **ports: RoutedOverride) -> Edge:
    interfaces = {p: i for p, i in edge.interfaces.items() if p not in ports}
    return edge.model_copy(
        update={
            "interfaces": interfaces,
            "overrides": EdgeOverrides(interfaces=dict[str, PortOverride](ports)),
        }
    )


def written(wire: EdgeWire, edge: Edge) -> EdgeWire:
    return put_source(wire, "deviceSettings", edge, desired_at(STAGE))


def read_back(wire: EdgeWire) -> Any:
    return read_edge(wire, edge_at(STAGE, "ut1-hub-1")[1])


@pytest.mark.parametrize(
    "case", UI_TAKEOVERS, ids=[f"{c['family']}-{c['port']}" for c in UI_TAKEOVERS]
)
def test_a_ui_take_over_reads_and_is_rebuilt_as_the_ui_wrote_it(case: Any) -> None:
    sfp = is_sfp(case["family"], case["port"])
    found = read_override("port", case["ui"], case["profile"], {}, sfp=sfp)
    assert found == UI_WAN_DHCP
    assert isinstance(found, RoutedOverride)
    built = override_row(case["profile"], found, -1, sfp=sfp, stored=case["ui"])
    assert built == case["ui"]


def test_an_addressed_ui_take_over_reads_and_is_rebuilt() -> None:
    profile, ui = UI_ADDRESSED["profile"], UI_ADDRESSED["ui"]
    found = read_override("port", ui, profile, {0: "Global Segment"}, sfp=False)
    assert found == RoutedOverride(
        mode="routed",
        role="lan",
        addressing="static",
        segment="Global Segment",
        address=IPv4Interface("192.0.2.6/30"),
        gateway=IPv4Address("192.0.2.5"),
    )
    assert isinstance(found, RoutedOverride)
    assert override_row(profile, found, 0, sfp=False, stored=ui) == ui


def test_a_ui_user_defined_overlay_reads_and_is_rebuilt_with_its_link() -> None:
    profile, ui = UI_USER_OVERLAY["profile"], UI_USER_OVERLAY["ui"]
    found = read_override("port", ui, profile, {}, sfp=False)
    assert found == USER_DEFINED
    assert isinstance(found, RoutedOverride)
    assert override_row(profile, found, -1, sfp=False, stored=ui) == ui
    link = read_link(UI_USER_OVERLAY["link"])
    assert not isinstance(link, Unrepresentable)
    assert link[1].interfaces == ("GE3",)


def test_an_addressed_take_over_with_null_dhcp_options_reads() -> None:
    profile, ui = UI_ADDRESSED["profile"], copy.deepcopy(UI_ADDRESSED["ui"])
    ui["dhcpServer"]["options"] = None
    found = read_override("port", ui, profile, {0: "Global Segment"}, sfp=False)
    assert isinstance(found, RoutedOverride)


def test_a_static_override_is_written_with_the_dhcp_server_keys_the_ui_stores() -> None:
    wire, edge = hub()
    row = routed(written(wire, taking_over(edge, GE3=LAN_STATIC)), "GE3")
    ui = UI_ADDRESSED["ui"]
    assert row["dhcpServer"] == ui["dhcpServer"]
    assert row["v6Detail"]["dhcpServer"] == ui["v6Detail"]["dhcpServer"]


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
def test_an_override_reads_back_as_written(port: str, override: RoutedOverride) -> None:
    wire, edge = hub()
    after = written(wire, taking_over(edge, **{port: override}))
    observed = read_back(after)
    assert observed.held == {}
    assert observed.value.port_overrides == {port: override}
    assert port not in observed.value.interfaces
    row = routed(after, port)
    assert row["override"] is True
    stated = WIRE_OVERLAYS[row["wanOverlay"]]
    assert (stated.role, stated.overlay) == (override.role, override.overlay)
    assert row["v6Detail"]["wanOverlay"] == (
        "DISABLED" if override.role == "lan" else "AUTO_DISCOVERED"
    )
    assert row["segmentId"] == (0 if override.role == "lan" else -1)


def test_an_override_turned_off_writes_the_profile_row_with_the_edge_address() -> None:
    wire, edge = hub()
    overridden = written(wire, taking_over(edge, GE4=UI_WAN_DHCP))
    given_back = written(overridden, edge)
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
    assert observed.value.interfaces["GE4"] == HUB_GE4
    assert observed.value.overrides is None


def pppoe_ge5(wire: EdgeWire) -> EdgeWire:
    ui: Any = override_row(
        profile_routed(wire, "GE5"), UI_WAN_DHCP, -1, sfp=False, stored={}
    )
    ui["addressing"]["type"] = "PPPOE"

    def held(modules: Any) -> None:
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
    after = written(held, taking_over(edge, GE3=LAN_STATIC))
    assert routed(after, "GE5") == routed(held, "GE5")
    assert read_back(after).value.port_overrides == {"GE3": LAN_STATIC}


def test_a_static_override_needs_its_address_to_read() -> None:
    wire, edge = hub()
    after = written(wire, taking_over(edge, GE3=LAN_STATIC))
    routed(after, "GE3")["addressing"] |= {
        "cidrIp": None,
        "cidrPrefix": None,
        "netmask": None,
    }
    found = readable(PORT_OVERRIDES.get(after, edge_at(STAGE, "ut1-hub-1")[1]))
    assert isinstance(found["GE3"], Unrepresentable)
    assert "a static port needs an address" in found["GE3"].reason


def test_the_fill_adds_nothing_to_an_override_row_the_put_builds() -> None:
    fill = newest_fill()
    wire, _ = hub()
    assert wire.profile is not None
    profile = completed("deviceSettings", device_settings(wire.profile), fill)
    models: Any = profile["models"]
    made = row_named(models["edge6X0"]["routedInterfaces"], "GE3")
    built = override_row(made, LAN_STATIC, 0, sfp=False, stored={})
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
    found = EDGE_INTERFACES.get(pppoe_ge5(wire), edge_at(STAGE, "ut1-hub-1")[1])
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
    "lag": ({"lacp": {}}, "overriding a LAG port is not supported yet"),
    "flag": ({"natDirect": True}, "natDirect is true, not false"),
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
    after = written(wire, taking_over(edge, GE3=LAN_STATIC))
    routed(after, "GE3").update(keys)
    found = readable(PORT_OVERRIDES.get(after, edge_at(STAGE, "ut1-hub-1")[1]))
    assert isinstance(held := found["GE3"], Unrepresentable)
    assert reason in held.reason


UNTAKEABLE: Final[dict[str, tuple[str, dict[str, Json], str]]] = {
    "lag": ("LAG1", {}, "port LAG1: overriding a LAG port is not supported yet"),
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
        put_override_port(wire, port, UI_WAN_DHCP, desired_at(STAGE))
    assert str(refused.value) == reason


def serving_dhcp_on_ge4(wire: EdgeWire) -> EdgeWire:
    def serve(modules: Any) -> None:
        row = routed_in(modules, "GE4")
        row["dhcpServer"] |= {"enabled": True, "numDhcpAddr": 1}
        row["dhcpServer"]["dhcpRelay"] = {"enabled": False, "servers": []}
        row["v6Detail"]["dhcpServer"] = {"enabled": True, "numDhcpAddr": 5}

    return edited(wire, serve)


def routed_in(modules: Any, port: str) -> Any:
    return row_named(modules["deviceSettings"]["data"]["routedInterfaces"], port)


def test_the_edge_dhcp_server_survives_a_take_over_and_a_give_back() -> None:
    wire, edge = hub()
    serving = serving_dhcp_on_ge4(wire)
    stored = copy.deepcopy(routed(serving, "GE4"))
    ge4 = LAN_STATIC.model_copy(update={"address": IPv4Interface("192.0.2.2/30")})
    taken = written(serving, taking_over(edge, GE4=ge4))
    assert routed(taken, "GE4")["dhcpServer"] == {**stored["dhcpServer"], "options": []}
    assert (
        routed(taken, "GE4")["v6Detail"]["dhcpServer"]
        == stored["v6Detail"]["dhcpServer"]
    )
    assert read_back(taken).value.port_overrides == {"GE4": ge4}
    back = routed(written(taken, edge), "GE4")
    assert back["dhcpServer"] == {**stored["dhcpServer"], "options": []}
    assert back["v6Detail"]["dhcpServer"] == stored["v6Detail"]["dhcpServer"]


def test_an_ignored_key_the_edge_row_lacks_is_not_written() -> None:
    wire, edge = hub()
    wire = in_profile(wire, "GE3", lambda row: row.update(vnfInsertion=False))
    assert "vnfInsertion" not in routed(wire, "GE3")
    after = written(wire, taking_over(edge, GE3=LAN_STATIC))
    assert "vnfInsertion" not in routed(after, "GE3")


def with_link_on(wire: EdgeWire, port: str) -> EdgeWire:
    link = UI_USER_OVERLAY["link"] | {"interfaces": [port]}
    modules = {**wire.modules, "WAN": {"data": {"links": [link]}}}
    return dataclasses.replace(wire, modules=modules)


def links_of(wire: EdgeWire) -> Read[dict[str, WanLink] | None]:
    return WAN_LINKS.get(wire, edge_at(STAGE, "ut1-hub-1")[1])


def test_a_link_reads_on_a_port_the_edge_takes_over_as_wan() -> None:
    wire, edge = hub()
    after = with_link_on(written(wire, taking_over(edge, GE4=USER_DEFINED)), "GE4")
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
        "WAN link 'isp-a': port GE5: addressing.type \"PPPOE\" is not supported yet"
    )
