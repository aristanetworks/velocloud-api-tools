import copy
import functools
import itertools
import json
from collections.abc import Callable, Iterator
from typing import Any, Final, get_args

import pytest
from lab_stages import LAB, ROOTS, snapshot
from lab_vco import LabVco
from lag_helpers import MEMBER_ROW
from pyvelo.manage.bindings.override_rows import override_row
from pyvelo.manage.model.edge_overrides import RoutedWanOverride
from pyvelo.view import Answer, TenantView
from pyvelo.view.not_covered import (
    NOT_COVERED,
    NOT_SETTINGS,
    ConfigSection,
    RuleSection,
)
from pyvelo.view.sections import SECTIONS
from view_helpers import LONGEST, changed, lab, opened

SUMMARY = """\
interfaces 8 | vlans 3 (1 overridden) | wan_links 0 | vpn ON [profile] | \
firewall ON [profile], 2 rules | business_policy 23 rules
static routes 0 | BGP off | OSPF off | HA off | SNMP off | NTP off | syslog off | \
NetFlow off"""


def settings(modules: Any) -> Any:
    return modules["deviceSettings"]["data"]


def segment(modules: Any) -> Any:
    return settings(modules)["segments"][0]


def named(rows: list[dict[str, Any]], name: str) -> dict[str, Any]:
    [found] = [row for row in rows if row["name"] == name]
    return found


async def asked(vco: LabVco, section: Any = None, name: str = "ut1-spoke-2") -> Answer:
    return await (await opened(vco)).edge(name, section)


def body(answer: Answer) -> list[str]:
    return answer.text.splitlines()[1:]


async def every_answer(view: TenantView) -> str:
    texts = [(await view.outline()).text]
    answers = [await view.edge("ut1-spoke-2"), await view.profile("ut1-spoke")]
    for config in get_args(ConfigSection.__value__):
        answers.append(await view.edge("ut1-spoke-2", config))
        answers.append(await view.profile("ut1-spoke", config))
    for section in get_args(RuleSection.__value__):
        answers.append(await view.rules("edge", "ut1-spoke-2", section))
        answers.append(await view.rules("profile", "ut1-spoke", section))
    for answer in answers:
        assert len(answer.text) <= LONGEST
        texts.append(answer.text)
    return "\n".join(texts)


async def test_the_summary_gives_the_size_or_switch_of_every_section() -> None:
    answer = await asked(lab())
    assert "\n".join(body(answer)[:2]) == SUMMARY
    gaps = {one.where for one in answer.unseen if one.kind == "not_covered"}
    for what in ("NAT", "DNS", "BFD", "TACACS", "VNFs", "Zscaler", "loopbacks"):
        assert any(what in gap for gap in gaps), what
    assert len(answer.text) < 1600


async def test_a_static_route_on_the_edge_is_in_its_routing() -> None:
    def add(modules: Any) -> None:
        segment(modules)["routes"]["static"].append(
            {"destination": "10.50.0.0", "cidrPrefix": "16", "gateway": "10.2.10.9"}
        )

    vco = lab(edge=add)
    routing = await asked(vco, "routing")
    line = "  static route: 10.50.0.0/16 via 10.2.10.9 [edge]"
    assert line in routing.text.splitlines()
    assert "static routes 1 |" in (await asked(vco)).text


async def test_ha_that_is_on_is_in_the_summary() -> None:
    def turn_on(modules: Any) -> None:
        settings(modules)["ha"]["enabled"] = True

    assert "HA ON [edge]" in (await asked(lab(edge=turn_on))).text


async def test_a_fact_both_layers_set_is_given_twice_with_labels() -> None:
    def syslog(*, on: bool) -> Callable[[Any], None]:
        return lambda modules: segment(modules).update(
            syslog={"enabled": on, "collectors": []}
        )

    vco = lab(edge=syslog(on=False), profile=syslog(on=True))
    lines = (await asked(vco, "services")).text.splitlines()
    assert [line for line in lines if line.startswith("  syslog")] == [
        "  syslog: off [edge]",
        "  syslog: ON [profile]",
    ]
    assert "syslog off [edge] ON [profile]" in (await asked(vco)).text


async def test_the_interfaces_join_the_profiles_port_and_the_edges_values() -> None:
    lines = body(await asked(lab(), "interfaces"))
    assert "  GE1: access, vlan 10 [profile]" in lines
    assert "  GE2: trunk, vlans 10 20 30 [profile]" in lines
    assert "  GE3: wan, addressing dhcp, advertise false [profile]" in lines
    assert sum(line.startswith("  ") for line in lines) == 8


@pytest.mark.parametrize("subject", ["edge", "profile"])
async def test_the_ports_name_each_sides_usual_settings(subject: str) -> None:
    view = await opened(lab())
    answer = (
        await view.edge("ut1-spoke-2", "interfaces")
        if subject == "edge"
        else await view.profile("ut1-spoke", "interfaces")
    )
    assert (
        "left out where usual: ping_response true, dns_proxy false,"
        " lldp false, rpf specific; on a lan port, segment Global Segment,"
        " nat_direct false, edge_to_edge_encryption false, underlay_accounting false;"
        " on a wan port, overlay auto_detected, nat_direct true,"
        " edge_to_edge_encryption true, underlay_accounting true"
    ) in body(answer)


async def test_a_lag_is_listed_only_where_the_edge_takes_it_over() -> None:
    def take_over(modules: Any) -> None:
        rows = settings(modules)["routedInterfaces"]
        next(r for r in rows if r["name"] == "LAG1")["override"] = True

    lines = body(await asked(lab(edge=take_over), "interfaces"))
    [lag] = [line for line in lines if line.startswith("  LAG")]
    assert lag.startswith("  LAG1: wan, addressing dhcp, ")


async def test_a_lags_members_are_listed_as_its_members() -> None:
    def join(modules: Any) -> None:
        rows = settings(modules)["routedInterfaces"]
        lag, port = named(rows, "LAG1"), named(rows, "GE3")
        lag |= {"override": True, "slaveInterfaces": [{"name": "GE3"}]}
        port.clear()
        port |= MEMBER_ROW | {"name": "GE3"}

    lines = body(await asked(lab(edge=join), "interfaces"))
    assert "  GE3: member of LAG1 [edge]" in lines
    [lag] = [line for line in lines if line.startswith("  LAG1")]
    assert "members GE3" in lag


async def test_the_vlans_join_the_profiles_vlan_and_the_edges_address() -> None:
    lines = body(await asked(lab(), "vlans"))
    assert (
        "  10 (corp): advertise true, addressing per_edge [profile];"
        " address 10.2.10.1/24 [edge]" in lines
    )
    [voice] = [line for line in lines if line.startswith("  30 (voice): ")]
    assert "addressing address 172.16.30.1/24" in voice
    assert voice.endswith(" [profile]")
    assert lines[0].startswith("left out where usual: segment Global Segment, ")


async def test_the_vlans_come_in_the_order_of_their_ids() -> None:
    def add(modules: Any) -> None:
        networks = settings(modules)["lan"]["networks"]
        networks.append(copy.deepcopy(networks[0]) | {"name": "low", "vlanId": 5})
        networks.append(copy.deepcopy(networks[0]) | {"name": "", "vlanId": 77})
        networks.reverse()

    lines = body(await asked(lab(profile=add), "vlans"))
    headings = [line.split(":")[0].strip() for line in lines if line.startswith("  ")]
    assert headings == ["5 (low)", "10 (corp)", "20 (guest)", "30 (voice)", "77"]


async def test_a_vlan_that_cannot_be_read_is_named_by_its_id_and_name() -> None:
    def odd(modules: Any) -> None:
        named(settings(modules)["lan"]["networks"], "corp")["netmask"] = "odd"

    answer = await asked(lab(profile=odd), "vlans")
    [held] = [one for one in answer.unseen if one.where.startswith("profile VLAN 10 ")]
    assert held.where == "profile VLAN 10 (corp)"
    assert held.reason.startswith("VLAN 10 (corp): netmask is ")


@pytest.mark.parametrize(
    ("stored", "heading", "where"),
    [
        (
            {"name": "", "vlanId": "x"},
            'a VLAN row (vlanId "x")',
            'a VLAN row (vlanId "x") of the profile',
        ),
        ({"name": ""}, "a VLAN row", "a VLAN row of the profile"),
        (
            {"name": "corp", "vlanId": "x"},
            'corp (vlanId "x")',
            'profile VLAN corp (vlanId "x")',
        ),
        ({"name": "corp"}, "corp", "profile VLAN corp"),
    ],
)
async def test_a_vlan_with_no_usable_id_is_named_by_what_its_row_stores(
    stored: dict[str, str], heading: str, where: str
) -> None:
    def odd(modules: Any) -> None:
        row = named(settings(modules)["lan"]["networks"], "corp")
        del row["vlanId"]
        row.update(stored)

    answer = await asked(lab(profile=odd), "vlans")
    assert [line for line in body(answer) if line.startswith(f"  {heading}: ")]
    assert where in [one.where for one in answer.unseen]


async def test_a_vlan_the_edge_takes_over_is_the_edges_and_is_counted() -> None:
    vco = lab()
    lines = body(await asked(vco, "vlans"))
    [guest] = [line for line in lines if line.startswith("  20 (guest): ")]
    assert guest.startswith("  20 (guest): dhcp server, dhcp lease 1h, ")
    assert guest.endswith(", address 10.2.20.1/24 [edge]")
    assert "vlans 3 (1 overridden)" in (await asked(vco)).text


async def test_an_edge_with_its_own_firewall_still_shows_its_vlans_and_ports() -> None:
    def override(modules: Any) -> None:
        modules["firewall"]["metadata"]["override"] = True

    for section in ("interfaces", "vlans"):
        plain, own = (
            await asked(lab(), section),
            await asked(lab(edge=override), section),
        )
        assert own == plain
    assert (
        "interfaces 8 | vlans 3 (1 overridden) |"
        in (await asked(lab(edge=override))).text
    )


async def test_a_port_that_cannot_be_read_is_unseen_and_the_others_print() -> None:
    def odd(modules: Any) -> None:
        rows = settings(modules)["models"]["edge6X0"]["routedInterfaces"]
        next(r for r in rows if r["name"] == "GE3")["natDirect"] = "no"

    vco = lab(profile=odd)
    answer = await asked(vco, "interfaces")
    [held] = [one for one in answer.unseen if one.kind == "held" and "GE3" in one.where]
    assert "natDirect" in held.reason
    assert "  GE4: wan, addressing dhcp, advertise false [profile]" in answer.text
    assert "cannot be shown" in (await asked(vco)).text.splitlines()[1]


async def test_vlans_that_cannot_be_read_give_the_reason_not_an_empty_list() -> None:
    def odd(modules: Any) -> None:
        for row in settings(modules)["lan"]["networks"]:
            row["vlanId"] = "x"

    answer = await asked(lab(profile=odd), "vlans")
    assert "none" not in answer.text.splitlines()[2:3]
    assert any(one.kind == "held" for one in answer.unseen)
    summary = (await asked(lab(profile=odd))).text
    assert "vlans 0 |" not in summary


async def test_an_address_is_shown_though_another_vlan_has_no_row() -> None:
    def add(modules: Any) -> None:
        networks = settings(modules)["lan"]["networks"]
        networks.append(copy.deepcopy(networks[0]) | {"name": "extra", "vlanId": 77})

    lines = body(await asked(lab(profile=add), "vlans"))
    [corp] = [line for line in lines if line.startswith("  10 (corp): ")]
    assert corp.endswith("; address 10.2.10.1/24 [edge]")
    [extra] = [line for line in lines if line.startswith("  77 (extra): ")]
    assert extra.endswith("; no row on the edge [edge]")


async def test_the_vpn_names_its_hubs() -> None:
    lines = body(await asked(lab(), "vpn"))
    assert (
        "  VPN: ON, hubs ut1-hub-1, backhaul ut1-hub-1, conditional_backhaul true"
        " [profile]"
    ) in lines
    assert any(line.startswith("  cloud security: ") for line in lines)


async def test_a_vpn_that_cannot_be_read_still_says_that_it_is_on() -> None:
    def odd(modules: Any) -> None:
        segment(modules)["vpn"]["edgeToEdge"] = True

    vco = lab(profile=odd)
    answer = await asked(vco, "vpn")
    assert "  VPN: ON, its settings cannot be shown [profile]" in body(answer)
    [held] = [one for one in answer.unseen if one.kind == "held"]
    assert "edgeToEdge is true" in held.reason
    assert "vpn ON [profile] (some settings cannot be shown)" in (await asked(vco)).text


async def test_a_summary_with_many_partly_understood_rules_stays_short() -> None:
    def odd(modules: Any) -> None:
        rules = modules["QOS"]["data"]["segments"][0]["rules"]
        for number, rule in enumerate(rules):
            rule["match"]["zone"] = number + 1

    answer = await asked(lab(profile=odd))
    assert len(answer.text) < 2200
    assert "business_policy 23 rules (23 partly understood)" in answer.text
    assert "match.zone" not in answer.text
    assert sum(one.kind == "not_understood" for one in answer.unseen) == 23


async def test_an_edge_with_vpn_settings_of_its_own_says_they_are_not_shown() -> None:
    def own(modules: Any) -> None:
        segment(modules)["vpn"] = {"enabled": False, "override": True}

    answer = await asked(lab(edge=own), "vpn")
    [held] = [one for one in answer.unseen if one.kind == "held"]
    assert held.where == "[Global Segment] the edge's own VPN"
    assert "vpn UNKNOWN" in (await asked(lab(edge=own))).text


async def test_bgp_that_is_on_lists_its_neighbors_and_filters() -> None:
    vco = LabVco("05-hub-edge-ge4-bgp")
    answer = await asked(vco, "routing", "ut1-hub-1")
    lines = answer.text.splitlines()
    assert "  BGP: ON [edge]" in lines
    assert any(line.startswith("  BGP neighbor ") for line in lines)
    assert any(line.startswith("  BGP filter allow-dc: ") for line in lines)


async def test_user_defined_wan_links_are_listed() -> None:
    def link(modules: Any) -> None:
        modules["WAN"] = {
            "name": "WAN",
            "data": json.loads(
                (LAB / "wan_links" / "chk-wan-e.01-add-link.json").read_text()
            ),
        }

    lines = body(await asked(lab(edge=link), "wan_links"))
    [link_line] = [line for line in lines if line.startswith("  chk-wan-l1: ")]
    assert link_line.startswith("  chk-wan-l1: private, interfaces GE3, ")


async def test_a_profile_shows_the_ports_of_the_models_in_use() -> None:
    def add_model(modules: Any) -> None:
        settings(modules)["models"]["edge7X0"] = {"lan": {"interfaces": []}}

    view = await opened(lab(profile=add_model))
    answer = await view.profile("ut1-spoke", "interfaces")
    lines = answer.text.splitlines()
    assert "[edge6X0]" in lines
    assert sum(line.startswith("  ") for line in lines) == 8
    assert "other models it has ports for: edge7X0" in lines


async def test_no_answer_holds_an_snmp_community_or_another_secret() -> None:
    block = {
        "port": 161,
        "snmpv2c": {"enabled": True, "community": "public", "allowedIp": []},
        "snmpv3": {"enabled": True, "users": [{"name": "u", "passphrase": "s3cret"}]},
    }

    def add(modules: Any) -> None:
        segment(modules)["snmp"] = copy.deepcopy(block)
        settings(modules)["snmp"] = copy.deepcopy(block)

    text = await every_answer(await opened(lab(edge=add, profile=add)))
    assert "v2c ON" in text
    assert "public" not in text.replace("public-wired", "")
    assert "s3cret" not in text


def test_every_gap_names_a_section_there_is() -> None:
    assert {gap.section for gap in NOT_COVERED} <= set(SECTIONS)


type Holder = tuple[str, dict[str, Any]]


def holders(data: Any) -> Iterator[Holder]:
    yield "", data
    lan = data.get("lan") or {}
    yield "lan.", lan
    models = list((data.get("models") or {}).values())
    rows = {
        "segments[].": [data.get("segments")],
        "lan.networks[].": [lan.get("networks")],
        "routedInterfaces[].": [
            data.get("routedInterfaces"),
            *(family["routedInterfaces"] for family in models),
        ],
        "lan.interfaces[].": [
            lan.get("interfaces"),
            *(family["lan"]["interfaces"] for family in models),
        ],
    }
    for at, lists in rows.items():
        for row in itertools.chain.from_iterable(found or [] for found in lists):
            yield at, row


CONTAINERS: Final = frozenset(
    {
        "segments",
        "segments[].segment",
        "models",
        "lan",
        "lan.networks",
        "lan.interfaces",
        "routedInterfaces",
    }
)


type Key = tuple[str, str, str]


def keys_of(layer: str, modules: Any) -> Iterator[tuple[Key, Any]]:
    for module, found in modules.items():
        for at, row in holders(found["data"]):
            for key, value in row.items():
                if at + key not in CONTAINERS:
                    yield (layer, module, at + key), value


@functools.cache
def captured_keys() -> dict[Key, Any]:
    found: dict[Key, Any] = {}
    for root, name in ROOTS:
        captured = snapshot(name, root)
        for profile in captured.profiles.values():
            found |= dict(keys_of("profile", profile.modules))
        for edge in captured.edges.values():
            found |= dict(keys_of("edge", edge.modules))
    return found | {
        key: value
        for layer, modules in configured(with_a_port_taken_over()).items()
        for key, value in keys_of(layer, modules)
    }


def configured(vco: LabVco) -> dict[str, Any]:
    return {
        "edge": vco.edges["ut1-spoke-2"]["modules"],
        "profile": vco.profiles["ut1-spoke"]["modules"],
    }


def change_key(vco: LabVco, key: Key, value: Any) -> None:
    layer, module, path = key
    for at, row in holders(configured(vco)[layer][module]["data"]):
        name = path.removeprefix(at)
        if path == at + name and "." not in name:
            row[name] = changed(row.get(name, value))


def with_a_port_taken_over() -> LabVco:
    vco = lab()
    ports = configured(vco)["profile"]["deviceSettings"]["data"]["models"]["edge6X0"]
    [made] = [row for row in ports["routedInterfaces"] if row["name"] == "GE4"]
    port = RoutedWanOverride.model_validate(
        {
            "mode": "wan",
            "addressing": "static",
            "advertise": False,
            "address": "192.0.2.2/30",
        }
    )
    own: Any = override_row(made, port, -1, of="wired", stored={})
    rows = settings(configured(vco)["edge"])["routedInterfaces"]
    rows[:] = [own if row["name"] == "GE4" else row for row in rows]
    return vco


def is_listed(module: str, path: str) -> bool:
    return path in NOT_SETTINGS or any(
        gap.module == module and path in gap.keys for gap in NOT_COVERED
    )


@pytest.mark.parametrize("part", range(6))
async def test_every_stored_key_is_read_or_listed_as_not_covered(part: int) -> None:
    before = await every_answer(await opened(with_a_port_taken_over()))
    keys = captured_keys()
    assert len(keys) > 150
    silent: list[Key] = []
    for key in sorted(keys)[part::6]:
        _, module, path = key
        if is_listed(module, path):
            continue
        vco = with_a_port_taken_over()
        change_key(vco, key, keys[key])
        if await every_answer(await opened(vco)) == before:
            silent.append(key)
    assert silent == []


def test_a_gap_lists_only_keys_the_captures_store() -> None:
    stored = {(module, path) for _, module, path in captured_keys()}
    listed = {(gap.module, key) for gap in NOT_COVERED for key in gap.keys}
    assert listed <= stored


async def test_a_profiles_bgp_neighbors_are_said_not_to_be_shown() -> None:
    def add(modules: Any) -> None:
        segment(modules)["bgp"] = {
            "enabled": True,
            "ASN": "65000",
            "neighbors": [{"neighborIp": "192.0.2.77", "neighborAS": "65001"}],
        }

    view = await opened(lab(profile=add))
    answer = await view.profile("ut1-spoke", "routing")
    assert "  BGP: ON [profile]" in body(answer)
    [held] = [one for one in answer.unseen if one.kind == "held"]
    assert "Global Segment" in held.where
    assert "neighbors" in held.where


@pytest.mark.parametrize(
    ("section", "what"),
    [
        ("routing", "every other OSPF setting"),
        ("routing", "BGP over IPv6"),
        ("routing", "tunnel protocol"),
        ("interfaces", "OSPF on ports"),
        ("services", "SNMP users"),
    ],
)
async def test_a_setting_shown_in_part_says_what_is_left_out(
    section: str, what: str
) -> None:
    answer = await asked(lab(), section)
    gaps = [one.where for one in answer.unseen if one.kind == "not_covered"]
    assert any(what in gap for gap in gaps)


async def test_a_discovered_wan_link_says_its_settings_are_not_shown() -> None:
    answer = await asked(lab(), "wan_links")
    gaps = [one.where for one in answer.unseen if one.kind == "not_covered"]
    assert "settings of discovered links other than their ports" in gaps


async def test_ports_of_a_model_the_profile_has_none_for_are_not_an_empty_list() -> (
    None
):
    def drop_model(modules: Any) -> None:
        del settings(modules)["models"]["edge6X0"]

    def add_address(modules: Any) -> None:
        [port] = [
            p for p in settings(modules)["routedInterfaces"] if p["name"] == "GE3"
        ]
        port["addressing"] = {
            "type": "STATIC",
            "cidrIp": "192.0.2.9",
            "cidrPrefix": 24,
            "gateway": "192.0.2.1",
        }

    answer = await asked(lab(edge=add_address, profile=drop_model), "interfaces")
    [port] = [line for line in body(answer) if line.startswith("  GE3: ")]
    assert "address 192.0.2.9/24, gateway 192.0.2.1" in port
    assert "the rest cannot be shown [edge]" in port
    assert "the profile has no ports for model edge6X0" in answer.text


async def test_a_long_vlan_line_keeps_its_labels_and_the_edges_address() -> None:
    def add(modules: Any) -> None:
        [corp] = [
            n for n in settings(modules)["lan"]["networks"] if n["name"] == "corp"
        ]
        corp["dhcp"]["options"] = [
            {
                "option": 119,
                "type": "dnssearchname",
                "value": [f"branch{number:02}.example.com" for number in range(40)],
                "metaData": {
                    "dataType": "dnssearchname",
                    "description": "DNS domain search list",
                    "display": True,
                    "list": True,
                    "name": "DNS Domain Search",
                    "option": 119,
                },
            }
        ]

    [line] = [
        line
        for line in body(await asked(lab(profile=add), "vlans"))
        if line.startswith("  10 (corp): ")
    ]
    assert "(line cut" in line
    assert line.endswith("[profile]; address 10.2.10.1/24 [edge]")


async def test_cloud_security_an_edge_does_not_override_is_the_profiles() -> None:
    def add(*, override: bool) -> Callable[[Any], None]:
        return lambda modules: segment(modules).update(
            css={"override": override, "enabled": False}
        )

    inherited = await asked(lab(edge=add(override=False)))
    assert "vpn ON [profile] |" in inherited.text
    assert "vpn UNKNOWN" in (await asked(lab(edge=add(override=True)))).text


@pytest.mark.parametrize("kind", ["DHCP", "STATIC"])
async def test_an_address_left_on_a_dhcp_port_is_not_shown(kind: str) -> None:
    def add(modules: Any) -> None:
        [port] = [
            p for p in settings(modules)["routedInterfaces"] if p["name"] == "GE3"
        ]
        port["addressing"] = {"type": kind, "cidrIp": "192.0.2.9", "cidrPrefix": 24}

    assert "192.0.2.9" not in (await asked(lab(edge=add), "interfaces")).text
