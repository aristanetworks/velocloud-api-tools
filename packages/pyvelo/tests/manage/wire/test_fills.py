import copy
import json
import re
from collections.abc import Sequence
from importlib.resources import files
from importlib.resources.abc import Traversable
from typing import Final

import pytest
from fill_helpers import (
    completed_settings,
    edge_settings,
    fill,
    profile_settings,
    routed_row,
    vlan_row,
)
from json_strings import object_at, strings
from pyvelo.core.json import Json, is_list
from pyvelo.wire.fills import (
    blocks_added,
    completed,
    completed_after_put,
    contract_of,
    fill_for,
    lacking_blocks,
    missing,
    newest_fill,
    parse_fill,
)
from templates_at import root

ALLOWED_STRINGS: Final = frozenset({"", "deviceSettings:css:provider", "3"})
MULTICAST_OFF: Final[Json] = {
    "igmp": {"enabled": False, "type": "IGMP_V2"},
    "pim": {"enabled": False, "type": "PIM_SM"},
    "pimHelloTimerSeconds": None,
    "pimKeepAliveTimerSeconds": None,
    "pimPruneIntervalSeconds": None,
    "igmpHostQueryIntervalSeconds": None,
    "igmpMaxQueryResponse": None,
}
ROUTED_COMMON: Final[dict[str, Json]] = {
    "multicast": MULTICAST_OFF,
    "trusted": False,
    "rpf": "SPECIFIC",
    "evdslModemAttached": False,
    "radiusAuthentication": {"aclCheck": False, "enabled": False, "macBypass": []},
}
ROUTED_BLOCK_DEFAULTS: Final[dict[str, Json]] = {
    "l2": {"MTU": 1500, "losDetection": False, "probeInterval": "3"},
    "ospf": {"enabled": False, "enableBfd": False, "exclusionRoutes": []},
    "v6Detail": {
        "addressing": {
            "type": "DHCP_STATELESS",
            "interfaceAddress": None,
            "tag": None,
            "tagLogicalId": None,
        },
        "ospf": {
            "enabled": False,
            "authentication": False,
            "authId": 0,
            "authPassphrase": "",
            "md5Authentication": False,
            "exclusionRoutes": [],
            "enableBfd": False,
        },
        "clientPrefixDelegation": {"enabled": False, "tag": None, "tagLogicalId": None},
    },
}
WIRE_KEY: Final = re.compile(r"[a-z][A-Za-z0-9_]*")
HEX_RUN: Final = re.compile(r"[0-9a-f]{8}")
FILL_FILES: Final = tuple(
    entry
    for entry in files("pyvelo.wire").joinpath("fills").iterdir()
    if entry.name.endswith(".json")
)
UI_SAVE_ADDS: Final = (
    "analyticsSettings",
    "analyticsSettingsOverride",
    "clientConnector",
    "clientConnectorOverride",
    "ha",
    "ntp",
    "ntpServer",
    "routedInterfaces",
    "snmp",
    "tacacs",
    "vnfs",
    "wan",
    "wirelessLinkManagement",
    "zscaler",
    "lan.interfaces",
    "lan.managementTraffic",
    "segments[0].authOverride",
    "segments[0].bfd",
    "segments[0].css",
    "segments[0].vpn.backHaulEdges",
)


def api_made() -> dict[str, Json]:
    return {
        "lan": {"networks": [{"vlanId": 1, "cost": 10}], "visibility": {}},
        "models": {},
        "segments": [
            {
                "segment": {"segmentId": 0},
                "dns": {"localDNS": []},
                "ospf": {"enabled": False, "bgp": {"enabled": False}},
                "secureAccess": {"enabled": False},
                "vpn": {"enabled": True, "edgeToEdge": False},
            }
        ],
    }


def segments(data: dict[str, Json]) -> list[Json]:
    found = data["segments"]
    assert is_list(found)
    return found


def dotted(paths: tuple[tuple[str, ...], ...]) -> tuple[str, ...]:
    return tuple(".".join(path) for path in paths)


def test_a_release_uses_the_fill_of_its_api_contract() -> None:
    assert fill().release == "7.0.1.2"
    assert fill_for("7.0.1.3F") is fill()
    assert fill_for("7.0.2.1M") is fill()


def test_the_newest_fill_is_that_of_the_highest_contract_kept() -> None:
    kept = [
        tuple(int(p) for p in e.name.removesuffix(".json").split("."))
        for e in FILL_FILES
    ]
    assert contract_of(newest_fill().release) == max(kept)


@pytest.mark.parametrize(
    ("release", "contract"),
    [
        ("6.1.0.3", (6, 1)),
        ("6.4.2.1F", (6, 4)),
        ("7.0.0.0", (7, 0, 0)),
        ("7.0.1.2", (7, 0, 1)),
        ("7.0.1.2F", (7, 0, 1)),
        ("7.0.2.1M", (7, 0, 1)),
        ("7.0.1.2M", None),
        ("7.0", None),
        ("7.0.1.2X", None),
    ],
)
def test_a_release_names_its_api_contract(
    release: str, contract: tuple[int, ...] | None
) -> None:
    assert contract_of(release) == contract


@pytest.mark.parametrize("release", ["7.0.2.1", "7.0.1.2M", "6.4.0.1", "7.0.1"])
def test_a_release_with_no_fill_gets_none(release: str) -> None:
    assert fill_for(release) is None


@pytest.mark.parametrize("entry", FILL_FILES, ids=lambda entry: entry.name)
def test_a_fill_holds_no_name_id_or_host(entry: Traversable) -> None:
    raw = json.loads(entry.read_text())
    modules = [
        *raw["modules"].values(),
        raw.get("routed_rows", {}),
        *raw.get("edge_modules", {}).values(),
    ]
    levels = [blocks for module in modules for blocks in module.values()]
    found = {text for blocks in levels for text in strings(blocks)} - ALLOWED_STRINGS
    assert [k for k in found if not WIRE_KEY.fullmatch(k) or HEX_RUN.search(k)] == []


def test_an_api_made_profile_lacks_what_a_ui_save_adds() -> None:
    assert dotted(missing("deviceSettings", api_made(), fill())) == UI_SAVE_ADDS


def test_a_completed_profile_lacks_nothing() -> None:
    done = completed("deviceSettings", api_made(), fill())
    assert missing("deviceSettings", done, fill()) == ()
    assert completed("deviceSettings", done, fill()) == done


def test_completion_keeps_every_key_it_finds() -> None:
    stated: dict[str, Json] = {"ntp": {"enabled": True}, "wan": {"links": [{"id": 1}]}}
    held = api_made() | stated
    before = copy.deepcopy(held)
    done = completed("deviceSettings", held, fill())
    assert held == before
    kept = ("ntp", "wan", "models")
    assert [done[key] for key in kept] == [held[key] for key in kept]
    assert done["lan"] == object_at(held, "lan") | {
        "interfaces": [],
        "managementTraffic": {},
    }
    segment = object_at(segments(done)[0])
    assert segment["secureAccess"] == {"enabled": False}
    assert segment["ospf"] == {"enabled": False, "bgp": {"enabled": False}}
    assert object_at(done, "lan")["networks"] == [{"vlanId": 1, "cost": 10}]


def test_completion_fills_every_segment_where_its_parent_exists() -> None:
    held = api_made()
    held["segments"] = [*segments(held), {"segment": {"segmentId": 1}}]
    del held["lan"]
    paths = dotted(missing("deviceSettings", held, fill()))
    assert not [path for path in paths if path.startswith("lan.")]
    assert tuple(path for path in paths if path.startswith("segments[")) == (
        "segments[0].authOverride",
        "segments[0].bfd",
        "segments[0].css",
        "segments[1].authOverride",
        "segments[1].bfd",
        "segments[1].css",
        "segments[0].vpn.backHaulEdges",
    )


def test_the_blocks_added_name_each_per_segment_block_once() -> None:
    held = api_made()
    held["segments"] = [*segments(held), {"segment": {"segmentId": 1}}]
    added = dotted(blocks_added("deviceSettings", held, fill()))
    assert added[-4:] == (
        "segments.authOverride",
        "segments.bfd",
        "segments.css",
        "segments.vpn.backHaulEdges",
    )
    assert len(added) == len(set(added))


def test_a_segment_dns_without_local_dns_gets_it() -> None:
    held = api_made()
    held["segments"] = [{"segment": {"segmentId": 0}, "dns": {}}]
    assert (
        dotted(missing("deviceSettings", held, fill()))[-1]
        == "segments[0].dns.localDNS"
    )


def test_qos_gets_the_latency_thresholds() -> None:
    done = completed("QOS", {"segments": []}, fill())
    assert done["qoe"] == {
        "trans": {"latency": {"red": 80, "yellow": 50}},
        "video": {"latency": {"red": 65, "yellow": 25}},
        "voice": {"latency": {"red": 65, "yellow": 25}},
    }


def edge_rows(done: dict[str, Json], *path: str) -> list[Json]:
    found = object_at(done, *path[:-1])[path[-1]]
    assert is_list(found)
    return found


def test_an_edge_vlan_row_gets_the_row_keys_a_ui_save_writes() -> None:
    done = completed_settings(edge_settings([vlan_row(20)]))
    assert edge_rows(done, "lan", "networks") == [
        {
            "vlanId": 20,
            "dhcp": {"enabled": True, "override": False},
            "override": False,
            "fixedIp": [],
            "ospf": {"enabled": False, "override": False},
        }
    ]


def test_an_edge_vlan_row_takes_its_profile_rows_ospf_as_a_copy() -> None:
    ospf: dict[str, Json] = {"enabled": True, "area": 0, "passiveInterface": True}
    profile = profile_settings([vlan_row(20, ospf=ospf), vlan_row(30)])
    done = completed_settings(edge_settings([vlan_row(20), vlan_row(30)]), profile)
    rows = edge_rows(done, "lan", "networks")
    assert [object_at(row, "ospf") for row in rows] == [
        ospf | {"override": False},
        {"enabled": False, "override": False},
    ]
    assert ospf == {"enabled": True, "area": 0, "passiveInterface": True}


def test_an_edge_vlan_row_with_no_profile_row_gets_ospf_off() -> None:
    profile = profile_settings([vlan_row(30, ospf={"enabled": True})])
    done = completed_settings(edge_settings([vlan_row(20)]), profile)
    assert object_at(edge_rows(done, "lan", "networks")[0], "ospf") == {
        "enabled": False,
        "override": False,
    }


def test_an_edge_override_vlan_row_is_left_as_it_is() -> None:
    row = vlan_row(20, override=True)
    profile = profile_settings([vlan_row(20, ospf={"enabled": True})])
    done = completed_settings(edge_settings([row]), profile)
    assert edge_rows(done, "lan", "networks") == [row]


def test_the_edge_fill_keeps_every_value_it_finds() -> None:
    vlan = vlan_row(
        20,
        override=False,
        fixedIp=[{"ip": "10.0.0.5"}],
        ospf={"enabled": True, "override": True},
        dhcp={"enabled": False, "override": True},
    )
    routed = routed_row(
        "GE3",
        trusted=True,
        rpf="LOOSE",
        advertise=True,
        l2={"losDetection": True, "probeInterval": None},
        v6Detail={"clientPrefixDelegation": {"enabled": True}},
    )
    edge = edge_settings([vlan], [routed])
    before = copy.deepcopy(edge)
    done = completed_settings(edge, profile_settings([vlan_row(20, ospf={"area": 1})]))
    assert edge == before
    assert edge_rows(done, "lan", "networks") == [vlan]
    row = object_at(edge_rows(done, "routedInterfaces")[0])
    assert {key: row[key] for key in ("trusted", "rpf", "advertise")} == {
        "trusted": True,
        "rpf": "LOOSE",
        "advertise": True,
    }
    assert row["l2"] == {"losDetection": True, "probeInterval": None}
    assert object_at(row, "v6Detail")["clientPrefixDelegation"] == {"enabled": True}


def test_an_edge_vlan_row_without_dhcp_gets_none() -> None:
    row: dict[str, Json] = {"vlanId": 20}
    done = completed_settings(edge_settings([row]))
    assert "dhcp" not in object_at(edge_rows(done, "lan", "networks")[0])


@pytest.mark.parametrize(
    ("overlay", "role_keys"),
    [
        ("AUTO_DISCOVERED", {"advertise": False, "underlayAccounting": True}),
        ("DISABLED", {"advertise": True, "underlayAccounting": False}),
        ("USER_DEFINED", {"advertise": False, "underlayAccounting": True}),
    ],
)
def test_a_routed_row_gets_the_common_keys_and_its_role_keys(
    overlay: str, role_keys: dict[str, Json]
) -> None:
    done = completed_settings(edge_settings([], [routed_row("GE3", overlay)]))
    assert edge_rows(done, "routedInterfaces") == [
        {"name": "GE3", "wanOverlay": overlay}
        | ROUTED_BLOCK_DEFAULTS
        | ROUTED_COMMON
        | role_keys
    ]


def test_a_routed_row_never_gains_lag_only_keys() -> None:
    profile = profile_settings(
        [], {"edge6X0": {"routedInterfaces": [routed_row("GE3")]}}
    )
    rows = [
        *edge_rows(
            completed_settings(edge_settings([], [routed_row("GE3")])),
            "routedInterfaces",
        ),
        *edge_rows(
            completed("deviceSettings", profile, fill()),
            "models",
            "edge6X0",
            "routedInterfaces",
        ),
    ]
    assert [
        sorted({"lacp", "slaveInterfaces"} & object_at(r).keys()) for r in rows
    ] == [
        [],
        [],
    ]


def test_only_a_null_client_prefix_delegation_counts_as_absent() -> None:
    row = routed_row("GE3", v6Detail={"clientPrefixDelegation": None, "ospf": None})
    done = completed_settings(edge_settings([], [row]))
    assert object_at(edge_rows(done, "routedInterfaces")[0], "v6Detail") == {
        "clientPrefixDelegation": {"enabled": False, "tag": None, "tagLogicalId": None},
        "ospf": None,
    }


def test_a_completed_edge_module_completes_to_itself() -> None:
    profile = profile_settings([vlan_row(20, ospf={"enabled": True})])
    edge = edge_settings([vlan_row(1), vlan_row(20)], [routed_row("GE3")])
    done = completed_settings(edge, profile)
    assert completed_settings(done, profile) == done


def test_a_profiles_model_routed_rows_lack_the_routed_keys() -> None:
    models: dict[str, Json] = {
        "edge6X0": {
            "routedInterfaces": [routed_row("GE3"), routed_row("GE4", "DISABLED")]
        }
    }
    held = profile_settings([], models)
    paths = dotted(missing("deviceSettings", held, fill()))
    assert "models.edge6X0.routedInterfaces[1].advertise" in paths
    assert "models.edge6X0.routedInterfaces[0].l2.probeInterval" in paths
    assert "models.edge6X0.routedInterfaces[0].v6Detail.clientPrefixDelegation" in paths
    added = dotted(blocks_added("deviceSettings", held, fill()))
    assert [a for a in added if a.startswith("models.")] == [
        "models.routedInterfaces.multicast",
        "models.routedInterfaces.trusted",
        "models.routedInterfaces.rpf",
        "models.routedInterfaces.evdslModemAttached",
        "models.routedInterfaces.radiusAuthentication",
        "models.routedInterfaces.advertise",
        "models.routedInterfaces.underlayAccounting",
        "models.routedInterfaces.l2.losDetection",
        "models.routedInterfaces.l2.probeInterval",
        "models.routedInterfaces.ospf.enableBfd",
        "models.routedInterfaces.ospf.exclusionRoutes",
        "models.routedInterfaces.v6Detail.clientPrefixDelegation",
        "models.routedInterfaces.v6Detail.addressing.interfaceAddress",
        "models.routedInterfaces.v6Detail.addressing.tag",
        "models.routedInterfaces.v6Detail.addressing.tagLogicalId",
        "models.routedInterfaces.v6Detail.ospf.authentication",
        "models.routedInterfaces.v6Detail.ospf.authId",
        "models.routedInterfaces.v6Detail.ospf.authPassphrase",
        "models.routedInterfaces.v6Detail.ospf.md5Authentication",
        "models.routedInterfaces.v6Detail.ospf.exclusionRoutes",
        "models.routedInterfaces.v6Detail.ospf.enableBfd",
    ]
    done = completed("deviceSettings", held, fill())
    assert edge_rows(done, "models", "edge6X0", "routedInterfaces")[1] == (
        {"name": "GE4", "wanOverlay": "DISABLED"}
        | ROUTED_BLOCK_DEFAULTS
        | ROUTED_COMMON
        | {"advertise": True, "underlayAccounting": False}
    )
    assert not [
        p
        for p in dotted(missing("deviceSettings", done, fill()))
        if p.startswith("models.")
    ]


def test_a_profile_module_gets_no_edge_row_keys() -> None:
    done = completed("deviceSettings", profile_settings([vlan_row(20)]), fill())
    assert edge_rows(done, "lan", "networks") == [vlan_row(20)]


def fill_file(**edge: Json) -> dict[str, Json]:
    return {
        "release": "7.0.1.2",
        "captured": "2026-12-18",
        "modules": {},
        "edge_modules": {"deviceSettings": edge},
    }


def test_the_routed_blocks_apply_to_profile_and_edge_alike() -> None:
    held = fill_file(vlan={"override": False})
    held["routed_rows"] = {"routed.l2": {"losDetection": False}}
    parsed = parse_fill("7.0.1.json", held)
    edge = parsed.edge_modules["deviceSettings"].levels
    assert parsed.modules["deviceSettings"] == {"routed.l2": {"losDetection": False}}
    assert edge == {"vlan": {"override": False}, "routed.l2": {"losDetection": False}}


@pytest.mark.parametrize(
    ("field", "value", "refusal"),
    [
        ("modules", {"deviceSettings": {"vlan": {}}}, "vlan is no profile level"),
        ("routed_rows", {"vlan.dhcp": {}}, r"\[.vlan.dhcp.\] are one-sided"),
        ("routed_rows", {"segment": {}}, "segment is no edge level"),
        (
            "modules",
            {"deviceSettings": {"routed.l2": {}}},
            r"restates routed_rows \['routed.l2'\]",
        ),
    ],
)
def test_the_loader_refuses_a_level_on_a_side_it_does_not_fill(
    field: str, value: Json, refusal: str
) -> None:
    held = fill_file() | {field: value}
    if field == "modules":
        held["routed_rows"] = {"routed.l2": {}}
    with pytest.raises(ValueError, match=refusal):
        parse_fill("7.0.1.json", held)


@pytest.mark.parametrize(
    ("edge", "refusal"),
    [
        ({"vlan.bgp": {"x": 1}}, "has no level 'vlan.bgp'"),
        ({"vlan": {"ospf": {}}, "from_profile_row": ["cost"]}, r"names \['cost'\]"),
        ({"routed.l2": {}, "from_profile_row": ["l2"]}, r"names \['l2'\]"),
        ({"routed": {"lacp": {}}}, "LAG-only"),
        ({"routed": {"slaveInterfaces": []}}, "LAG-only"),
        ({"routed": {"rpf": "SPECIFIC"}}, "routed row tables declare"),
        ({"from_profile_row": "ospf"}, "from_profile_row is not a list of names"),
    ],
)
def test_the_loader_refuses_a_fill_it_cannot_apply(
    edge: dict[str, Json], refusal: str
) -> None:
    with pytest.raises(ValueError, match=refusal):
        parse_fill("7.0.1.json", fill_file(**edge))


def models_with(*rows: Json) -> dict[str, Json]:
    return profile_settings([], {"edge6X0": {"routedInterfaces": list(rows)}})


def routed_rows_of(data: dict[str, Json]) -> list[Json]:
    rows = object_at(data, "models", "edge6X0")["routedInterfaces"]
    assert is_list(rows)
    return rows


def filled_row(name: str, overlay: str = "AUTO_DISCOVERED") -> Json:
    data = completed("deviceSettings", models_with(routed_row(name, overlay)), fill())
    return routed_rows_of(data)[0]


def without_trusted(row: Json) -> Json:
    return {k: v for k, v in object_at(row).items() if k != "trusted"}


def lacking_trusted_after_put(
    read_rows: Sequence[Json], put_rows: Sequence[Json]
) -> list[str]:
    read, put = models_with(*read_rows), models_with(*put_rows)
    done = completed_after_put("deviceSettings", put, read, fill())
    rows = [object_at(row) for row in routed_rows_of(done)]
    return [str(row["name"]) for row in rows if "trusted" not in row]


def test_a_put_that_removes_a_row_and_rebuilds_another_fills_only_the_rebuilt_row() -> (
    None
):
    read = [filled_row("GE3"), without_trusted(filled_row("GE4")), filled_row("GE5")]
    put = [read[1], routed_row("GE5", "DISABLED")]
    assert lacking_trusted_after_put(read, put) == ["GE4"]


def test_a_put_that_removes_a_row_and_appends_another_fills_only_the_new_row() -> None:
    read = [filled_row("GE3"), without_trusted(filled_row("GE4"))]
    put = [read[1], routed_row("GE1", "DISABLED")]
    assert lacking_trusted_after_put(read, put) == ["GE4"]


def test_a_put_that_rebuilds_a_row_between_lan_and_wan_fills_it() -> None:
    read = [without_trusted(filled_row("GE3")), filled_row("GE4")]
    put = [read[0], routed_row("GE4", "DISABLED")]
    assert lacking_trusted_after_put(read, put) == ["GE3"]


def test_the_lacking_blocks_count_the_rows_that_lack_them() -> None:
    data = models_with(routed_row("GE3"), routed_row("GE4", rpf="SPECIFIC"))
    found = {
        ".".join(lacked.block): lacked.rows
        for lacked in lacking_blocks("deviceSettings", data, fill())
    }
    assert found["models.routedInterfaces.trusted"] == 2
    assert found["models.routedInterfaces.rpf"] == 1
    assert found["ha"] is None


def api_made_firewall(*rules: Json) -> dict[str, Json]:
    return {
        "firewall_enabled": True,
        "inboundLoggingEnabled": False,
        "services": {
            "loggingEnabled": False,
            "ssh": {"allowSelectedIp": [], "enabled": False},
            "snmp": {"allowSelectedIp": [], "enabled": False},
            "localUi": {"allowSelectedIp": [], "enabled": False, "portNumber": 80},
        },
        "segments": [{"segment": {"segmentId": 0}, "outbound": list(rules)}],
        "inbound": [],
    }


def outbound_rule(name: str, **held: Json) -> dict[str, Json]:
    row: dict[str, Json] = {"name": name, "action": {"allow_or_deny": "allow"}}
    return row | held


def outbound_rows(data: dict[str, Json]) -> list[Json]:
    rows = object_at(segments(data)[0])["outbound"]
    assert is_list(rows)
    return rows


def test_an_api_made_firewall_module_lacks_what_a_ui_save_adds() -> None:
    data = api_made_firewall(outbound_rule("AllowAny"))
    assert dotted(missing("firewall", data, fill())) == (
        "atp_enabled",
        "etm",
        "firewall_logging_enabled",
        "networkProtectionSettings",
        "networkProtectionSettingsV6",
        "securityFeatures",
        "statefulFirewallSettings",
        "statefulFirewallSettingsV6",
        "stateful_firewall_enabled",
        "syslog_forwarding",
        "services.icmp",
        "services.ssh.allowSelectedIpV6",
        "services.snmp.allowSelectedIpV6",
        "services.localUi.allowSelectedIpV6",
        "segments[0].outbound[0].comments",
        "segments[0].outbound[0].loggingEnabled",
        "segments[0].outbound[0].securityServiceGroup",
    )


def test_the_firewall_fill_turns_the_stateful_firewall_off_and_writes_no_rule_id() -> (
    None
):
    done = completed("firewall", api_made_firewall(), fill())
    assert done["stateful_firewall_enabled"] is False
    assert object_at(done, "services")["icmp"] == {
        "allowSelectedIp": [],
        "allowSelectedIpV6": [],
        "enabled": False,
    }


def test_the_firewall_fill_states_a_ui_saved_lab_profiles_settings() -> None:
    stored = object_at(root("16-rules", "ut1-spoke", "firewall"))
    top = fill().modules["firewall"]["top"]
    assert {key: stored[key] for key in top} == top
    icmp = object_at(stored, "services", "icmp")
    assert fill().modules["firewall"]["services"] == {
        "icmp": {k: v for k, v in icmp.items() if k != "ruleLogicalId"}
    }


def test_firewall_completion_keeps_every_key_and_value_it_finds() -> None:
    held = api_made_firewall(
        outbound_rule("r1", comments="kept", loggingEnabled=True),
        outbound_rule("AllowAny"),
    ) | {"stateful_firewall_enabled": True, "networkProtectionSettings": {}}
    before = copy.deepcopy(held)
    done = completed("firewall", held, fill())
    assert held == before
    assert done["inboundLoggingEnabled"] is False
    assert done["stateful_firewall_enabled"] is True
    assert done["networkProtectionSettings"] == {}
    assert outbound_rows(done) == [
        outbound_rule(
            "r1", comments="kept", loggingEnabled=True, securityServiceGroup=None
        ),
        outbound_rule(
            "AllowAny", comments=None, loggingEnabled=False, securityServiceGroup=None
        ),
    ]
    assert missing("firewall", done, fill()) == ()


def test_the_firewall_lacking_blocks_count_the_rules_that_lack_them() -> None:
    data = api_made_firewall(
        outbound_rule("r1", comments=None), outbound_rule("AllowAny")
    )
    found = {
        ".".join(lacked.block): lacked.rows
        for lacked in lacking_blocks("firewall", data, fill())
    }
    assert found["segments.outbound.comments"] == 1
    assert found["segments.outbound.loggingEnabled"] == 2
    assert found["services.ssh.allowSelectedIpV6"] is None


def test_a_firewall_put_fills_only_the_rules_it_adds() -> None:
    read = api_made_firewall(outbound_rule("AllowAny"))
    put = api_made_firewall(outbound_rule("r1"), outbound_rule("AllowAny"))
    done = completed_after_put("firewall", put, read, fill())
    assert outbound_rows(done) == [
        outbound_rule(
            "r1", comments=None, loggingEnabled=False, securityServiceGroup=None
        ),
        outbound_rule("AllowAny"),
    ]
