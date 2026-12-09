import copy
from typing import Final

import pytest
import ui_bases
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.diff import Set
from pyvelo.engine.effective import compare_effective, effective
from pyvelo.engine.effective_comparison import project
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.schema import schema_of

DS = schema_of(DeviceSettingsData)

NTP_EDGE: dict[str, Json] = {
    "override": True,
    "enabled": True,
    "servers": [{"server": "a"}],
}
NTP_PROFILE: dict[str, Json] = {"override": True, "enabled": False, "servers": []}
NTP_EDGE_RUN: dict[str, Json] = {"enabled": True, "servers": [{"server": "a"}]}
NTP_PROFILE_RUN: dict[str, Json] = {"enabled": False, "servers": []}
ZSCALER_EDGE: dict[str, Json] = {
    "override": True,
    "enabled": True,
    "cloud": "edge.example",
}
ZSCALER_PROFILE: dict[str, Json] = {
    "override": True,
    "enabled": False,
    "cloud": "profile",
}


def at(*steps: str | int) -> Path:
    found: list[Step] = [
        AtStep(s) if isinstance(s, int) else FieldStep(s) for s in steps
    ]
    return Path(tuple(found))


def _edge(**extra: Json) -> dict[str, Json]:
    data = ui_bases.ui_module("deviceSettings", [], layer="edge")
    data.update(extra)
    return data


def _profile(**extra: Json) -> dict[str, Json]:
    data = ui_bases.ui_module("deviceSettings", [], models=["edge840", "edge6X0"])
    data.update(extra)
    return data


def _vnfs(**held: Json) -> dict[str, Json]:
    return {**ui_bases.ui_module("deviceSettings", layer="edge")["vnfs"], **held}


_PROFILE_RUNS: Final = (
    "l2Settings",
    "ntp",
    "ntpServer",
    "radioSettings",
    "globalIPv6Settings",
    "ccFirewall",
    "snmp",
    "lldp",
    "softwareUpdate",
    "wan",
    "analyticsSettingsOverride",
    "analyticsSettings",
    "clientConnector",
    "clientConnectorOverride",
    "wirelessLinkManagement",
)


def _composed(block: str = "edge840", **extra: Json) -> dict[str, Json]:
    profile = ui_bases.ui_module("deviceSettings", models=[block])
    data = ui_bases.ui_module("deviceSettings", [], layer="edge")
    for key in _PROFILE_RUNS:
        data.setdefault(key, profile[key])
    lan = data["lan"]
    lan.setdefault("visibility", profile["lan"]["visibility"])
    lan["interfaces"] = profile["models"][block]["lan"]["interfaces"]
    data.update(copy.deepcopy(extra))
    rows = data.get("routedInterfaces")
    for row in rows if isinstance(rows, list) else []:
        if not is_dict(row) or row.pop("override", None) is True:
            continue
        row.setdefault("subinterfaces", [])
        addressing = row.get("addressing")
        if is_dict(addressing):
            addressing.setdefault("username", None)
            addressing.setdefault("password", None)
    vnfs = data.get("vnfs")
    if is_dict(vnfs) and vnfs.get("securityVnf") is None:
        vnfs.setdefault("info", {"msg": ["deviceSettings security VNF not found"]})
    return data


def test_an_edge_with_no_profile_is_its_own_effective_view() -> None:
    edge = _edge(ntp=NTP_EDGE, zscaler={"config": ZSCALER_EDGE})

    seen = effective(DS, edge, None, "edge840")

    assert seen.value == edge


def test_a_presence_section_the_edge_lacks_runs_the_profiles() -> None:
    seen = effective(DS, _edge(), _profile(ntp=NTP_PROFILE), "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["ntp"] == NTP_PROFILE_RUN


def test_a_presence_section_the_edge_holds_is_the_edges() -> None:
    profile = _profile(ntp={**NTP_PROFILE, "profileOnlyKey": 1})

    seen = effective(DS, _edge(ntp=NTP_EDGE), profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["ntp"] == NTP_EDGE_RUN


def test_a_selector_object_with_its_flag_true_is_the_edges() -> None:
    edge = _edge(
        lan={"networks": [], "visibility": {"override": True, "mode": "IP"}},
        zscaler={"config": ZSCALER_EDGE},
    )
    profile = _profile(
        lan={"networks": [], "visibility": {"override": True, "mode": "MAC"}},
        zscaler={"config": ZSCALER_PROFILE},
    )

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    lan = seen.value["lan"]
    assert isinstance(lan, dict)
    assert lan["visibility"] == {"override": True, "mode": "IP"}
    assert seen.value["zscaler"] == {"config": ZSCALER_EDGE}


def test_a_selector_object_with_its_flag_false_runs_the_profiles() -> None:
    edge = _edge(zscaler={"config": {**ZSCALER_EDGE, "override": False}})
    profile = _profile(zscaler={"config": ZSCALER_PROFILE})

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["zscaler"] == {"config": ZSCALER_PROFILE}


def test_a_lan_visibility_stored_with_its_flag_false_runs_the_profiles() -> None:
    edge = _edge(lan={"networks": [], "visibility": {"override": False, "mode": "IP"}})
    profile = _profile(
        lan={"networks": [], "visibility": {"override": False, "mode": "MAC"}}
    )

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    lan = seen.value["lan"]
    assert isinstance(lan, dict)
    assert lan["visibility"] == {"override": False, "mode": "MAC"}
    without = effective(DS, _edge(lan={"networks": []}), profile, "edge840")
    assert without.value == seen.value


def test_an_edge_without_lan_visibility_runs_the_profiles() -> None:
    profile = _profile(
        lan={"networks": [], "visibility": {"override": False, "mode": "IP"}}
    )

    seen = effective(DS, _edge(), profile, "edge840")

    assert isinstance(seen.value, dict)
    lan = seen.value["lan"]
    assert isinstance(lan, dict)
    assert lan["visibility"] == {"override": False, "mode": "IP"}


def test_a_selector_flag_false_with_no_profile_section_runs_the_default() -> None:
    edge = _edge(zscaler={"config": {**ZSCALER_EDGE, "override": False}})

    seen = effective(DS, edge, _profile(zscaler={}), "edge840")

    assert isinstance(seen.value, dict)
    zscaler = seen.value["zscaler"]
    assert isinstance(zscaler, dict)
    assert zscaler["config"] == {
        "override": True,
        "enabled": False,
        "vendor": "zscaler",
        "cloud": "",
        "provider": {"ref": None, "logicalId": None},
        "location": {"name": None},
        "subLocations": [],
    }


def test_a_selector_flag_false_with_no_profile_parent_runs_the_default() -> None:
    edge = _edge(
        lan={"networks": [], "visibility": {"override": False, "mode": "IP"}},
        zscaler={"config": {**ZSCALER_EDGE, "override": False}},
    )
    profile: dict[str, Json] = {"segments": []}

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["lan"] == {
        "networks": [],
        "visibility": {"override": False, "mode": "IP"},
    }
    zscaler = seen.value["zscaler"]
    assert isinstance(zscaler, dict)
    config = zscaler["config"]
    assert isinstance(config, dict)
    assert config["override"] is True
    assert config["cloud"] == ""


def test_a_profile_without_lan_leaves_the_edges_lan_whole_unless_a_block_matches() -> (
    None
):
    lan: dict[str, Json] = {"networks": [], "edgeOnlyKey": 1}
    edge = _edge(lan=lan)
    bare = _profile()
    del bare["lan"], bare["models"]
    block = _profile(models={"edge840": {}})
    del block["lan"]

    seen = effective(DS, edge, bare, "edge840")
    flattened = effective(DS, edge, block, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["lan"] == lan
    assert isinstance(flattened.value, dict)
    assert flattened.value["lan"] == {"networks": []}


def test_a_root_section_only_one_layer_holds_is_that_layers() -> None:
    edge = _edge(autoSimSwitchover={"enabled": True})
    del edge["ha"]
    profile = _profile(snmp={"port": 161}, ha={"enabled": False})

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["autoSimSwitchover"] == {"enabled": True}
    assert seen.value["snmp"] == {"port": 161}
    assert seen.value["ha"] == {"enabled": False}


def test_a_null_wireless_link_management_runs_the_profiles() -> None:
    profile = _profile(wirelessLinkManagement={"limitControlTrafficFrequency": True})

    seen = effective(DS, _edge(wirelessLinkManagement=None), profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["wirelessLinkManagement"] == {
        "limitControlTrafficFrequency": True
    }


def test_the_profile_is_seen_through_the_edges_model_block() -> None:
    profile = _profile(
        models={"edge840": {"routedInterfaces": [{"name": "GE3"}]}},
        routedInterfaces=[{"name": "GE9"}],
    )

    seen = effective(DS, _edge(), profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [{"name": "GE3", "subinterfaces": []}]
    assert "models" not in seen.value


def _ge(name: str, **extra: Json) -> dict[str, Json]:
    return {"name": name, "override": False, "subinterfaces": [], **extra}


def _addressing(kind: str, ip: str, prefix: int, gateway: str) -> dict[str, Json]:
    return {
        "type": kind,
        "cidrIp": ip,
        "cidrPrefix": prefix,
        "netmask": "255.255.255.0",
        "gateway": gateway,
    }


def _block(**block: Json) -> dict[str, Json]:
    models = ui_bases.ui_module("deviceSettings", models=["edge840"])["models"]
    models["edge840"].update(block)
    return {"models": models}


def _routing(rows: list[Json], **extra: Json) -> dict[str, Json]:
    return _profile(**_block(routedInterfaces=rows), **extra)


def test_an_edge_lan_networks_list_is_taken_whole() -> None:
    edge = _edge(lan={"networks": [{"vlanId": 1, "name": "edge", "override": False}]})
    profile = _profile(
        lan={
            "networks": [
                {"vlanId": 1, "name": "profile", "cidrIp": "10.0.0.1"},
                {"vlanId": 2, "name": "other"},
            ]
        }
    )

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    lan = seen.value["lan"]
    assert isinstance(lan, dict)
    assert lan["networks"] == [{"vlanId": 1, "name": "edge"}]


def test_an_edge_routed_interfaces_list_is_taken_whole() -> None:
    own = _ge("GE1", override=True, trusted=True)
    edge = _edge(routedInterfaces=[own])
    profile = _routing([_ge("GE1", trusted=False), _ge("GE2", trusted=False)])

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [
        {"name": "GE1", "subinterfaces": [], "trusted": True}
    ]


def test_an_inheriting_routed_interface_the_profile_lacks_is_dropped() -> None:
    edge = _edge(
        routedInterfaces=[
            _ge("GE4"),
            _ge("GE1", override=True),
            _ge("GE5", override="TRUE"),
            _ge("GE6", override=0),
        ]
    )
    profile = _routing([_ge("GE1")])

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [
        {"name": "GE1", "subinterfaces": []},
        {"name": "GE5", "subinterfaces": []},
    ]


def test_without_an_edge_list_the_profile_block_for_the_model_is_used() -> None:
    edge: dict[str, Json] = {"lan": {"networks": None}, "segments": []}
    block: dict[str, Json] = {
        "routedInterfaces": [_ge("GE3")],
        "lan": {"networks": [{"vlanId": 7, "name": "block"}], "interfaces": []},
    }
    profile = _profile(**_block(**block), routedInterfaces=[_ge("GE9")])

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [_ge("GE3")]
    lan = seen.value["lan"]
    assert isinstance(lan, dict)
    assert lan["networks"] == [{"vlanId": 7, "name": "block"}]


def test_another_familys_block_never_appears() -> None:
    profile = _profile(
        models={
            "edge840": {"routedInterfaces": [_ge("GE3")], "lan": {"interfaces": []}},
            "edge6X0": {"routedInterfaces": [_ge("GE6")], "lan": {"interfaces": []}},
        }
    )

    seen = effective(DS, {"segments": []}, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [_ge("GE3")]
    assert "models" not in seen.value
    assert "GE6" not in repr(seen.value)


def test_the_profiles_models_stay_when_no_block_matches() -> None:
    models: dict[str, Json] = {"edge6X0": {"routedInterfaces": []}}
    edge = _edge(models={"edge840": {}})

    seen = effective(DS, edge, _profile(models=models), "edge840")
    matched = effective(DS, edge, _profile(models={"edge840": {}}), "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["models"] == models
    assert isinstance(matched.value, dict)
    assert "models" not in matched.value


def test_a_root_vpn_never_reaches_the_view() -> None:
    profile = _profile(vpn={"enabled": True})

    seen = effective(DS, _edge(), profile, "edge840")
    held = effective(DS, _edge(vpn={"enabled": False}), profile, "edge840")

    assert isinstance(seen.value, dict)
    assert "vpn" not in seen.value
    assert isinstance(held.value, dict)
    assert "vpn" not in held.value


def test_an_inherited_routed_interface_keeps_the_edges_kept_fields() -> None:
    edge = _edge(
        routedInterfaces=[
            _ge(
                "GE3",
                addressing=_addressing("DHCP", "192.168.5.2", 30, "192.168.5.1"),
                trusted=True,
                wanOverlay="USER_DEFINED",
                description="edge",
                slaves=[{"name": "GE5"}],
            )
        ]
    )
    profile = _routing(
        [
            _ge(
                "GE3",
                addressing=_addressing("STATIC", "10.0.0.1", 24, "10.0.0.254"),
                trusted=False,
                wanOverlay="AUTO_DISCOVERED",
                description="profile",
            )
        ]
    )

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [
        _ge(
            "GE3",
            addressing={
                **_addressing("STATIC", "192.168.5.2", 30, "192.168.5.1"),
                "username": None,
                "password": None,
            },
            trusted=False,
            wanOverlay="AUTO_DISCOVERED",
            description="profile",
        )
    ]


def test_an_inherited_parent_takes_the_profiles_override() -> None:
    edge = _edge(routedInterfaces=[{"name": "GE3"}])
    profile = _routing([_ge("GE3", override=True)])

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [_ge("GE3", override=True)]


@pytest.mark.parametrize(
    ("profile_fields", "expected_fields"),
    [
        pytest.param({}, {}, id="absent"),
        pytest.param({"addressing": None}, {"addressing": None}, id="null"),
        pytest.param(
            {"addressing": {}},
            {
                "addressing": {
                    "cidrPrefix": None,
                    "cidrIp": None,
                    "netmask": None,
                    "gateway": None,
                    "username": None,
                    "password": None,
                }
            },
            id="empty",
        ),
    ],
)
def test_an_inherited_parent_distinguishes_ipv4_addressing_shapes(
    profile_fields: dict[str, Json], expected_fields: dict[str, Json]
) -> None:
    edge = _edge(
        routedInterfaces=[_ge("GE3", segmentId=0, addressing={"type": "DHCP"})]
    )
    profile = _profile(
        **_block(routedInterfaces=[_ge("GE3", segmentId=0, **profile_fields)])
    )

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [
        _ge("GE3", segmentId=0, **expected_fields)
    ]


def test_an_inherited_parent_keeps_edge_addresses_only_by_the_profiles_type() -> None:
    edge = _edge(
        routedInterfaces=[
            _ge(
                "GE3",
                addressing=_addressing("STATIC", "192.168.5.2", 30, "192.168.5.1"),
                dhcpServer={"enabled": True},
            ),
            _ge("GE4", addressing={"type": "PPPOE", "username": "u", "cidrIp": "x"}),
        ]
    )
    profile = _routing(
        [
            _ge(
                "GE3",
                addressing=_addressing("DHCP", "10.0.0.1", 24, "10.0.0.254"),
                dhcpServer={"enabled": False},
            ),
            _ge("GE4", addressing={"type": "PPPOE", "password": "p"}),
        ]
    )

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    cleared: dict[str, Json] = {
        "cidrIp": None,
        "cidrPrefix": None,
        "netmask": None,
        "gateway": None,
        "username": None,
        "password": None,
    }
    assert seen.value["routedInterfaces"] == [
        _ge(
            "GE3",
            addressing={"type": "DHCP", **cleared},
            dhcpServer={"enabled": False},
        ),
        _ge("GE4", addressing={"type": "PPPOE", **cleared, "username": "u"}),
    ]


def test_a_subinterface_with_override_true_is_the_edges() -> None:
    own: dict[str, Json] = {"subinterfaceId": 1, "override": True, "trusted": True}
    edge = _edge(
        routedInterfaces=[
            _ge(
                "GE3",
                subinterfaces=[
                    own,
                    {
                        "subinterfaceId": 2,
                        "override": False,
                        "trusted": True,
                        "natDirect": True,
                    },
                    {"subinterfaceId": 9, "override": False, "trusted": True},
                ],
            )
        ]
    )
    profile = _routing(
        [
            _ge(
                "GE3",
                subinterfaces=[
                    {"subinterfaceId": 1, "trusted": False},
                    {"subinterfaceId": 2, "trusted": False},
                    {"subinterfaceId": 3, "trusted": False},
                ],
            )
        ]
    )

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    routed = seen.value["routedInterfaces"]
    assert isinstance(routed, list)
    parent = routed[0]
    assert isinstance(parent, dict)
    assert parent["subinterfaces"] == [
        own,
        {
            "subinterfaceId": 2,
            "override": False,
            "trusted": False,
            "natDirect": True,
        },
        {"subinterfaceId": 3, "trusted": False},
    ]


def test_lan_and_bgp_compose_field_by_field_with_the_edge_winning() -> None:
    edge = _edge(
        lan={
            "interfaces": [{"name": "GE1", "type": "wired"}],
            "networks": [],
            "management": {"cidrIp": "not an address", "cidrPrefix": 32},
            "managementTraffic": {"sourceInterface": "GE1"},
            "edgeOnlyKey": 1,
        },
        bgp={"ASN": "65001", "routerId": None, "neighbors": []},
    )
    interfaces: list[Json] = [
        {"name": "GE1", "type": "trunk"},
        {"name": "GE2", "type": "wired"},
    ]
    profile = _profile(
        **_block(lan={"interfaces": interfaces}),
        lan={
            "networks": [{"vlanId": 1}],
            "management": {"cidrIp": "192.168.1.1", "cidrPrefix": 32},
            "managementTraffic": {"sourceInterface": "GE2"},
        },
        bgp={
            "ASN": "65000",
            "routerId": "10.0.0.1",
            "keepalive": "30",
            "neighbors": [{"neighborIp": "10.0.0.2"}],
            "aggregation": [{"prefix": "10.0.0.0", "prefixLength": 8}],
            "v6Detail": {"connectedRoutes": False},
        },
    )

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["lan"] == {
        "interfaces": [
            {"name": "GE1", "type": "wired"},
            {"name": "GE2", "type": "wired"},
        ],
        "networks": [],
        "management": {"cidrIp": "192.168.1.1", "cidrPrefix": 32},
        "managementTraffic": {"sourceInterface": "GE1"},
    }
    assert seen.value["bgp"] == _bgp(
        ASN="65001", keepalive="30", v6Detail=_v6_detail(connectedRoutes=False)
    )
    assert seen.value["routeMaps"] == []
    valid: dict[str, Json] = {"cidrIp": "10.1.1.1", "cidrPrefix": 32}
    lan = edge["lan"]
    assert isinstance(lan, dict)
    stated: dict[str, Json] = {**edge, "lan": {**lan, "management": valid}}
    kept = effective(DS, stated, profile, "edge840")
    assert isinstance(kept.value, dict)
    kept_lan = kept.value["lan"]
    assert isinstance(kept_lan, dict)
    assert kept_lan["management"] == valid


def test_an_edge_bgp_without_neighbours_runs_the_profiles_from_a_null_edge() -> None:
    profile = _profile(
        bgp={
            "ASN": "65000",
            "neighbors": [{"neighborIp": "10.0.0.2"}],
            "filters": [{"id": "a", "name": "p"}, {"id": "b", "name": "q"}],
        }
    )
    edge = _edge(bgp=None)
    own = _edge(bgp={"filters": [{"id": "b", "name": "edge"}, {"id": "c"}]})

    seen = effective(DS, edge, profile, "edge840")
    merged = effective(DS, own, profile, "edge840")

    assert isinstance(seen.value, dict)
    bgp = seen.value["bgp"]
    assert isinstance(bgp, dict)
    assert bgp["neighbors"] == [{"neighborIp": "10.0.0.2"}]
    assert isinstance(merged.value, dict)
    bgp = merged.value["bgp"]
    assert isinstance(bgp, dict)
    assert bgp["neighbors"] == []
    assert "filters" not in bgp


def test_an_edge_or_profile_that_is_not_settings_leaves_the_edge_as_stored() -> None:
    odd = effective(DS, ["not", "settings"], _profile(), "edge840")
    unread = effective(DS, _edge(ntp=NTP_EDGE), ["not", "settings"], "edge840")

    assert odd.value == ["not", "settings"]
    assert unread.value == _edge(ntp=NTP_EDGE)


def test_an_inherited_parent_without_edge_subinterfaces_runs_the_profiles() -> None:
    edge = _edge(routedInterfaces=[{"name": "GE3", "override": False}])
    sub: dict[str, Json] = {"subinterfaceId": 1, "trusted": False}
    profile = _routing([_ge("GE3", subinterfaces=[sub])])

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [_ge("GE3", subinterfaces=[sub])]


def test_a_matched_block_without_a_routed_list_runs_no_routed_interfaces() -> None:
    lan: dict[str, Json] = {"interfaces": []}
    profile = _profile(models={"edge840": {"lan": lan}}, routedInterfaces=[_ge("GE9")])
    nulled = _profile(models={"edge840": None}, routedInterfaces=[_ge("GE9")])

    seen = effective(DS, {"segments": []}, profile, "edge840")
    empty = effective(DS, {"segments": []}, nulled, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == []
    assert isinstance(empty.value, dict)
    assert empty.value["routedInterfaces"] == []


def test_an_inherited_parent_runs_ipv6_addresses_by_the_profiles_type() -> None:
    def v6(kind: str, ip: str, server: str) -> dict[str, Json]:
        return {
            "addressing": {
                "type": kind,
                "cidrIp": ip,
                "cidrPrefix": 64,
                "netmask": None,
                "gateway": f"{ip}1",
            },
            "dhcpServer": {"server": server},
        }

    edge = _edge(
        routedInterfaces=[
            _ge("GE3", v6Detail=v6("STATIC", "2001:db8::", "edge")),
            _ge("GE4", v6Detail=v6("STATIC", "2001:db8::", "edge")),
            _ge("GE5"),
        ]
    )
    profile = _routing(
        [
            _ge("GE3", v6Detail=v6("STATIC", "fd00::", "profile")),
            _ge("GE4", v6Detail=v6("DHCP_STATELESS", "fd00::", "profile")),
            _ge("GE5", v6Detail=v6("STATIC", "fd00::", "profile")),
        ]
    )

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    routed = seen.value["routedInterfaces"]
    assert isinstance(routed, list)
    static, dhcp, untouched = (r["v6Detail"] for r in routed if isinstance(r, dict))
    assert static == v6("STATIC", "2001:db8::", "edge")
    assert dhcp == {
        "addressing": {
            "type": "DHCP_STATELESS",
            "cidrIp": None,
            "cidrPrefix": None,
            "netmask": None,
            "gateway": None,
        },
        "dhcpServer": {"server": "profile"},
    }
    assert untouched == v6("STATIC", "fd00::", "profile")


def _segment(segment_id: int, **held: Json) -> Json:
    descriptor = {"segmentId": segment_id, "name": f"S{segment_id}"}
    entry = ui_bases.ui_segment_entry("deviceSettings", descriptor, layer="edge")
    entry.update(held)
    return entry


def _using(*segment_ids: int) -> dict[str, Json]:
    networks: list[Json] = [
        {"vlanId": 100 + n, "segmentId": n, "interfaces": ["GE1"]} for n in segment_ids
    ]
    return {"networks": networks}


def _v6_detail(**held: Json) -> dict[str, Json]:
    fields = (
        "networks",
        "connectedRoutes",
        "defaultRoute",
        "overlayPrefix",
        "disableASPathCarryOver",
        "propagateUplink",
        "ospf",
    )
    return {**dict.fromkeys(fields), "neighbors": [], "aggregation": [], **held}


def _bgp(**held: Json) -> dict[str, Json]:
    fields = (
        "ASN",
        "routerId",
        "networks",
        "holdtime",
        "keepalive",
        "connectedRoutes",
        "overlayPrefix",
        "propagateUplink",
        "uplinkCommunity",
        "disableASPathCarryOver",
        "ospf",
        "defaultRoute",
    )
    return {
        "enabled": False,
        "enableGracefulRestart": False,
        **dict.fromkeys(fields),
        "neighbors": [],
        "v6Detail": _v6_detail(),
        "aggregation": [],
        **held,
    }


def _segments(seen: object) -> list[Json]:
    assert isinstance(seen, dict)
    found = seen["segments"]
    assert isinstance(found, list)
    return found


def test_segments_pair_by_segment_id() -> None:
    edge = _edge(
        lan=_using(2),
        segments=[
            _segment(
                2,
                nat={"override": False, "rules": []},
                syslog={"enabled": True, "override": True, "collectors": []},
            ),
            _segment(0, ecmp={"override": True, "enabledForNSD": True}),
        ],
    )
    profile = _profile(
        segments=[
            _segment(0, syslog={"enabled": False, "override": True, "collectors": []}),
            _segment(2, syslog={"enabled": False, "override": True, "collectors": []}),
        ]
    )

    seen = effective(DS, edge, profile, "edge840")

    found = _segments(seen.value)
    assert [s["segment"] for s in found if isinstance(s, dict)] == [
        {"segmentId": 0, "name": "S0"},
        {"segmentId": 2, "name": "S2"},
    ]
    assert isinstance(found[0], dict)
    assert isinstance(found[1], dict)
    assert found[1]["syslog"] == {"enabled": True, "collectors": []}
    assert found[0]["syslog"] == {"enabled": False, "collectors": []}


def test_a_profile_segment_the_edge_lacks_is_not_run() -> None:
    edge = _edge(segments=[_segment(0)])
    profile = _profile(segments=[_segment(0), _segment(5, syslog={"enabled": True})])

    seen = effective(DS, edge, profile, "edge840")

    found = _segments(seen.value)
    assert [s["segment"] for s in found if isinstance(s, dict)] == [
        {"segmentId": 0, "name": "S0"}
    ]


def test_an_edge_without_segments_runs_none_of_its_profiles() -> None:
    seen = effective(DS, _edge(), _profile(segments=[_segment(0)]), "edge840")

    assert _segments(seen.value) == []


def test_an_edge_segment_the_profile_lacks_stays_as_the_edge_holds_it() -> None:
    edge = _edge(
        lan=_using(7), segments=[_segment(0), _segment(7, syslog={"enabled": True})]
    )
    profile = _profile(segments=[_segment(0, syslog={"enabled": False})])

    seen = effective(DS, edge, profile, "edge840")

    found = _segments(seen.value)
    assert found[1] == _segment(7, syslog={"enabled": True})
    assert found[0] == _segment(0, syslog={"enabled": False})


def test_a_segments_bgp_composes_like_the_roots() -> None:
    edge = _edge(segments=[_segment(0, bgp={"ASN": "65001"})])
    profile = _profile(
        segments=[
            _segment(
                0,
                bgp={
                    "ASN": "65000",
                    "keepalive": "30",
                    "neighbors": [{"neighborIp": "1"}],
                },
            )
        ]
    )

    seen = effective(DS, edge, profile, "edge840")

    found = _segments(seen.value)
    assert isinstance(found[0], dict)
    assert found[0]["bgp"] == _bgp(ASN="65001", keepalive="30")


def test_a_disabled_segment_ospf_runs_no_aggregation() -> None:
    edge = _edge(segments=[_segment(0), _segment(1)])
    ospf: dict[str, Json] = {"enabled": False, "aggregation": [{"cidrIp": "1.1.1.0"}]}
    profile = _profile(segments=[_segment(0, ospf=ospf), _segment(1)])

    seen = effective(DS, edge, profile, "edge840")

    found = _segments(seen.value)
    assert isinstance(found[0], dict)
    assert found[0]["ospf"] == {"enabled": False, "aggregation": []}


def test_effective_with_a_profile_never_holds_a_marker_or_a_models_block() -> None:
    edge = _edge(
        segments=[
            _segment(
                0,
                nat={"override": True, "rules": []},
                bfd={"override": True, "rules": []},
            )
        ],
        models={"edge840": {"routedInterfaces": []}},
    )
    profile = _profile(
        segments=[_segment(0, ecmp={"override": True, "enabledForNSD": True})],
        models={"edge840": {"routedInterfaces": []}},
    )

    seen = effective(DS, edge, profile, "edge840")

    found = _segments(seen.value)
    assert isinstance(found[0], dict)
    assert found[0]["nat"] == {"rules": []}
    assert found[0]["bfd"] == {"rules": []}
    assert found[0]["ecmp"] == {"enabledForNSD": True}
    assert isinstance(seen.value, dict)
    assert "models" not in seen.value


def test_a_matched_segment_whose_profile_holds_css_drops_the_edges_css() -> None:
    css: dict[str, Json] = {"override": True, "enabled": True}
    edge = _edge(lan=_using(1), segments=[_segment(0, css=css), _segment(1, css=css)])
    profile = _profile(segments=[_segment(0, css={"enabled": False}), _segment(1)])

    seen = effective(DS, edge, profile, "edge840")

    found = _segments(seen.value)
    assert isinstance(found[0], dict)
    assert isinstance(found[1], dict)
    assert "css" not in found[0]
    assert found[1]["css"] == {"enabled": True}


def test_an_edge_css_copy_without_its_flag_runs() -> None:
    edge = _edge(segments=[_segment(0, css={"enabled": True, "sites": []})])
    profile = _profile(segments=[_segment(0)])

    found = _segments(effective(DS, edge, profile, "edge840").value)

    assert isinstance(found[0], dict)
    assert found[0]["css"] == {"enabled": True, "sites": []}


def test_an_edge_css_copy_with_its_flag_off_runs_the_profiles_css() -> None:
    css: dict[str, Json] = {"override": False, "enabled": True, "sites": []}
    edge = _edge(segments=[_segment(0, css=css)])
    profile = _profile(segments=[_segment(0)])

    found = _segments(effective(DS, edge, profile, "edge840").value)

    assert isinstance(found[0], dict)
    assert "css" not in found[0]


def test_an_edge_copy_of_hub_interconnect_runs_with_the_profiles_value() -> None:
    edge = _edge(segments=[_segment(0, hubInterconnect={"enabled": True})])
    profile = _profile(segments=[_segment(0, hubInterconnect={"enabled": False})])
    found = _segments(effective(DS, edge, profile, "edge840").value)
    assert isinstance(found[0], dict)
    assert found[0]["hubInterconnect"] == {"enabled": False}


def test_nat_on_a_matched_pair_is_hoisted_to_nat_rules() -> None:
    edge = _edge(
        segments=[
            _segment(0, nat={"override": True, "rules": [{"type": "x"}]}),
        ]
    )
    profile = _profile(
        segments=[
            _segment(
                0,
                natRules=["stale"],
                nat={"rules": [], "dualRules": [{"type": "d"}]},
            )
        ]
    )

    seen = effective(DS, edge, profile, "edge840")

    found = _segments(seen.value)
    assert isinstance(found[0], dict)
    assert "nat" not in found[0]
    assert found[0]["natRules"] == [{"type": "x"}]
    assert found[0]["dualNatRules"] == [{"type": "d"}]
    assert found[0]["lanSideNat"] == {"lanToLanEnabled": False}


def _nat_found(edge_nat: Json | None, profile_nat: Json | None) -> dict[str, Json]:
    edge_held: dict[str, Json] = {} if edge_nat is None else {"nat": edge_nat}
    profile_held: dict[str, Json] = {} if profile_nat is None else {"nat": profile_nat}
    edge = _edge(segments=[_segment(0, **edge_held)])
    profile = _profile(segments=[_segment(0, **profile_held)])
    found = _segments(effective(DS, edge, profile, "edge840").value)[0]
    assert isinstance(found, dict)
    return found


def test_nat_held_only_by_the_edge_is_left_unhoisted() -> None:
    found = _nat_found({"override": True, "rules": [{"type": "x"}]}, None)
    assert found["nat"] == {"rules": [{"type": "x"}]}
    for key in ("natRules", "dualNatRules", "lanSideNat"):
        assert key not in found


def test_an_empty_profile_nat_composes_the_edges_own_rules() -> None:
    found = _nat_found(
        {"override": True, "rules": [{"type": "x"}]},
        {"rules": [], "dualRules": [], "lanSideNat": {"lanToLanEnabled": False}},
    )
    assert "nat" not in found
    assert found["natRules"] == [{"type": "x"}]
    assert found["dualNatRules"] == []
    assert found["lanSideNat"] == {"lanToLanEnabled": False}


def test_an_unmatched_edge_segment_keeps_its_nat_unhoisted() -> None:
    nat: dict[str, Json] = {"override": True, "rules": [{"type": "x"}]}
    edge = _edge(lan=_using(1), segments=[_segment(0), _segment(1, nat=nat)])
    profile = _profile(segments=[_segment(0, nat={"rules": []})])
    found = _segments(effective(DS, edge, profile, "edge840").value)
    assert isinstance(found[1], dict)
    assert "nat" in found[1]
    assert "natRules" not in found[1]


def test_effective_without_a_profile_keeps_the_edges_nat_unhoisted() -> None:
    nat: dict[str, Json] = {"rules": [{"type": "x"}]}
    found = _segments(
        effective(DS, _edge(segments=[_segment(0, nat=nat)]), None, "edge840").value
    )
    assert isinstance(found[0], dict)
    assert found[0]["nat"] == nat
    assert "natRules" not in found[0]


def test_nat_lists_are_hoisted_each_from_whichever_layer_holds_it() -> None:
    found = _nat_found(
        {"override": True, "dualRules": [{"d": 1}]}, {"rules": [{"type": "p"}]}
    )
    assert found["natRules"] == [{"type": "p"}]
    assert found["dualNatRules"] == [{"d": 1}]
    assert found["lanSideNat"] == {"lanToLanEnabled": False}


def test_an_edge_lan_side_nat_wins_over_the_profiles() -> None:
    found = _nat_found(
        {"override": True, "lanSideNat": {"lanToLanEnabled": True}},
        {"rules": [], "dualRules": [], "lanSideNat": {"lanToLanEnabled": False}},
    )
    assert found["lanSideNat"] == {"lanToLanEnabled": True}


def test_a_profile_nat_without_lan_side_nat_composes_the_default() -> None:
    found = _nat_found(None, {"rules": [], "dualRules": []})
    assert found["lanSideNat"] == {"lanToLanEnabled": False}
    assert "nat" not in found


def test_a_null_edge_nat_runs_the_profiles_nat_lists() -> None:
    edge = _edge(segments=[_segment(0, nat=None)])
    profile = _profile(
        segments=[_segment(0, nat={"rules": [{"type": "p"}], "dualRules": []})]
    )
    found = _segments(effective(DS, edge, profile, "edge840").value)[0]
    assert isinstance(found, dict)
    assert found["natRules"] == [{"type": "p"}]
    assert found["dualNatRules"] == []


def test_a_segment_neither_layer_gives_nat_composes_no_nat_keys() -> None:
    found = _nat_found(None, None)
    for key in ("nat", "natRules", "dualNatRules", "lanSideNat"):
        assert key not in found


def test_an_edge_held_segment_ospf_is_rebuilt_field_by_field() -> None:
    edge = _edge(
        lan=_using(1),
        segments=[
            _segment(0, ospf={"enabled": "TRUE", "areas": None, "extra": 1}),
            _segment(1, ospf=None),
        ],
    )
    held: dict[str, Json] = {
        "enabled": False,
        "defaultRoutes": "E1",
        "defaultPrefixes": 1,
        "aggregation": None,
    }
    profile = _profile(segments=[_segment(0, ospf=held), _segment(1, ospf=held)])

    seen = effective(DS, edge, profile, "edge840")

    found = _segments(seen.value)
    assert isinstance(found[0], dict)
    assert isinstance(found[1], dict)
    assert found[0]["ospf"] == {
        "enabled": True,
        "areas": None,
        "defaultRoutes": "E1",
        "defaultPrefixes": True,
        "defaultRouteAdvertise": "ALWAYS",
        "aggregation": [],
    }
    assert found[1]["ospf"] == {**held, "aggregation": []}


def test_disabled_ospf_runs_an_empty_aggregation_even_when_absent() -> None:
    edge = _edge(
        lan=_using(1, 2),
        segments=[
            _segment(0, ospf={"enabled": "no"}),
            _segment(1),
            _segment(2, ospf={"enabled": None}),
            _segment(3),
        ],
    )
    profile = _profile(
        segments=[
            _segment(0, ospf={"aggregation": [{"cidrIp": "1.1.1.0"}]}),
            _segment(1, ospf={"enabled": False}),
        ]
    )

    seen = effective(DS, edge, profile, "edge840")

    found = _segments(seen.value)
    assert isinstance(found[0], dict)
    assert isinstance(found[1], dict)
    assert isinstance(found[2], dict)
    first, second, third = found[0]["ospf"], found[1]["ospf"], found[2]["ospf"]
    assert isinstance(first, dict)
    assert first["enabled"] is False
    assert first["aggregation"] == []
    assert second == {"enabled": False, "aggregation": []}
    assert third == {"enabled": None}


def test_edge_direct_is_gone_from_a_composed_segment() -> None:
    direct: dict[str, Json] = {"override": False, "enabled": True, "providers": []}
    edge = _edge(lan=_using(1), segments=[_segment(0, edgeDirect=direct), _segment(1)])
    profile = _profile(
        segments=[_segment(0, edgeDirect=direct), _segment(1, edgeDirect=direct)]
    )
    unpaired = _profile(ntp=NTP_PROFILE)

    seen = effective(DS, edge, profile, "edge840")
    alone = effective(DS, edge, unpaired, "edge840")

    for view in (seen, alone):
        found = _segments(view.value)
        assert [s for s in found if isinstance(s, dict) and "edgeDirect" in s] == []


def test_composed_segments_are_those_in_use_in_number_order() -> None:
    edge = _edge(
        lan={
            "networks": [
                {"vlanId": 1, "segmentId": 5, "interfaces": ["GE1"]},
                {"vlanId": 2, "segmentId": 9, "interfaces": ["GE2"], "disabled": 1},
                {"vlanId": 3, "segmentId": 8, "interfaces": []},
                {"vlanId": None, "segmentId": 6, "interfaces": ["GE3"]},
                {"vlanId": 4, "segmentId": 42, "interfaces": ["GE4"]},
            ]
        },
        routedInterfaces=[
            {"name": "GE5", "segmentId": 3, "disabled": "false", "override": True},
            {
                "name": "GE6",
                "segmentId": 0,
                "disabled": "TRUE",
                "override": True,
                "subinterfaces": [{"subinterfaceId": 1, "segmentId": 7}],
            },
            {
                "name": "GE7",
                "segmentId": -1,
                "override": True,
                "subinterfaces": [
                    {"subinterfaceId": 1, "segmentId": 2},
                    {"subinterfaceId": 2, "segmentId": 10, "disabled": True},
                ],
            },
        ],
        loopbackInterfaces={"LO1": {"segmentId": 4, "disabled": True}},
        segments=[
            _segment(5, syslog={"enabled": True}),
            _segment(9),
            _segment(8),
            _segment(6),
            _segment(7),
            _segment(10),
            _segment(4),
            _segment(3),
            _segment(2),
            _segment(0),
        ],
    )
    profile = _profile(segments=[_segment(5, syslog={"enabled": False})])

    seen = effective(DS, edge, profile, "edge840")

    found = _segments(seen.value)
    assert [s["segment"] for s in found if isinstance(s, dict)] == [
        {"segmentId": n, "name": f"S{n}"} for n in (0, 2, 3, 4, 5)
    ]


def test_segment_bgp_holds_route_maps_and_v6_detail() -> None:
    edge = _edge(
        lan=_using(1),
        segments=[
            _segment(0, bgp={"ASN": "65001"}, routeMaps=[{"name": "stale"}]),
            _segment(1, routeMaps=[{"name": "kept"}]),
        ],
    )
    profile = _profile(
        segments=[
            _segment(
                0,
                bgp={
                    "ASN": "65000",
                    "v6Detail": {"connectedRoutes": True, "other": 1},
                },
            ),
            _segment(1, bgp={"ASN": "65000", "aggregation": [{"prefix": "a"}]}),
        ]
    )

    seen = effective(DS, edge, profile, "edge840")

    found = _segments(seen.value)
    assert isinstance(found[0], dict)
    assert isinstance(found[1], dict)
    assert found[0]["routeMaps"] == []
    assert found[0]["bgp"] == _bgp(
        ASN="65001", v6Detail=_v6_detail(connectedRoutes=True)
    )
    assert found[1]["routeMaps"] == []
    assert found[1]["bgp"] == _bgp(ASN="65000", aggregation=[{"prefix": "a"}])


def test_an_edge_only_segment_ospf_stays_as_stored() -> None:
    ospf: dict[str, Json] = {"enabled": "yes", "areas": [{"id": 1}], "extra": 1}
    edge = _edge(segments=[_segment(0, ospf=ospf)])
    profile = _profile(segments=[_segment(0, syslog={"enabled": True})])

    seen = effective(DS, edge, profile, "edge840")

    found = _segments(seen.value)
    assert isinstance(found[0], dict)
    assert found[0]["ospf"] == ospf


def test_an_edge_bgp_that_is_not_an_object_still_owns_the_rebuild() -> None:
    edge = _edge(segments=[_segment(0, bgp=[])])
    profile = _profile(
        segments=[
            _segment(
                0,
                bgp={
                    "ASN": "65000",
                    "neighbors": [{"neighborIp": "1"}],
                    "aggregation": [{"prefix": "a"}],
                },
            )
        ]
    )

    seen = effective(DS, edge, profile, "edge840")

    found = _segments(seen.value)
    assert isinstance(found[0], dict)
    assert found[0]["bgp"] == _bgp(ASN="65000")
    assert found[0]["routeMaps"] == []


def test_a_composed_configuration_equal_to_the_view_compares_empty() -> None:
    edge = _edge(ntp=NTP_EDGE)
    profile = _profile(ntp=NTP_PROFILE)
    composed = _composed(ntp=NTP_EDGE_RUN)

    assert compare_effective(DS, edge, profile, composed, "edge840") == ()


def test_a_value_composed_differently_is_one_edit_at_its_path() -> None:
    edge = _edge(ntp=NTP_EDGE)
    composed = _composed(ntp={**NTP_EDGE_RUN, "enabled": False})

    edits = compare_effective(DS, edge, _profile(ntp=NTP_PROFILE), composed, "edge840")

    assert edits == (Set(at("ntp", "enabled"), before=True, after=False),)


def test_comparison_omits_hidden_markers_and_preserves_other_differences() -> None:
    edge = _edge(
        lan={
            "networks": [
                {
                    "vlanId": 12,
                    "name": "Branch network",
                    "v6Detail": {"ospf": {"enabled": True, "override": True}},
                    "extension": {"override": True},
                }
            ],
            "visibility": {"mode": "IP", "override": True},
        },
        routedInterfaces=[],
    )
    profile = _profile(**_block(lan={"networks": [], "visibility": {"mode": "MAC"}}))
    composed = _composed(
        lan={
            "networks": [
                {
                    "vlanId": 12,
                    "name": "Branch network",
                    "v6Detail": {"ospf": {"enabled": False, "override": False}},
                    "extension": {"override": False},
                }
            ],
            "visibility": {"mode": "IP", "override": False},
        },
        routedInterfaces=[],
    )

    edits = compare_effective(DS, edge, profile, composed, "edge840")

    network = at("lan", "networks").child(ItemStep(12))
    ospf = network.child(FieldStep("v6Detail")).child(FieldStep("ospf"))
    assert edits == (
        Set(ospf.child(FieldStep("enabled")), before=True, after=False),
        Set(
            network.child(FieldStep("extension")),
            {"override": True},
            {"override": False},
        ),
        Set(at("lan", "visibility", "override"), before=True, after=False),
    )


def test_an_edge_with_no_profile_compares_without_hidden_markers() -> None:
    edge = _edge(ntp=NTP_EDGE)
    composed = _edge(ntp=NTP_EDGE_RUN)

    assert compare_effective(DS, edge, None, composed, "edge840") == ()


def test_compare_effective_normalizes_inherited_radios() -> None:
    low: dict[str, Json] = {
        "band": "2.4",
        "mode": "n",
        "isEnabled": False,
        "channel": "6",
    }
    high: dict[str, Json] = {"band": "5", "mode": "ac", "isEnabled": True}
    profile = _profile(radioSettings={"radios": [high, low]})
    stated = _composed("edge6X0", radioSettings={"radios": [high, low]})
    normalized = {**low, "band": "5", "mode": "ac", "isEnabled": True}
    composed = _composed("edge6X0", radioSettings={"radios": [normalized]})
    assert (
        compare_effective(DS, _edge(), profile, composed, "edge620", country="US") == ()
    )
    wrong = _composed(
        "edge6X0", radioSettings={"radios": [{**normalized, "channel": "9"}]}
    )
    assert compare_effective(DS, _edge(), profile, wrong, "edge620", country="US")
    own = _edge(radioSettings={"radios": [high, low]})
    assert compare_effective(DS, own, _profile(), stated, "edge620") == ()
    unmatched = compare_effective(DS, _edge(), profile, stated, None)
    assert [e for e in unmatched if e.path.steps[0] == FieldStep("radioSettings")] == []
    normalized_unmatched = compare_effective(DS, _edge(), profile, composed, None)
    assert [
        e for e in normalized_unmatched if e.path.steps[0] == FieldStep("radioSettings")
    ] != []
    assert compare_effective(DS, _edge(), profile, composed, "edge620")
    assert compare_effective(DS, _edge(), profile, composed, "edge620", country="ZZ")


def test_compare_effective_expands_dns_and_retains_drift() -> None:
    selector = "deviceSettings:dns:primaryProvider"
    private = "deviceSettings:dns:privateProviders"
    held: list[Json] = [
        {
            "segment": {"segmentId": 0, "name": "Global Segment"},
            "dns": {
                "primaryProvider": {"ref": selector},
                "privateProviders": {"ref": private},
            },
        }
    ]
    settings = _edge(segments=held)
    profile = _profile(segments=held)
    row: dict[str, Json] = {"data": {"primary": "192.0.2.1"}, "name": "Example"}
    composed = _composed(
        "edge6X0",
        segments=[
            {
                "segment": {"segmentId": 0, "name": "Global Segment"},
                "dns": {
                    "primaryProvider": [{"primary": "192.0.2.1", "name": "Example"}],
                    "privateProviders": {},
                },
            }
        ],
    )
    edge_refs: dict[str, Json] = {selector: [row]}
    profile_refs: dict[str, Json] = {private: row}
    assert (
        compare_effective(
            DS,
            settings,
            profile,
            composed,
            "edge620",
            edge_refs=edge_refs,
            profile_refs=profile_refs,
        )
        == ()
    )
    wrong = _composed(
        "edge6X0",
        segments=[
            {
                "segment": {"segmentId": 0, "name": "Global Segment"},
                "dns": {
                    "primaryProvider": [{"primary": "192.0.2.2", "name": "Example"}],
                    "privateProviders": {},
                },
            }
        ],
    )
    assert compare_effective(
        DS,
        settings,
        profile,
        wrong,
        "edge620",
        edge_refs=edge_refs,
        profile_refs=profile_refs,
    )
    assert compare_effective(DS, settings, profile, composed, "edge620")


def test_compare_effective_uses_segment_associations() -> None:
    selector = "deviceSettings:authentication"
    segment: dict[str, Json] = {"segmentId": 0, "name": "Global Segment"}
    edge = _edge(segments=[{"segment": segment}])
    profile = _profile(
        segments=[{"segment": segment, "authentication": {"ref": selector}}]
    )
    refs: dict[str, Json] = {
        "deviceSettings:segment": {
            "data": {"segmentId": 0, "serviceVlan": 42},
            "enterpriseObjectId": 13,
            "logicalId": "global",
        }
    }
    composed = _composed(
        "edge6X0",
        segments=[
            {
                "segment": {**segment, "serviceVlan": 42},
                "authentication": {},
            }
        ],
    )
    assert (
        compare_effective(DS, edge, profile, composed, "edge620", edge_refs=refs) == ()
    )
    wrong = _composed(
        "edge6X0",
        segments=[{"segment": {**segment, "serviceVlan": 43}, "authentication": {}}],
    )
    assert compare_effective(DS, edge, profile, wrong, "edge620", edge_refs=refs)
    auth: dict[str, Json] = {
        "segmentObjectId": 13,
        "segmentLogicalId": "global",
        "name": "Example",
        "data": {"server": "192.0.2.1"},
    }
    expanded = _composed(
        "edge6X0",
        segments=[
            {
                "segment": {**segment, "serviceVlan": 42},
                "authentication": {"server": "192.0.2.1", "name": "Example"},
            }
        ],
    )
    assert (
        compare_effective(
            DS,
            edge,
            profile,
            expanded,
            "edge620",
            edge_refs=refs,
            profile_refs={selector: auth},
        )
        == ()
    )
    assert compare_effective(
        DS,
        edge,
        profile,
        composed,
        "edge620",
        edge_refs=refs,
        profile_refs={selector: auth},
    )


def test_compare_effective_derives_vnf_missing_security_diagnostic() -> None:
    profile = _profile(vnfs={})
    assert (
        compare_effective(DS, _edge(), profile, _composed("edge6X0"), "edge620") == ()
    )
    unexplained = _composed("edge6X0", vnfs=_vnfs(info={"msg": []}))
    assert compare_effective(DS, _edge(), profile, unexplained, "edge620")
    configured = _edge(vnfs=_vnfs(securityVnf={"vms": []}))
    generated = _composed(
        "edge6X0",
        vnfs=_vnfs(securityVnf={"vms": []}, info={"msg": ["Unmodeled diagnostic"]}),
    )
    run = _composed("edge6X0", vnfs=_vnfs(securityVnf={"vms": []}))
    assert compare_effective(DS, configured, profile, run, "edge620") == ()
    assert compare_effective(DS, configured, profile, generated, "edge620")


def test_compare_effective_a_null_dns_row_only_shadows_its_category() -> None:
    primary = "deviceSettings:dns:primaryProvider"
    private = "deviceSettings:dns:privateProviders"
    held: list[Json] = [
        {
            "segment": {"segmentId": 0, "name": "Global Segment"},
            "dns": {
                "primaryProvider": {"ref": primary},
                "privateProviders": {"ref": private},
            },
        }
    ]
    edge = _edge(segments=held)
    profile = _profile(segments=held)
    observed = _composed(
        "edge6X0",
        segments=[
            {
                "segment": {"segmentId": 0, "name": "Global Segment"},
                "dns": {
                    "primaryProvider": {},
                    "privateProviders": {"primary": "192.0.2.1"},
                },
            }
        ],
    )
    assert (
        compare_effective(
            DS,
            edge,
            profile,
            observed,
            "edge620",
            edge_refs={primary: None},
            profile_refs={
                primary: {"data": {"primary": "192.0.2.2"}},
                private: {"data": {"primary": "192.0.2.1"}},
            },
        )
        == ()
    )


def test_compare_effective_prepares_owned_root_authentication() -> None:
    selector = "deviceSettings:authentication"
    edge: dict[str, Json] = {"authentication": {"ref": selector}}
    observed: dict[str, Json] = {"authentication": {}}
    profile_refs: dict[str, Json] = {selector: {"data": {"server": "192.0.2.1"}}}
    assert (
        compare_effective(
            DS,
            edge,
            {},
            observed,
            "edge620",
            edge_refs={},
            profile_refs=profile_refs,
        )
        == ()
    )
    assert compare_effective(DS, edge, None, observed, "edge620", edge_refs={}) == ()


def test_compare_effective_keeps_first_segment_binding_for_authentication() -> None:
    selector = "deviceSettings:authentication"
    bindings = "deviceSettings:segment"
    global_segment: dict[str, Json] = {"segmentId": 0, "name": "Global Segment"}
    branch: dict[str, Json] = {"segmentId": 1, "name": "Branch"}
    routed: list[Json] = [
        {**ui_bases.ui_routed("GE3"), "segmentId": 1, "override": True}
    ]
    edge = _edge(
        segments=[{"segment": branch}, {"segment": global_segment}],
        routedInterfaces=routed,
    )
    profile = _profile(
        segments=[
            {"segment": global_segment, "authentication": {"ref": selector}},
            {"segment": branch, "authentication": {"ref": selector}},
        ]
    )
    observed = _composed(
        "edge6X0",
        segments=[
            {
                "segment": {**global_segment, "serviceVlan": 42},
                "authentication": {"server": "192.0.2.1"},
            },
            {"segment": {**branch, "serviceVlan": None}, "authentication": {}},
        ],
        routedInterfaces=routed,
    )
    assert (
        compare_effective(
            DS,
            edge,
            profile,
            observed,
            "edge620",
            edge_refs={
                bindings: {
                    "enterpriseObjectId": 13,
                    "data": {"segmentId": 0, "serviceVlan": 42},
                }
            },
            profile_refs={
                bindings: {
                    "enterpriseObjectId": 13,
                    "data": {"segmentId": 1, "serviceVlan": 43},
                },
                selector: {"segmentObjectId": 13, "data": {"server": "192.0.2.1"}},
            },
        )
        == ()
    )


def test_an_edge_segment_with_a_text_id_pairs_with_the_profile_entry() -> None:
    ospf: dict[str, Json] = {"enabled": True, "areas": [{"id": 0}]}
    profile = _profile(segments=[_segment(1, ospf=ospf)])

    def run(number: Json) -> dict[str, Json]:
        held = _segment(1)
        assert isinstance(held, dict)
        segment = held["segment"]
        assert isinstance(segment, dict)
        segment["segmentId"] = number
        edge = _edge(lan=_using(1), segments=[held])
        (found,) = _segments(effective(DS, edge, profile, None).value)
        assert isinstance(found, dict)
        return found

    text, number = run("1"), run(1)
    assert "ospf" in text
    assert "ospf" in number
    assert {k: v for k, v in text.items() if k != "segment"} == {
        k: v for k, v in number.items() if k != "segment"
    }


def _vlan_for(number: Json, binding: Json) -> Json:
    metadata: dict[str, Json] = {"segmentId": number}
    seen: dict[str, Json] = {"segments": [{"segment": metadata}]}
    refs: dict[str, Json] = {
        "deviceSettings:segment": [{"data": {"segmentId": binding, "serviceVlan": 7}}]
    }
    project(seen, {}, None, refs, {}, merged=True, country=None)
    return metadata.get("serviceVlan")


def test_an_invalid_segment_number_does_not_pick_up_an_unrelated_binding() -> None:
    assert _vlan_for("x", "y") is None
    assert _vlan_for("x", "x") == 7


def test_a_text_segment_number_matches_a_binding_at_that_number() -> None:
    assert _vlan_for("1", 1) == 7


def _auth_for(number: Json, binding: Json, *, own: bool = False) -> Json:
    selector = "deviceSettings:authentication"
    metadata: dict[str, Json] = {} if number is None else {"segmentId": number}
    auth: Json = {} if own else {"ref": selector}
    seen: dict[str, Json] = {
        "segments": [{"segment": metadata, "authentication": auth}]
    }
    edge: dict[str, Json] = {
        "segments": [{"segment": dict(metadata), "authentication": {}}] if own else []
    }
    refs: dict[str, Json] = {
        "deviceSettings:segment": [
            {
                "data": {"segmentId": binding},
                "enterpriseObjectId": 13,
                "logicalId": "bound",
            }
        ],
        selector: [
            {
                "segmentObjectId": 13,
                "segmentLogicalId": "bound",
                "data": {"server": "192.0.2.1"},
            }
        ],
    }
    project(seen, edge, None, refs, {}, merged=True, country=None)
    found = seen["segments"]
    assert isinstance(found, list)
    entry = found[0]
    assert isinstance(entry, dict)
    return entry["authentication"]


_SERVER: dict[str, Json] = {"server": "192.0.2.1"}


@pytest.mark.parametrize(
    ("own", "matched"), [(False, _SERVER), (True, {**_SERVER, "sourceInterface": ""})]
)
def test_an_invalid_segment_number_matches_only_its_own_auth_row(
    own: bool,  # noqa: FBT001 (a parametrized test's argument)
    matched: Json,
) -> None:
    assert _auth_for("x", "y", own=own) == {}
    assert _auth_for("x", "x", own=own) == matched
    assert _auth_for("1", 1, own=own) == matched


def test_a_segment_without_a_number_takes_every_auth_row() -> None:
    assert _auth_for(None, "y") == _SERVER
