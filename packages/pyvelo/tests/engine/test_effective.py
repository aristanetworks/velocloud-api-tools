from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.effective import effective
from pyvelo.engine.json import Json
from pyvelo.engine.paths import AtStep, FieldStep, Path, Step
from pyvelo.engine.schema import schema_of

DS = schema_of(DeviceSettingsData)

NTP_EDGE: dict[str, Json] = {
    "override": True,
    "enabled": True,
    "servers": [{"server": "a"}],
}
NTP_PROFILE: dict[str, Json] = {"override": True, "enabled": False, "servers": []}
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
    return {"lan": {"networks": []}, "segments": [], **extra}


def test_an_edge_with_no_profile_is_its_own_effective_view() -> None:
    edge = _edge(ntp=NTP_EDGE, zscaler={"config": ZSCALER_EDGE})

    seen = effective(DS, edge, None, "edge840")

    assert seen.value == edge
    assert seen.origin(Path()) == "edge"
    assert seen.origin(at("ntp", "servers")) == "edge"
    assert seen.origin(at("zscaler", "config")) == "edge"


def test_a_presence_section_the_edge_lacks_runs_the_profiles() -> None:
    seen = effective(DS, _edge(), _edge(ntp=NTP_PROFILE), "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["ntp"] == NTP_PROFILE
    assert seen.origin(at("ntp")) == "profile"
    assert seen.origin(at("ntp", "enabled")) == "profile"


def test_a_presence_section_the_edge_holds_is_the_edges() -> None:
    profile = _edge(ntp={**NTP_PROFILE, "profileOnlyKey": 1})

    seen = effective(DS, _edge(ntp=NTP_EDGE), profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["ntp"] == NTP_EDGE
    assert seen.origin(at("ntp", "enabled")) == "edge"


def test_a_selector_object_with_its_flag_true_is_the_edges() -> None:
    edge = _edge(
        lan={"networks": [], "visibility": {"override": True, "mode": "IP"}},
        zscaler={"config": ZSCALER_EDGE},
    )
    profile = _edge(
        lan={"networks": [], "visibility": {"override": True, "mode": "MAC"}},
        zscaler={"config": ZSCALER_PROFILE},
    )

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["lan"] == {
        "networks": [],
        "visibility": {"override": True, "mode": "IP"},
    }
    assert seen.value["zscaler"] == {"config": ZSCALER_EDGE}
    assert seen.origin(at("lan", "visibility")) == "edge"
    assert seen.origin(at("zscaler", "config", "cloud")) == "edge"


def test_a_selector_object_with_its_flag_false_runs_the_profiles() -> None:
    edge = _edge(
        lan={"networks": [], "visibility": {"override": False, "mode": "IP"}},
        zscaler={"config": {**ZSCALER_EDGE, "override": False}},
    )
    profile = _edge(
        lan={"networks": [], "visibility": {"override": True, "mode": "MAC"}},
        zscaler={"config": ZSCALER_PROFILE},
    )

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["lan"] == {
        "networks": [],
        "visibility": {"override": True, "mode": "MAC"},
    }
    assert seen.value["zscaler"] == {"config": ZSCALER_PROFILE}
    assert seen.origin(at("lan", "visibility", "mode")) == "profile"
    assert seen.origin(at("lan", "networks")) == "edge"
    assert seen.origin(at("zscaler", "config")) == "profile"


def test_a_selector_flag_false_with_no_profile_section_runs_the_default() -> None:
    edge = _edge(zscaler={"config": {**ZSCALER_EDGE, "override": False}})

    seen = effective(DS, edge, _edge(zscaler={}), "edge840")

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
    assert seen.origin(at("zscaler", "config")) == "default"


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
    assert seen.origin(at("zscaler", "config")) == "default"
    assert seen.origin(at("lan", "networks")) == "edge"


def test_a_profile_without_lan_leaves_the_edges_lan_whole_unless_a_block_matches() -> (
    None
):
    lan: dict[str, Json] = {
        "networks": [],
        "visibility": {"override": False, "mode": "IP"},
        "edgeOnlyKey": 1,
    }
    edge = _edge(lan=lan)
    block: dict[str, Json] = {"segments": [], "models": {"edge840": {}}}

    seen = effective(DS, edge, {"segments": []}, "edge840")
    flattened = effective(DS, edge, block, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["lan"] == lan
    assert seen.origin(at("lan", "edgeOnlyKey")) == "edge"
    assert isinstance(flattened.value, dict)
    assert flattened.value["lan"] == {"networks": []}


def test_a_root_section_only_one_layer_holds_is_that_layers() -> None:
    edge = _edge(autoSimSwitchover={"enabled": True})
    profile = _edge(snmp={"port": 161}, ha={"enabled": False})

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["autoSimSwitchover"] == {"enabled": True}
    assert seen.value["snmp"] == {"port": 161}
    assert seen.value["ha"] == {"enabled": False}
    assert seen.origin(at("autoSimSwitchover")) == "edge"
    assert seen.origin(at("ha", "enabled")) == "profile"


def test_a_null_wireless_link_management_runs_the_profiles() -> None:
    profile = _edge(wirelessLinkManagement={"limitControlTrafficFrequency": True})

    seen = effective(DS, _edge(wirelessLinkManagement=None), profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["wirelessLinkManagement"] == {
        "limitControlTrafficFrequency": True
    }
    assert seen.origin(at("wirelessLinkManagement")) == "profile"


def test_the_profile_is_seen_through_the_edges_model_block() -> None:
    profile = _edge(
        models={"edge840": {"routedInterfaces": [{"name": "GE3"}]}},
        routedInterfaces=[{"name": "GE9"}],
    )

    seen = effective(DS, _edge(), profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [{"name": "GE3"}]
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
    return {"models": {"edge840": block}}


def test_an_edge_lan_networks_list_is_taken_whole() -> None:
    edge = _edge(lan={"networks": [{"vlanId": 1, "name": "edge", "override": False}]})
    profile = _edge(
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
    assert lan["networks"] == [{"vlanId": 1, "name": "edge", "override": False}]
    assert seen.origin(at("lan", "networks", 0, "name")) == "edge"


def test_an_edge_routed_interfaces_list_is_taken_whole() -> None:
    own = _ge("GE1", override=True, trusted=True)
    edge = _edge(routedInterfaces=[own])
    profile = _edge(
        routedInterfaces=[_ge("GE1", trusted=False), _ge("GE2", trusted=False)]
    )

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [
        {"name": "GE1", "subinterfaces": [], "trusted": True}
    ]
    assert seen.origin(at("routedInterfaces", 0, "trusted")) == "edge"


def test_an_inheriting_routed_interface_the_profile_lacks_is_dropped() -> None:
    edge = _edge(
        routedInterfaces=[
            _ge("GE4"),
            _ge("GE1", override=True),
            _ge("GE5", override="TRUE"),
            _ge("GE6", override=0),
        ]
    )
    profile = _edge(routedInterfaces=[_ge("GE1")])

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
    profile = _edge(**_block(**block), routedInterfaces=[_ge("GE9")])

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [_ge("GE3")]
    lan = seen.value["lan"]
    assert isinstance(lan, dict)
    assert lan["networks"] == [{"vlanId": 7, "name": "block"}]
    assert seen.origin(at("routedInterfaces", 0)) == "profile"
    assert seen.origin(at("lan", "networks", 0)) == "profile"


def test_another_familys_block_never_appears() -> None:
    profile = _edge(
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

    seen = effective(DS, edge, _edge(models=models), "edge840")
    matched = effective(DS, edge, _edge(models={"edge840": {}}), "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["models"] == models
    assert seen.origin(at("models")) == "profile"
    assert isinstance(matched.value, dict)
    assert "models" not in matched.value


def test_a_root_vpn_never_reaches_the_view() -> None:
    profile = _edge(vpn={"enabled": True})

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
    profile = _edge(
        routedInterfaces=[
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
    assert seen.origin(at("routedInterfaces", 0)) == "profile"
    assert seen.origin(at("routedInterfaces", 0, "trusted")) == "profile"
    assert seen.origin(at("routedInterfaces", 0, "addressing", "type")) == "profile"
    assert seen.origin(at("routedInterfaces", 0, "addressing", "cidrIp")) == "edge"
    assert seen.origin(at("routedInterfaces", 0, "addressing", "gateway")) == "edge"
    assert seen.origin(at("routedInterfaces", 0, "override")) == "profile"


def test_an_inherited_parent_takes_the_profiles_override() -> None:
    edge = _edge(routedInterfaces=[{"name": "GE3"}])
    profile = _edge(routedInterfaces=[_ge("GE3", override=True)])

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [_ge("GE3", override=True)]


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
    profile = _edge(
        routedInterfaces=[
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
    assert seen.origin(at("routedInterfaces", 1, "addressing", "username")) == "edge"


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
    profile = _edge(
        routedInterfaces=[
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
    subs = ("routedInterfaces", 0, "subinterfaces")
    assert seen.origin(at(*subs, 0, "trusted")) == "edge"
    assert seen.origin(at(*subs, 1, "subinterfaceId")) == "edge"
    assert seen.origin(at(*subs, 1, "trusted")) == "profile"
    assert seen.origin(at(*subs, 1, "natDirect")) == "edge"
    assert seen.origin(at(*subs, 2)) == "profile"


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
    profile = _edge(
        lan={
            "interfaces": [
                {"name": "GE1", "type": "trunk"},
                {"name": "GE2", "type": "wired"},
            ],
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
    assert seen.value["bgp"] == {
        "ASN": "65001",
        "routerId": None,
        "keepalive": "30",
        "neighbors": [],
        "v6Detail": {"connectedRoutes": False},
    }
    assert seen.origin(at("lan", "interfaces", 0)) == "edge"
    assert seen.origin(at("lan", "interfaces", 1)) == "profile"
    assert seen.origin(at("lan", "management", "cidrIp")) == "profile"
    valid: dict[str, Json] = {"cidrIp": "10.1.1.1", "cidrPrefix": 32}
    lan = edge["lan"]
    assert isinstance(lan, dict)
    stated: dict[str, Json] = {**edge, "lan": {**lan, "management": valid}}
    kept = effective(DS, stated, profile, "edge840")
    assert isinstance(kept.value, dict)
    kept_lan = kept.value["lan"]
    assert isinstance(kept_lan, dict)
    assert kept_lan["management"] == valid
    assert kept.origin(at("lan", "management", "cidrIp")) == "edge"
    assert seen.origin(at("bgp", "ASN")) == "edge"
    assert seen.origin(at("bgp", "keepalive")) == "profile"
    assert seen.origin(at("bgp", "neighbors")) == "edge"
    assert seen.origin(at("bgp", "v6Detail", "connectedRoutes")) == "profile"


def test_an_edge_bgp_without_neighbours_runs_the_profiles_from_a_null_edge() -> None:
    profile = _edge(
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
    assert seen.origin(at("bgp", "neighbors")) == "profile"
    assert isinstance(merged.value, dict)
    bgp = merged.value["bgp"]
    assert isinstance(bgp, dict)
    assert "neighbors" not in bgp
    assert bgp["filters"] == [
        {"id": "a", "name": "p"},
        {"id": "b", "name": "edge"},
        {"id": "c"},
    ]
    assert merged.origin(at("bgp", "filters", 0)) == "profile"
    assert merged.origin(at("bgp", "filters", 1)) == "edge"


def test_an_edge_or_profile_that_is_not_settings_leaves_the_edge_as_stored() -> None:
    odd = effective(DS, ["not", "settings"], _edge(), "edge840")
    unread = effective(DS, _edge(ntp=NTP_EDGE), ["not", "settings"], "edge840")

    assert odd.value == ["not", "settings"]
    assert odd.origin(at(0)) == "edge"
    assert unread.value == _edge(ntp=NTP_EDGE)
    assert unread.origin(at("ntp", "enabled")) == "edge"


def test_an_inherited_parent_without_edge_subinterfaces_runs_the_profiles() -> None:
    edge = _edge(routedInterfaces=[{"name": "GE3", "override": False}])
    sub: dict[str, Json] = {"subinterfaceId": 1, "trusted": False}
    profile = _edge(routedInterfaces=[_ge("GE3", subinterfaces=[sub])])

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [_ge("GE3", subinterfaces=[sub])]
    assert seen.origin(at("routedInterfaces", 0, "subinterfaces", 0)) == "profile"


def test_a_matched_block_without_a_routed_list_runs_no_routed_interfaces() -> None:
    lan: dict[str, Json] = {"interfaces": []}
    profile = _edge(models={"edge840": {"lan": lan}}, routedInterfaces=[_ge("GE9")])
    nulled = _edge(models={"edge840": None}, routedInterfaces=[_ge("GE9")])

    seen = effective(DS, {"segments": []}, profile, "edge840")
    empty = effective(DS, {"segments": []}, nulled, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == []
    assert seen.origin(at("routedInterfaces")) == "profile"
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
    profile = _edge(
        routedInterfaces=[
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
    for slot in ("cidrIp", "cidrPrefix", "netmask", "gateway"):
        path = at("routedInterfaces", 0, "v6Detail", "addressing", slot)
        assert seen.origin(path) == "edge"
    assert seen.origin(at("routedInterfaces", 0, "v6Detail", "dhcpServer")) == "edge"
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
