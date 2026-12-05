import hashlib

from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.effective import effective
from pyvelo.engine.json import Json
from pyvelo.engine.paths import AtStep, FieldStep, Path
from pyvelo.engine.schema import schema_of

DS = schema_of(DeviceSettingsData)

PERMIT: dict[str, Json] = {"type": "PERMIT", "values": []}


def _edge(**extra: Json) -> dict[str, Json]:
    return {"lan": {"networks": []}, "segments": [], **extra}


def _segment(segment_id: int, **held: Json) -> Json:
    return {"segment": {"segmentId": segment_id, "name": f"S{segment_id}"}, **held}


def _hash(*names: str) -> str:
    return hashlib.sha1(":".join(names).encode()).hexdigest()  # noqa: S324 (the VCO's own name hash)


def _rule(kind: str, value: Json, **extra: Json) -> dict[str, Json]:
    return {"match": {"type": kind, "value": value}, "action": PERMIT, **extra}


def _filter(ident: str, name: str, version: str, *rules: Json) -> dict[str, Json]:
    return {"id": ident, "name": name, "version": version, "rules": list(rules)}


def _composed(edge_bgp: Json, profile_bgp: Json, **edge_root: Json) -> dict[str, Json]:
    edge = _edge(**edge_root) if edge_bgp is None else _edge(bgp=edge_bgp, **edge_root)
    seen = effective(DS, edge, _edge(bgp=profile_bgp), "edge840")
    assert isinstance(seen.value, dict)
    return seen.value


def _bgp(edge_bgp: Json, profile_bgp: Json) -> dict[str, Json]:
    found = _composed(edge_bgp, profile_bgp)["bgp"]
    assert isinstance(found, dict)
    return found


def _neighbour(edge_bgp: Json, at: int = 0) -> dict[str, Json]:
    found = _bgp(edge_bgp, {})["neighbors"]
    assert isinstance(found, list)
    item = found[at]
    assert isinstance(item, dict)
    return item


def _v6_defaults() -> dict[str, Json]:
    return {
        "networks": None,
        "connectedRoutes": None,
        "defaultRoute": None,
        "overlayPrefix": None,
        "disableASPathCarryOver": None,
        "propagateUplink": None,
        "ospf": None,
        "neighbors": [],
        "aggregation": [],
    }


def test_a_composed_bgp_holds_the_defaults_it_did_not_state() -> None:
    found = _bgp(None, {"keepalive": "30"})

    assert found == {
        "enabled": False,
        "ASN": None,
        "routerId": None,
        "networks": None,
        "holdtime": None,
        "keepalive": "30",
        "enableGracefulRestart": False,
        "connectedRoutes": None,
        "overlayPrefix": None,
        "propagateUplink": None,
        "uplinkCommunity": None,
        "disableASPathCarryOver": None,
        "ospf": None,
        "defaultRoute": None,
        "neighbors": [],
        "v6Detail": _v6_defaults(),
        "aggregation": [],
    }
    assert list(found) == [
        "enabled",
        "ASN",
        "routerId",
        "networks",
        "holdtime",
        "keepalive",
        "enableGracefulRestart",
        "connectedRoutes",
        "overlayPrefix",
        "propagateUplink",
        "uplinkCommunity",
        "disableASPathCarryOver",
        "ospf",
        "defaultRoute",
        "neighbors",
        "v6Detail",
        "aggregation",
    ]


def test_bgp_keys_the_vco_does_not_know_are_not_composed() -> None:
    found = _bgp(
        {"ASN": None, "routerId": "10.20.30.2", "asn": 9, "v6Detail": {"extra": 1}},
        {"ASN": "64999", "holdtime": "90", "legacy": True},
    )

    assert found["ASN"] is None
    assert found["routerId"] == "10.20.30.2"
    assert found["holdtime"] == "90"
    assert "asn" not in found
    assert "legacy" not in found
    assert found["v6Detail"] == _v6_defaults()


def test_bgp_enabled_reads_as_a_flag_and_a_null_stays_null() -> None:
    assert _bgp({"enabled": "TRUE"}, {})["enabled"] is True
    assert _bgp({"enabled": 1}, {})["enabled"] is True
    assert _bgp({"enabled": []}, {"enabled": True})["enabled"] is False
    assert _bgp({"enabled": None}, {"enabled": True})["enabled"] is None
    assert _bgp(None, {"enabled": "1"})["enabled"] is True


def test_graceful_restart_timers_follow_the_selected_flag() -> None:
    on = _bgp({"enableGracefulRestart": []}, {"enableGracefulRestart": False})
    kept = _bgp(
        {"enableGracefulRestart": True, "restarttime": None},
        {"restarttime": "90", "stalepathtime": "200"},
    )
    text = _bgp({"enableGracefulRestart": "false"}, {})
    off = _bgp({"enableGracefulRestart": None, "restarttime": "90"}, {})

    assert on["enableGracefulRestart"] == []
    assert (on["restarttime"], on["stalepathtime"]) == ("120", "300")
    assert list(on)[6:9] == ["enableGracefulRestart", "restarttime", "stalepathtime"]
    assert (kept["restarttime"], kept["stalepathtime"]) == (None, "200")
    assert text["restarttime"] == "120"
    assert off["enableGracefulRestart"] is None
    assert "restarttime" not in off
    assert "stalepathtime" not in off


def test_uplink_community_is_packed_into_one_signed_number() -> None:
    def community(value: Json) -> Json:
        return _bgp(None, {"uplinkCommunity": value})["uplinkCommunity"]

    assert community("64512:7") == (64512 << 16) - 2**32 + 7
    assert community("3:5") == (3 << 16) + 5
    assert community("123") == 123
    assert community(7) == 7
    assert community("not a community") == 0
    assert community("1:2:3") == 0
    assert community(value=True) == 0
    assert community(None) is None


def test_filter_and_prefix_definitions_do_not_survive_the_compose() -> None:
    found = _bgp(
        {"filters": [_filter("f", "edge", "2")], "prefixLists": []},
        {"filters": [_filter("g", "profile", "1")], "prefixLists": [{"id": "z9"}]},
    )

    assert "filters" not in found
    assert "prefixLists" not in found


def test_neighbours_repeated_by_address_are_composed_once() -> None:
    neighbours: list[Json] = [
        {"neighborIp": "10.20.30.1", "neighborAS": "1"},
        {"neighborIp": "10", "neighborAS": "2"},
        {"neighborIp": "10.20.30.1", "neighborAS": "3"},
        {"neighborIp": 2, "neighborAS": "4"},
        {"neighborIp": "2", "neighborAS": "5"},
        {"neighborAS": "6"},
        {"neighborIp": None},
    ]

    found = _bgp({"neighbors": neighbours, "v6Detail": {"neighbors": neighbours}}, {})

    expected: list[Json] = [
        {"neighborIp": "2", "neighborAS": "5"},
        {"neighborIp": "10", "neighborAS": "2"},
        {"neighborIp": "10.20.30.1", "neighborAS": "3"},
        {"neighborAS": "6"},
        {"neighborIp": None},
    ]
    assert found["neighbors"] == expected
    v6 = found["v6Detail"]
    assert isinstance(v6, dict)
    assert v6["neighbors"] == expected
    assert (
        _bgp({"neighbors": {}}, {"neighbors": [{"neighborIp": "1"}]})["neighbors"] == []
    )


def test_a_neighbours_referenced_filters_become_its_route_maps() -> None:
    edge_bgp: dict[str, Json] = {
        "filters": [
            _filter("r1", "edge", "37", {"match": {"type": "PREFIX", "id": "q1"}}),
            _filter("r2", "out", "42", _rule("PREFIX", "172.16.9.0/24")),
        ],
        "prefixLists": [{"id": "q1", "name": "edge-list", "value": ["10.40.0.0/16"]}],
        "neighbors": [
            {
                "neighborIp": "10.20.30.2",
                "inboundFilter": {"ids": ["r1", "r1", "absent"], "rules": []},
                "outboundFilter": {"ids": ["r2"], "rules": []},
            }
        ],
    }
    profile_bgp: dict[str, Json] = {
        "filters": [_filter("r1", "profile", "41")],
        "prefixLists": [
            {"id": "q1", "name": "profile-list", "value": ["172.16.8.0/24"]}
        ],
    }

    root = _composed(edge_bgp, profile_bgp)

    listed: dict[str, Json] = {
        "type": "PREFIX",
        "id": "q1",
        "name": "edge-list",
        "value": ["10.40.0.0/16"],
    }
    inbound: Json = {"match": listed}
    outbound = _rule("PREFIX", "172.16.9.0/24")
    bgp = root["bgp"]
    assert isinstance(bgp, dict)
    assert bgp["neighbors"] == [
        {
            "neighborIp": "10.20.30.2",
            "inboundFilter": {
                "rules": [inbound, inbound],
                "filterNames": ["edge", "edge"],
                "filterNamesHash": _hash("edge", "edge"),
            },
            "outboundFilter": {
                "rules": [outbound],
                "filterNames": ["out"],
                "filterNamesHash": _hash("out"),
            },
        }
    ]
    assert root["routeMaps"] == [
        {
            "filterNamesHash": _hash("edge", "edge"),
            "rules": [{**inbound, "index": 0}, {**inbound, "index": 1}],
            "rulesV2": [],
            "ignoreRules": False,
            "version": "37",
        },
        {
            "filterNamesHash": _hash("out"),
            "rules": [{**outbound, "index": 0}],
            "rulesV2": [],
            "ignoreRules": False,
            "version": "42",
        },
    ]
    assert root["routeMapsVersion"] == "42"


def test_a_neighbour_without_filter_references_keeps_its_own_rules() -> None:
    inline = _rule("PREFIX", "172.16.8.0/24")

    found = _neighbour(
        {
            "filters": [_filter("f", "f", "1", _rule("PREFIX", "10.40.0.0/16"))],
            "neighbors": [
                {"neighborIp": "10.20.30.1", "inboundFilter": {"rules": [inline]}},
                {"neighborIp": "10.20.30.3", "inboundFilter": {"ids": [], "rules": []}},
            ],
        },
    )
    empty = _neighbour(
        {
            "neighbors": [
                {"neighborIp": "10.20.30.3", "inboundFilter": {"ids": [], "rules": []}}
            ]
        }
    )

    assert found["inboundFilter"] == {"rules": [inline], "filterNames": []}
    assert empty["inboundFilter"] == {"rules": [], "ids": [], "filterNames": []}
    assert _composed({"neighbors": [{"neighborIp": "1"}]}, {})["routeMaps"] == []


def test_rules_of_the_newer_kinds_go_to_a_second_route_map_list() -> None:
    inline = _rule("PREFIX", "172.16.9.0/24")
    plain = _rule("PREFIX", "172.16.8.0/24")
    metric = _rule("METRIC", 10)
    excluded: dict[str, Json] = {
        "match": {"type": "PREFIX", "value": "10.40.0.0/16"},
        "action": {"type": "PERMIT", "values": [{"type": "AS_PATH_EXCLUDE"}]},
    }
    edge_bgp: dict[str, Json] = {
        "filters": [
            _filter("mixed", "mixed", "1", plain, metric, excluded),
            _filter("newer", "newer", "2", _rule("LOCAL_PREFERENCE", 5)),
        ],
        "neighbors": [
            {
                "neighborIp": "10.20.30.1",
                "inboundFilter": {"ids": ["mixed"], "rules": [inline]},
            }
        ],
        "v6Detail": {
            "neighbors": [
                {"neighborIp": "2001:db8::1", "inboundFilter": {"ids": ["newer"]}}
            ]
        },
    }

    root = _composed(edge_bgp, {})

    bgp = root["bgp"]
    assert isinstance(bgp, dict)
    neighbours = bgp["neighbors"]
    assert isinstance(neighbours, list)
    assert neighbours[0] == {
        "neighborIp": "10.20.30.1",
        "inboundFilter": {
            "rules": [inline, plain],
            "filterNames": ["mixed"],
            "filterNamesHash": _hash("mixed"),
        },
    }
    assert root["routeMaps"] == [
        {
            "filterNamesHash": _hash("mixed"),
            "rules": [{**plain, "index": 0}],
            "rulesV2": [{**metric, "index": 1}, {**excluded, "index": 2}],
            "ignoreRules": False,
            "version": "1",
        },
        {
            "filterNamesHash": _hash("newer"),
            "rules": [
                {
                    "match": {"type": "PREFIXV6", "value": "::/0", "exactMatch": False},
                    "action": PERMIT,
                }
            ],
            "rulesV2": [{**_rule("LOCAL_PREFERENCE", 5), "index": 0}],
            "ignoreRules": True,
            "version": "2",
        },
    ]


def test_an_ipv4_neighbour_with_only_newer_rules_gets_a_permit_all_route_map() -> None:
    root = _composed(
        {
            "filters": [_filter("f", "f", "1", _rule("AS_PATH", "_1_"))],
            "neighbors": [
                {"neighborIp": "10.20.30.1", "outboundFilter": {"ids": ["f"]}}
            ],
        },
        {},
    )

    maps = root["routeMaps"]
    assert isinstance(maps, list)
    assert maps[0] == {
        "filterNamesHash": _hash("f"),
        "rules": [
            {
                "match": {"type": "PREFIX", "value": "0.0.0.0/0", "exactMatch": False},
                "action": PERMIT,
            }
        ],
        "rulesV2": [{**_rule("AS_PATH", "_1_"), "index": 0}],
        "ignoreRules": True,
        "version": "1",
    }


def test_filters_sharing_names_make_one_route_map_from_the_first_use() -> None:
    first = _rule("PREFIX", "172.16.8.0/24")
    later = _rule("PREFIX", "10.40.0.0/16")

    root = _composed(
        {
            "filters": [
                _filter("k1", "shared", "51", first),
                _filter("k2", "shared", "63", later),
            ],
            "neighbors": [
                {
                    "neighborIp": "10.20.30.1",
                    "inboundFilter": {"ids": ["k1"], "rules": []},
                    "outboundFilter": {"ids": ["k2"], "rules": []},
                }
            ],
        },
        {},
        routeMaps=[{"old": 1}],
    )

    assert root["routeMaps"] == [
        {
            "filterNamesHash": _hash("shared"),
            "rules": [{**first, "index": 0}],
            "rulesV2": [],
            "ignoreRules": False,
            "version": "51",
        }
    ]
    assert root["routeMapsVersion"] == "51"


def test_large_community_numbers_are_written_as_two_halves() -> None:
    community: dict[str, Json] = {
        "match": {"type": "COMMUNITY", "value": "196609"},
        "action": {
            "type": "PERMIT",
            "values": [
                {"type": "COMMUNITY", "value": 262148},
                {"type": "COMMUNITY", "value": "100"},
                {"type": "METRIC", "value": 70000},
            ],
        },
    }

    found = _neighbour(
        {
            "neighbors": [
                {"neighborIp": "10.20.30.1", "inboundFilter": {"rules": [community]}}
            ]
        }
    )

    assert found["inboundFilter"] == {
        "rules": [
            {
                "match": {"type": "COMMUNITY", "value": "3:1"},
                "action": {
                    "type": "PERMIT",
                    "values": [
                        {"type": "COMMUNITY", "value": "4:4"},
                        {"type": "COMMUNITY", "value": "100"},
                        {"type": "METRIC", "value": 70000},
                    ],
                },
            }
        ],
        "filterNames": [],
    }


def test_a_neighbours_default_route_filters_follow_its_default_route_flag() -> None:
    rule = _rule("PREFIX", "172.16.8.0/24")
    filters: list[Json] = [_filter("f", "f", "1", rule), _filter("d", "d", "2", rule)]

    def neighbour(**held: Json) -> dict[str, Json]:
        item: dict[str, Json] = {
            "neighborIp": "10.20.30.1",
            "outboundFilter": {"ids": ["f"], "rules": []},
            **held,
        }
        return _neighbour({"filters": filters, "neighbors": [item]})

    own = neighbour(defaultRoute=True, defaultRouteFilterIds=["d"])
    same = neighbour(defaultRoute=True, defaultRouteFilterIds=["sameAsOutbound"])
    copied = neighbour(defaultRoute=True)
    off = neighbour(
        defaultRoute=False,
        defaultRouteFilterIds=["d"],
        defaultRouteFilterNamesHash="old",
    )

    assert own["defaultRouteFilterNamesHash"] == _hash("d")
    assert "defaultRouteFilterIds" not in own
    assert same["defaultRouteFilterNamesHash"] == _hash("f")
    assert copied["defaultRouteFilterNamesHash"] == _hash("f")
    assert "defaultRouteFilterIds" not in off
    assert "defaultRouteFilterNamesHash" not in off
    maps = _composed(
        {
            "filters": filters,
            "neighbors": [
                {
                    "neighborIp": "10.20.30.1",
                    "defaultRoute": True,
                    "defaultRouteFilterIds": ["d"],
                }
            ],
        },
        {},
    )["routeMaps"]
    assert isinstance(maps, list)
    assert [m["filterNamesHash"] for m in maps if isinstance(m, dict)] == [_hash("d")]


def test_a_global_default_route_takes_the_outbound_selector_when_enabled() -> None:
    on = _bgp(
        {"defaultRoute": {"enabled": True, "advertise": "ALWAYS"}},
        {"defaultRoute": {"enabled": False}},
    )
    off = _bgp(
        {
            "defaultRoute": {
                "enabled": False,
                "defaultRouteFilterIds": ["f"],
                "filter": {"ids": ["f"]},
            }
        },
        {},
    )

    assert on["defaultRoute"] == {
        "enabled": True,
        "advertise": "ALWAYS",
        "defaultRouteFilterNamesHash": "",
    }
    assert off["defaultRoute"] == {"enabled": False}


def test_route_maps_are_rebuilt_for_each_parent_ipv4_before_ipv6() -> None:
    rule = _rule("PREFIX", "172.16.8.0/24")
    edge = _edge(
        lan={"networks": [{"vlanId": 1, "segmentId": 1, "interfaces": ["GE1"]}]},
        routeMaps=[{"old": "base"}],
        bgp={
            "filters": [
                _filter("inet", "inet", "61", rule),
                _filter("inet6", "inet6", "62", rule),
            ],
            "v6Detail": {
                "neighbors": [
                    {"neighborIp": "2001:db8::1", "inboundFilter": {"ids": ["inet6"]}}
                ]
            },
            "neighbors": [
                {"neighborIp": "10.20.30.1", "inboundFilter": {"ids": ["inet"]}}
            ],
        },
        segments=[
            _segment(
                1,
                routeMaps=[{"old": "local"}],
                bgp={
                    "filters": [_filter("seg", "seg", "63", rule)],
                    "neighbors": [
                        {"neighborIp": "10.20.30.2", "inboundFilter": {"ids": ["seg"]}}
                    ],
                },
            )
        ],
    )
    profile = _edge(bgp={}, segments=[_segment(1, bgp={})])

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    root_maps = seen.value["routeMaps"]
    assert isinstance(root_maps, list)
    assert [m["filterNamesHash"] for m in root_maps if isinstance(m, dict)] == [
        _hash("inet"),
        _hash("inet6"),
    ]
    assert seen.value["routeMapsVersion"] == "62"
    assert seen.origin(Path((FieldStep("routeMapsVersion"),))) == "default"
    segments = seen.value["segments"]
    assert isinstance(segments, list)
    segment = segments[0]
    assert isinstance(segment, dict)
    assert segment["routeMaps"] == [
        {
            "filterNamesHash": _hash("seg"),
            "rules": [{**rule, "index": 0}],
            "rulesV2": [],
            "ignoreRules": False,
            "version": "63",
        }
    ]
    assert segment["routeMapsVersion"] == "63"
    assert (
        seen.origin(
            Path((FieldStep("segments"), AtStep(0), FieldStep("routeMapsVersion")))
        )
        == "default"
    )
