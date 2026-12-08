import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.document import Context, named, plan_edits, read_document, target
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    copy_json,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.places import Scope
from pyvelo.engine.repairs import Repair, repair_document, stored_repairs
from pyvelo.engine.schema import schema_of
from pyvelo.engine.validate import violations

ROOT = schema_of(DeviceSettingsData)
SCOPE = Scope("profile", "deviceSettings")
EDGE = Scope("edge", "deviceSettings")
CTX = Context(SCOPE)
GLOBAL: Json = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}
HUB_ID = "00000000-0000-4000-9000-000000000001"
HUB: Json = {"name": "hub", "type": "edgeHub", "logicalId": HUB_ID}


def _at(value: Json, *steps: str | int) -> Json | Absent:
    for step in steps:
        if isinstance(step, int):
            assert is_list(value)
            value = value[step]
        else:
            assert is_dict(value)
            found = value.get(step, ABSENT)
            if isinstance(found, Absent):
                return ABSENT
            value = found
    return value


def _segment_family(key: str, section: Json) -> Json:
    return {"segments": [{"segment": GLOBAL, key: section}]}


def _routed_family(ospf: Json) -> Json:
    interface: Json = {"name": "GE3", "segmentId": -1, "ospf": ospf}
    return {"models": {"edge6X0": {"routedInterfaces": [interface]}}}


def _complete(segment: Json) -> Json:
    return {"_form": "complete", "segments": [segment]}


def _patch(**section: Json) -> Json:
    return {"segments": [{"segment": {"segment_id": 0}, **section}]}


def _off_repairs(data: Json, scope: Scope = SCOPE) -> list[Repair]:
    return [r for r in stored_repairs(ROOT, data, scope) if r.kind == "switched_off"]


def _repaired(data: Json) -> Json:
    return target(ROOT, repair_document(ROOT, _off_repairs(data)), data, ctx=CTX)


def _switched(data: Json, switch: tuple[str | int, ...], *, on: bool) -> Json:
    value = copy_json(data)
    *steps, last = switch
    holder = _at(value, *steps)
    assert is_dict(holder)
    assert isinstance(last, str)
    holder[last] = on
    return value


SEGMENT_DOCUMENT: Json = _complete({"segment": {"segment_id": 0}})

SHUTDOWN: dict[
    str, tuple[Json, Json, tuple[str | int, ...], tuple[str | int, ...], Json]
] = {
    "syslog": (
        _segment_family(
            "syslog",
            {
                "enabled": False,
                "facilityCode": "local3",
                "collectors": [{"host": "10.0.0.1", "port": 514, "protocol": "UDP"}],
            },
        ),
        SEGMENT_DOCUMENT,
        ("segments", 0, "syslog", "collectors"),
        ("segments", 0, "syslog", "collectors"),
        _patch(syslog={"enabled": False}),
    ),
    "bgp": (
        _segment_family(
            "bgp",
            {"enabled": False, "ASN": "65000", "routerId": "10.0.0.1"},
        ),
        SEGMENT_DOCUMENT,
        ("segments", 0, "bgp", "ASN"),
        ("segments", 0, "bgp", "asn"),
        _patch(bgp={"enabled": False}),
    ),
    "bgp v6": (
        _segment_family(
            "bgp",
            {
                "enabled": False,
                "ASN": "65000",
                "v6Detail": {
                    "neighbors": [{"neighborIp": "2001:db8::1", "neighborAS": "65001"}]
                },
            },
        ),
        SEGMENT_DOCUMENT,
        ("segments", 0, "bgp", "v6Detail", "neighbors"),
        ("segments", 0, "bgp", "v6_detail", "neighbors"),
        _patch(bgp={"enabled": False}),
    ),
    "multicast": (
        _segment_family(
            "multicast",
            {
                "enabled": False,
                "pimKeepAliveTimerSeconds": 300,
                "rp": {
                    "type": "STATIC",
                    "staticGroups": [
                        {"rpAddress": "10.0.0.9", "multicastGroups": ["224.0.0.0/4"]}
                    ],
                },
            },
        ),
        SEGMENT_DOCUMENT,
        ("segments", 0, "multicast", "pimKeepAliveTimerSeconds"),
        ("segments", 0, "multicast", "pim_keep_alive_timer_seconds"),
        _patch(multicast={"enabled": False}),
    ),
    "segment ospf": (
        _segment_family(
            "ospf", {"enabled": False, "areas": [{"id": 1}], "defaultRoutes": "ALWAYS"}
        ),
        SEGMENT_DOCUMENT,
        ("segments", 0, "ospf", "areas"),
        ("segments", 0, "ospf", "areas"),
        _patch(ospf={"enabled": False}),
    ),
    "lan ospf": (
        {
            "lan": {
                "networks": [
                    {
                        "name": "Corporate",
                        "vlanId": 1,
                        "segmentId": 0,
                        "ospf": {"enabled": False, "passiveInterface": False},
                    }
                ]
            }
        },
        {
            "_form": "complete",
            "lan": {"networks": [{"name": "Corporate", "vlan_id": 1}]},
        },
        ("lan", "networks", 0, "ospf", "passiveInterface"),
        ("lan", "networks", 0, "ospf", "passive_interface"),
        {
            "lan": {
                "networks": [
                    {"name": "Corporate", "vlan_id": 1, "ospf": {"enabled": False}}
                ]
            }
        },
    ),
    "interface ospf": (
        _routed_family({"enabled": False, "cost": 5}),
        {
            "_form": "complete",
            "models": {"edge6X0": {"routed_interfaces": [{"name": "GE3"}]}},
        },
        ("models", "edge6X0", "routedInterfaces", 0, "ospf", "cost"),
        ("models", "edge6X0", "routed_interfaces", 0, "ospf", "cost"),
        {
            "models": {
                "edge6X0": {
                    "routed_interfaces": [{"name": "GE3", "ospf": {"enabled": False}}]
                }
            }
        },
    ),
    "edge to edge detail": (
        _segment_family(
            "vpn", {"edgeToEdge": False, "edgeToEdgeDetail": {"useCloudGateway": False}}
        ),
        SEGMENT_DOCUMENT,
        ("segments", 0, "vpn", "edgeToEdgeDetail", "useCloudGateway"),
        ("segments", 0, "vpn", "edge_to_edge_detail", "use_cloud_gateway"),
        _patch(vpn={"edge_to_edge": False}),
    ),
}


@pytest.mark.parametrize("family", SHUTDOWN)
def test_an_export_states_the_config_under_each_shut_down_switch(family: str) -> None:
    data, _document, _stored_at, exported_at, _patched = SHUTDOWN[family]
    assert _at(named(ROOT, data, SCOPE), *exported_at) is not ABSENT


@pytest.mark.parametrize("family", SHUTDOWN)
def test_a_shut_down_section_exported_reads_back_without_edits(family: str) -> None:
    data = SHUTDOWN[family][0]
    reading = read_document(ROOT, named(ROOT, data, SCOPE), data, ctx=CTX)
    assert plan_edits(ROOT, data, reading, SCOPE) == ()


@pytest.mark.parametrize("family", SHUTDOWN)
def test_a_complete_document_leaving_out_shut_down_config_reads_its_baseline(
    family: str,
) -> None:
    data, document, stored_at, _exported_at, _patched = SHUTDOWN[family]
    value = target(ROOT, document, data, ctx=CTX)
    assert not same_json(_at(value, *stored_at), _at(data, *stored_at))


@pytest.mark.parametrize("family", SHUTDOWN)
def test_a_patch_stating_a_shutdown_switch_off_keeps_the_config_under_it(
    family: str,
) -> None:
    data, _document, stored_at, _exported_at, patched = SHUTDOWN[family]
    value = target(ROOT, patched, data, ctx=CTX)
    assert same_json(_at(value, *stored_at), _at(data, *stored_at))


@pytest.mark.parametrize("family", SHUTDOWN)
def test_a_shut_down_section_needs_no_repair(family: str) -> None:
    assert _off_repairs(SHUTDOWN[family][0]) == []


def test_a_patch_turning_ospf_off_and_on_again_keeps_its_areas() -> None:
    data = _segment_family("ospf", {"enabled": True, "areas": [{"id": 1}]})
    off = target(ROOT, _patch(ospf={"enabled": False}), data, ctx=CTX)
    on = target(ROOT, _patch(ospf={"enabled": True}), off, ctx=CTX)
    assert _at(on, "segments", 0, "ospf", "areas") == [{"id": 1}]


INVALID_WHILE_OFF: dict[str, tuple[Json, tuple[str | int, ...]]] = {
    "syslog": (
        _segment_family(
            "syslog",
            {
                "enabled": False,
                "collectors": [
                    {"host": f"10.0.0.{n}", "port": 514, "protocol": "UDP"}
                    for n in range(3)
                ],
            },
        ),
        ("segments", 0, "syslog", "enabled"),
    ),
    "bgp": (
        _segment_family(
            "bgp",
            {
                "enabled": False,
                "ASN": "65000",
                "neighbors": [{"neighborIp": "not-an-ip", "neighborAS": "65001"}],
            },
        ),
        ("segments", 0, "bgp", "enabled"),
    ),
    "bgp v6": (
        _segment_family(
            "bgp",
            {
                "enabled": False,
                "ASN": "65000",
                "v6Detail": {
                    "neighbors": [{"neighborIp": "not-an-ip", "neighborAS": "65001"}]
                },
            },
        ),
        ("segments", 0, "bgp", "enabled"),
    ),
    "edge to edge detail": (
        _segment_family(
            "vpn", {"edgeToEdge": False, "edgeToEdgeDetail": {"isolationGroups": [1]}}
        ),
        ("segments", 0, "vpn", "edgeToEdge"),
    ),
}


@pytest.mark.parametrize("family", INVALID_WHILE_OFF)
def test_validate_checks_the_config_under_each_shut_down_switch(family: str) -> None:
    data, switch = INVALID_WHILE_OFF[family]
    off = {v.rule for v in violations(ROOT, data, SCOPE, stored=ABSENT)}
    on_data = _switched(data, switch, on=True)
    on = {v.rule for v in violations(ROOT, on_data, SCOPE, stored=ABSENT)}
    assert off
    assert off == on


def _interface_area(*, segment_ospf: bool, interface_ospf: bool) -> Json:
    interface: Json = {
        "name": "GE3",
        "segmentId": 0,
        "ospf": {"enabled": interface_ospf, "area": [1]},
    }
    ospf: Json = {"enabled": segment_ospf, "areas": [{"id": 1}]}
    return {
        "segments": [{"segment": GLOBAL, "ospf": ospf}],
        "models": {"edge6X0": {"routedInterfaces": [interface]}},
    }


def test_a_shut_down_segment_ospf_still_provides_its_areas() -> None:
    data = _interface_area(segment_ospf=False, interface_ospf=True)
    assert violations(ROOT, data, SCOPE, stored=ABSENT) == ()


def _two_areas(*, enabled: bool) -> Json:
    interface: Json = {
        "name": "GE3",
        "segmentId": 0,
        "ospf": {"enabled": enabled, "area": [1, 2]},
    }
    ospf: Json = {"enabled": True, "areas": [{"id": 1}, {"id": 2}]}
    return {
        "segments": [{"segment": GLOBAL, "ospf": ospf}],
        "models": {"edge6X0": {"routedInterfaces": [interface]}},
    }


def test_validate_skips_an_ospf_area_whose_condition_is_false_as_before() -> None:
    on = violations(ROOT, _two_areas(enabled=True), SCOPE, stored=ABSENT)
    assert [v.rule for v in on] == ["too_many_items"]
    assert violations(ROOT, _two_areas(enabled=False), SCOPE, stored=ABSENT) == ()


STALE_TAG: Json = {
    "models": {
        "edge6X0": {
            "routedInterfaces": [
                {
                    "name": "GE3",
                    "segmentId": -1,
                    "v6Detail": {"addressing": {"type": "STATIC", "tag": "t1"}},
                }
            ]
        }
    }
}


def _addressing(value: Json, interfaces: str) -> dict[str, Json]:
    found = _at(value, "models", "edge6X0", interfaces, 0)
    assert is_dict(found)
    detail = found.get("v6Detail", found.get("v6_detail"))
    addressing = _at(detail if detail is not None else {}, "addressing")
    assert is_dict(addressing)
    return addressing


def test_a_field_condition_left_out_reads_its_fallback() -> None:
    document: Json = {
        "_form": "complete",
        "models": {
            "edge6X0": {
                "routed_interfaces": [
                    {"name": "GE3", "v6_detail": {"addressing": {"type": "STATIC"}}}
                ]
            }
        },
    }
    value = target(ROOT, document, STALE_TAG, ctx=CTX)
    assert _addressing(value, "routedInterfaces").get("tag") is None


def test_a_field_condition_with_a_stale_value_is_exported() -> None:
    exported = named(ROOT, STALE_TAG, SCOPE)
    assert _addressing(exported, "routed_interfaces")["tag"] == "t1"


HUB_LISTS: dict[
    str, tuple[Json, tuple[str | int, ...], tuple[str | int, ...], Json]
] = {
    "vpn hub": (
        _segment_family(
            "vpn",
            {"enabled": True, "edgeToEdgeHub": {"enabled": False, "vpnHubs": [HUB]}},
        ),
        ("segments", 0, "vpn", "edgeToEdgeHub", "vpnHubs"),
        ("segments", 0, "vpn", "hub_edges", "vpn_hubs"),
        _patch(vpn={"hub_edges": {"enabled": False}}),
    ),
    "edge to edge hub": (
        _segment_family(
            "vpn",
            {
                "enabled": True,
                "edgeToEdge": False,
                "edgeToEdgeDetail": {"useCloudGateway": False, "vpnHubs": [HUB]},
            },
        ),
        ("segments", 0, "vpn", "edgeToEdgeDetail", "vpnHubs"),
        ("segments", 0, "vpn", "edge_to_edge_detail", "vpn_hubs"),
        _patch(vpn={"edge_to_edge": False}),
    ),
}


@pytest.mark.parametrize("family", HUB_LISTS)
def test_an_export_states_stale_hubs_under_an_off_flag_until_repaired(
    family: str,
) -> None:
    data, _stored_at, exported_at, _patched = HUB_LISTS[family]
    assert _at(named(ROOT, data, SCOPE), *exported_at) is not ABSENT
    assert _at(named(ROOT, _repaired(data), SCOPE), *exported_at) is ABSENT


@pytest.mark.parametrize("family", HUB_LISTS)
def test_stale_hubs_exported_read_back_without_edits(family: str) -> None:
    data = HUB_LISTS[family][0]
    reading = read_document(ROOT, named(ROOT, data, SCOPE), data, ctx=CTX)
    assert plan_edits(ROOT, data, reading, SCOPE) == ()


@pytest.mark.parametrize("family", HUB_LISTS)
def test_a_complete_document_leaving_out_hubs_under_an_off_flag_clears_them(
    family: str,
) -> None:
    data, stored_at, _exported_at, _patched = HUB_LISTS[family]
    value = target(ROOT, SEGMENT_DOCUMENT, data, ctx=CTX)
    assert _at(value, *stored_at) == []
    assert _off_repairs(value) == []


@pytest.mark.parametrize("family", HUB_LISTS)
def test_a_patch_stating_the_flag_off_clears_the_hub_list(family: str) -> None:
    data, stored_at, _exported_at, patched = HUB_LISTS[family]
    assert _at(target(ROOT, patched, data, ctx=CTX), *stored_at) == []


@pytest.mark.parametrize("family", HUB_LISTS)
def test_a_patch_leaving_the_flag_unstated_keeps_stale_hubs(family: str) -> None:
    data, stored_at, _exported_at, _patched = HUB_LISTS[family]
    value = target(ROOT, _patch(syslog={"enabled": False}), data, ctx=CTX)
    assert _at(value, *stored_at) == [HUB]


@pytest.mark.parametrize("family", HUB_LISTS)
def test_the_hub_list_repair_clears_only_the_hub_list(family: str) -> None:
    data, stored_at, _exported_at, _patched = HUB_LISTS[family]
    (repair,) = _off_repairs(data)
    cleared = f'segments["Global Segment"].vpn.{_name(family)}'
    assert repair.reason == {"cleared": [cleared]}
    expected = copy_json(data)
    *steps, last = stored_at
    holder = _at(expected, *steps)
    assert is_dict(holder)
    assert isinstance(last, str)
    holder[last] = []
    assert same_json(_repaired(data), expected)


def _name(family: str) -> str:
    return {
        "vpn hub": "hub_edges.vpn_hubs",
        "edge to edge hub": "edge_to_edge_detail.vpn_hubs",
    }[family]


@pytest.mark.parametrize("family", HUB_LISTS)
def test_the_hub_checks_flag_stale_hubs_until_repaired(family: str) -> None:
    data = HUB_LISTS[family][0]
    assert violations(ROOT, data, SCOPE, stored=ABSENT) != ()
    assert violations(ROOT, _repaired(data), SCOPE, stored=ABSENT) == ()


def test_turning_edge_to_edge_off_keeps_the_rest_of_its_detail() -> None:
    data = HUB_LISTS["edge to edge hub"][0]
    value = target(ROOT, _patch(vpn={"edge_to_edge": False}), data, ctx=CTX)
    detail = _at(value, "segments", 0, "vpn", "edgeToEdgeDetail")
    assert is_dict(detail)
    assert detail["useCloudGateway"] is False
    assert detail["vpnHubs"] == []


TYPICAL_HUBS: dict[str, Json] = {
    "vpn hub": _segment_family(
        "vpn", {"edgeToEdgeHub": {"enabled": False, "vpnHubs": []}}
    ),
    "edge to edge hub": _segment_family(
        "vpn",
        {"edgeToEdge": False, "edgeToEdgeDetail": {"dynamic": {"enabled": True}}},
    ),
}


@pytest.mark.parametrize("family", TYPICAL_HUBS)
def test_a_typical_off_hub_list_needs_no_repair(family: str) -> None:
    assert _off_repairs(TYPICAL_HUBS[family]) == []


@pytest.mark.parametrize("family", HUB_LISTS)
def test_hubs_under_an_on_flag_are_kept_and_exported(family: str) -> None:
    data, stored_at, exported_at, _patched = HUB_LISTS[family]
    switch = (*stored_at[:-1], "enabled")
    if family == "edge to edge hub":
        switch = ("segments", 0, "vpn", "edgeToEdge")
    on = _switched(data, switch, on=True)
    assert _off_repairs(on) == []
    assert _at(named(ROOT, on, SCOPE), *exported_at) is not ABSENT
    assert _at(target(ROOT, SEGMENT_DOCUMENT, on, ctx=CTX), *stored_at) == []


FILTER_ID = "00000000-0000-4000-9000-0000000000f0"
EDGE_DIRECT_SITE: Json = {
    "logicalId": "11111111-1111-4111-8111-111111111111",
    "data": {
        "linkInternalLogicalId": "22222222-2222-4222-8222-222222222222",
        "interfaceLogicalName": "GE3",
        "innerCidrIp": "192.0.2.0",
        "innerCidrPrefix": 30,
        "primaryTunnel": {
            "bgpNeighbor": [
                {"neighborIp": "192.0.2.2", "inboundFilter": {"ids": [FILTER_ID]}}
            ]
        },
    },
}
EDGE_DIRECT_PROVIDER: dict[str, Json] = {
    "config": {},
    "logicalId": "55555555-5555-4555-8555-555555555555",
    "sites": [EDGE_DIRECT_SITE],
}
OFF_BGP: Json = {
    "enabled": False,
    "ASN": "65000",
    "filters": [{"id": FILTER_ID, "name": "F0", "rules": []}],
}


def _edge_direct(**held: Json) -> Json:
    edge_direct: Json = {
        "enabled": True,
        "override": True,
        "providers": [EDGE_DIRECT_PROVIDER],
    }
    return {"segments": [{"segment": GLOBAL, "edgeDirect": edge_direct, **held}]}


def test_bgp_filters_stay_known_while_bgp_is_off_for_edge_direct_neighbours() -> None:
    data = _edge_direct(bgp=OFF_BGP)
    assert violations(ROOT, data, SCOPE, stored=ABSENT) == ()
    assert violations(ROOT, data, EDGE, stored=ABSENT) == ()
