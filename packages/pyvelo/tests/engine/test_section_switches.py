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
from pyvelo.engine.schema import schema_of
from pyvelo.engine.validate import violations

from .document_support import PROFILE_QOS, QOS, layout, qos, stored

ROOT = schema_of(DeviceSettingsData)
SCOPE = Scope("profile", "deviceSettings")
CTX = Context(SCOPE)
GLOBAL: Json = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}


def _stored(ospf: Json) -> Json:
    return {"segments": [{"segment": GLOBAL, "ospf": ospf}]}


STORED = _stored({"enabled": False, "areas": [{"id": 1}]})


def _one(value: Json, key: str) -> dict[str, Json]:
    assert is_dict(value)
    found = value[key]
    assert is_list(found)
    item = found[0]
    assert is_dict(item)
    return item


def _ospf_of(value: Json) -> dict[str, Json]:
    found = _one(value, "segments")["ospf"]
    assert is_dict(found)
    return found


def _complete(segment: Json) -> Json:
    return {"_form": "complete", "segments": [segment]}


def _addressing(value: Json, interfaces: str, detail: str) -> dict[str, Json]:
    assert is_dict(value)
    models = value["models"]
    assert is_dict(models)
    found = _one(models["edge6X0"], interfaces)[detail]
    assert is_dict(found)
    addressing = found["addressing"]
    assert is_dict(addressing)
    return addressing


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


def test_an_export_drops_a_switched_off_section() -> None:
    exported = named(ROOT, STORED, SCOPE)
    assert "ospf" not in _one(exported, "segments")


def test_a_complete_document_keeps_a_switched_off_section_as_stored() -> None:
    document = _complete({"segment": {"segment_id": 0}})
    value = target(ROOT, document, STORED, ctx=CTX)
    assert _ospf_of(value)["areas"] == [{"id": 1}]


def test_a_complete_document_turning_a_section_on_defaults_what_it_leaves_out() -> None:
    document = _complete({"segment": {"segment_id": 0}, "ospf": {"enabled": True}})
    value = target(ROOT, document, STORED, ctx=CTX)
    assert _ospf_of(value)["enabled"] is True
    assert _ospf_of(value)["areas"] == []


def test_a_patch_turning_a_section_on_keeps_its_stored_values() -> None:
    document: Json = {
        "segments": [{"segment": {"segment_id": 0}, "ospf": {"enabled": True}}]
    }
    value = target(ROOT, document, STORED, ctx=CTX)
    assert _ospf_of(value)["areas"] == [{"id": 1}]


def test_a_switched_off_section_exported_reads_back_without_edits() -> None:
    exported = named(ROOT, STORED, SCOPE)
    reading = read_document(ROOT, exported, STORED, ctx=CTX)
    assert plan_edits(ROOT, STORED, reading, SCOPE) == ()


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
    assert _addressing(value, "routedInterfaces", "v6Detail").get("tag") is None


def test_a_field_condition_with_a_stale_value_is_exported() -> None:
    exported = named(ROOT, STALE_TAG, SCOPE)
    assert _addressing(exported, "routed_interfaces", "v6_detail")["tag"] == "t1"


def _interface_ospf(*, enabled: bool) -> Json:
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


def test_validate_skips_a_field_whose_condition_is_false_as_before() -> None:
    on = violations(ROOT, _interface_ospf(enabled=True), SCOPE, stored=ABSENT)
    assert [v.rule for v in on] == ["too_many_items"]
    assert violations(ROOT, _interface_ospf(enabled=False), SCOPE, stored=ABSENT) == ()


def test_a_complete_document_turning_a_section_off_keeps_its_stored_values() -> None:
    stored = _stored({"enabled": True, "areas": [{"id": 1}], "defaultRoutes": "ALWAYS"})
    document = _complete({"segment": {"segment_id": 0}, "ospf": {"enabled": False}})
    ospf = _ospf_of(target(ROOT, document, stored, ctx=CTX))
    assert ospf["enabled"] is False
    assert ospf["areas"] == [{"id": 1}]
    assert ospf["defaultRoutes"] == "ALWAYS"


def _off_area_named(*, enabled: bool) -> Json:
    interface: Json = {
        "name": "GE3",
        "segmentId": 0,
        "ospf": {"enabled": enabled, "area": [1]},
    }
    return {
        "segments": [
            {"segment": GLOBAL, "ospf": {"enabled": False, "areas": [{"id": 1}]}}
        ],
        "models": {"edge6X0": {"routedInterfaces": [interface]}},
    }


def test_validate_counts_the_areas_a_switched_off_section_provides() -> None:
    for enabled in (True, False):
        data = _off_area_named(enabled=enabled)
        assert violations(ROOT, data, SCOPE, stored=ABSENT) == ()


def test_validate_skips_a_switched_off_section_as_before() -> None:
    repeated: Json = {"enabled": False, "areas": [{"id": 1}, {"id": 1}]}
    assert violations(ROOT, _stored(repeated), SCOPE, stored=ABSENT) == ()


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


HUB_ID = "00000000-0000-4000-9000-000000000001"
SEGMENT_DOCUMENT: Json = _complete({"segment": {"segment_id": 0}})
ROUTED_DOCUMENT: Json = {
    "_form": "complete",
    "models": {"edge6X0": {"routed_interfaces": [{"name": "GE3"}]}},
}

FAMILIES: dict[str, tuple[Json, Json, tuple[str | int, ...], tuple[str | int, ...]]] = {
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
    ),
    "bgp": (
        _segment_family(
            "bgp",
            {
                "enabled": False,
                "ASN": "65000",
                "routerId": "10.0.0.1",
                "keepalive": "30",
            },
        ),
        SEGMENT_DOCUMENT,
        ("segments", 0, "bgp", "ASN"),
        ("segments", 0, "bgp", "asn"),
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
    ),
    "vpn hub": (
        _segment_family(
            "vpn",
            {
                "edgeToEdgeHub": {
                    "enabled": False,
                    "vpnHubs": [
                        {"name": "hub", "type": "edgeHub", "logicalId": HUB_ID}
                    ],
                }
            },
        ),
        SEGMENT_DOCUMENT,
        ("segments", 0, "vpn", "edgeToEdgeHub", "vpnHubs"),
        ("segments", 0, "vpn", "hub_edges", "vpn_hubs"),
    ),
    "edge to edge": (
        _segment_family(
            "vpn",
            {"edgeToEdge": False, "edgeToEdgeDetail": {"useCloudGateway": False}},
        ),
        SEGMENT_DOCUMENT,
        ("segments", 0, "vpn", "edgeToEdgeDetail", "useCloudGateway"),
        ("segments", 0, "vpn", "edge_to_edge_detail"),
    ),
    "lan ospf": (
        {
            "lan": {
                "networks": [
                    {
                        "name": "Corporate",
                        "vlanId": 1,
                        "segmentId": 0,
                        "ospf": {
                            "enabled": False,
                            "passiveInterface": False,
                            "area": 1,
                        },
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
    ),
    "interface ospf": (
        _routed_family({"enabled": False, "cost": 5, "area": [1]}),
        ROUTED_DOCUMENT,
        ("models", "edge6X0", "routedInterfaces", 0, "ospf", "cost"),
        ("models", "edge6X0", "routed_interfaces", 0, "ospf", "cost"),
    ),
}


@pytest.mark.parametrize("family", FAMILIES)
def test_an_export_drops_each_switched_off_section(family: str) -> None:
    data, _document, _stored_at, exported_at = FAMILIES[family]
    assert _at(named(ROOT, data, SCOPE), *exported_at) is ABSENT


@pytest.mark.parametrize("family", FAMILIES)
def test_a_complete_document_keeps_each_switched_off_section(family: str) -> None:
    data, document, stored_at, _exported_at = FAMILIES[family]
    value = target(ROOT, document, data, ctx=CTX)
    assert same_json(_at(value, *stored_at), _at(data, *stored_at))
    assert _at(value, *stored_at) is not ABSENT


@pytest.mark.parametrize("family", FAMILIES)
def test_each_switched_off_section_exported_reads_back_without_edits(
    family: str,
) -> None:
    data = FAMILIES[family][0]
    exported = named(ROOT, data, SCOPE)
    reading = read_document(ROOT, exported, data, ctx=CTX)
    assert plan_edits(ROOT, data, reading, SCOPE) == ()


def test_an_unstated_switch_stored_absent_reads_as_the_export_does() -> None:
    data = _stored({"areas": [{"id": 1}]})
    exported = named(ROOT, data, SCOPE)
    assert _at(exported, "segments", 0, "ospf", "areas") is ABSENT
    value = target(ROOT, SEGMENT_DOCUMENT, data, ctx=CTX)
    assert _ospf_of(value).get("areas") == [{"id": 1}]
    reading = read_document(ROOT, exported, data, ctx=CTX)
    assert plan_edits(ROOT, data, reading, SCOPE) == ()


def _rule(route_type: str, edge: str, center: str, cloud: str) -> Json:
    rule = layout(stored(PROFILE_QOS), edge, center, cloud)
    action = rule["action"]
    assert is_dict(action)
    action["routeType"] = route_type
    return qos(rule)


@pytest.mark.xfail(
    strict=True,
    reason="route actions are not switched sections: network service choices "
    "would write into the unused ones on reading",
)
def test_an_edge_to_edge_rule_exports_only_its_edge_to_edge_route_action() -> None:
    data = _rule("edge2Edge", "gateway", "backhaul", "direct")
    action = _at(named(QOS, data, PROFILE_QOS), "segments", 0, "rules", 0, "action")
    assert is_dict(action)
    assert "edge_to_edge_route_action" in action
    assert "edge_to_data_center_route_action" not in action
    assert "edge_to_cloud_route_action" not in action


@pytest.mark.parametrize(
    "shape",
    [
        ("edge2Edge", "gateway", "backhaul", "direct"),
        ("edge2Cloud", "gateway", "gateway", "backhaul"),
    ],
)
def test_a_rule_with_unused_route_actions_exported_reads_back_without_edits(
    shape: tuple[str, str, str, str],
) -> None:
    data = _rule(*shape)
    exported = named(QOS, data, PROFILE_QOS)
    reading = read_document(QOS, exported, data, ctx=Context(PROFILE_QOS))
    assert plan_edits(QOS, data, reading, PROFILE_QOS) == ()


SWITCHES: dict[str, tuple[str | int, ...]] = {
    "syslog": ("segments", 0, "syslog", "enabled"),
    "bgp": ("segments", 0, "bgp", "enabled"),
    "multicast": ("segments", 0, "multicast", "enabled"),
    "vpn hub": ("segments", 0, "vpn", "edgeToEdgeHub", "enabled"),
    "edge to edge": ("segments", 0, "vpn", "edgeToEdge"),
    "lan ospf": ("lan", "networks", 0, "ospf", "enabled"),
    "interface ospf": ("models", "edge6X0", "routedInterfaces", 0, "ospf", "enabled"),
}


def _switched(data: Json, switch: tuple[str | int, ...], *, on: bool) -> Json:
    value = copy_json(data)
    *steps, last = switch
    holder = _at(value, *steps)
    assert is_dict(holder)
    assert isinstance(last, str)
    holder[last] = on
    return value


def _with_global(data: Json, **held: Json) -> Json:
    assert is_dict(data)
    return {"segments": [{"segment": GLOBAL, **held}], **data}


INVALID: dict[str, Json] = {
    "syslog": _segment_family(
        "syslog",
        {
            "enabled": False,
            "collectors": [
                {"host": f"10.0.0.{n}", "port": 514, "protocol": "UDP"}
                for n in range(3)
            ],
        },
    ),
    "bgp": _segment_family(
        "bgp",
        {
            "enabled": False,
            "ASN": "65000",
            "neighbors": [{"neighborIp": "not-an-ip", "neighborAS": "65001"}],
        },
    ),
    "multicast": _segment_family(
        "multicast", {"enabled": False, "rp": {"type": "STATIC", "staticGroups": []}}
    ),
    "vpn hub": _segment_family(
        "vpn",
        {
            "enabled": True,
            "edgeToEdgeHub": {
                "enabled": False,
                "vpnHubs": [
                    {"name": "hub", "type": "edgeHub", "logicalId": HUB_ID},
                    {"name": "hub", "type": "edgeHub", "logicalId": HUB_ID},
                ],
            },
        },
    ),
    "edge to edge": _segment_family(
        "vpn", {"edgeToEdge": False, "edgeToEdgeDetail": {"isolationGroups": [1]}}
    ),
    "lan ospf": _with_global(
        {
            "lan": {
                "networks": [
                    {
                        "name": "Corporate",
                        "vlanId": 1,
                        "segmentId": 0,
                        "ospf": {"enabled": False, "area": 9},
                    }
                ]
            }
        }
    ),
    "interface ospf": _with_global(
        _routed_family({"enabled": False, "area": [1, 2]}),
        ospf={"enabled": True, "areas": [{"id": 1}]},
    ),
}

_HUB_CHECKS = pytest.mark.xfail(
    strict=True,
    reason="the VPN checks read the hub list whatever the hub switch says",
)


@pytest.mark.parametrize(
    "family",
    [pytest.param(f, marks=_HUB_CHECKS) if f == "vpn hub" else f for f in INVALID],
)
def test_validate_skips_invalid_data_in_each_switched_off_section(family: str) -> None:
    data = INVALID[family]
    on = _switched(data, SWITCHES[family], on=True)
    assert violations(ROOT, on, SCOPE, stored=ABSENT) != ()
    assert violations(ROOT, data, SCOPE, stored=ABSENT) == ()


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


def test_validate_counts_the_filters_a_switched_off_bgp_provides() -> None:
    provider: Json = {
        "config": {},
        "logicalId": "55555555-5555-4555-8555-555555555555",
        "sites": [EDGE_DIRECT_SITE],
    }
    bgp: Json = {
        "enabled": False,
        "filters": [{"id": FILTER_ID, "name": "F0", "rules": []}],
    }
    segment: Json = {
        "segment": GLOBAL,
        "bgp": bgp,
        "edgeDirect": {"enabled": True, "providers": [provider]},
    }
    data: Json = {"segments": [segment]}
    assert violations(ROOT, data, SCOPE, stored=ABSENT) == ()


@pytest.mark.parametrize("family", FAMILIES)
def test_an_export_keeps_each_switched_on_section(family: str) -> None:
    data, _document, stored_at, exported_at = FAMILIES[family]
    on = _switched(data, SWITCHES[family], on=True)
    exported = _at(named(ROOT, on, SCOPE), *exported_at)
    assert exported is not ABSENT
    assert _at(on, *stored_at) is not ABSENT


@pytest.mark.parametrize("switch", ["on", "off"])
def test_bgp_v6_detail_is_exported_only_while_bgp_is_on(switch: str) -> None:
    on = switch == "on"
    neighbour: Json = {"neighborIp": "2001:db8::1", "neighborAS": "65001"}
    bgp: Json = {"enabled": on, "ASN": "65000", "v6Detail": {"neighbors": [neighbour]}}
    exported = named(ROOT, _segment_family("bgp", bgp), SCOPE)
    v6_detail = _at(exported, "segments", 0, "bgp", "v6_detail")
    assert (v6_detail is not ABSENT) is on
