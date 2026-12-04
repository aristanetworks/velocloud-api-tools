from typing import TYPE_CHECKING, Any, Final, cast

import pytest
from pyvelo.client.models.configuration import (
    DeviceSettingsData,
    FirewallData,
    QosData,
)
from pyvelo.core.layers import Edge, Profile
from pyvelo.engine.change import three_way
from pyvelo.engine.check import check
from pyvelo.engine.configuration import judge_save
from pyvelo.engine.derive import client_refs, plan_rows
from pyvelo.engine.diff import Add, EditError, apply, apply_checked, diff, place_at
from pyvelo.engine.document import (
    Context,
    DocumentError,
    compose,
    conflicts,
    document,
    nest,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.draft import UnitKey, edit_one
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, copy_json
from pyvelo.engine.pairing import key_of, selector_of
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path, render
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of
from pyvelo.engine.stated import stated
from pyvelo.engine.text import key_text
from pyvelo.engine.views import items

from tests.sequence_agreement import (  # pyright: ignore[reportImplicitRelativeImport]
    blank_new_ids,
    lasting_ids,
)

from .document_support import (
    EDGE_QOS,
    FIREWALL,
    PROFILE_FW,
    PROFILE_QOS,
    QOS,
    built_rule,
    css_config,
    qos,
)
from .test_compose import c8c_outside, c8d_outside
from .test_document_laws import _absent_defaults  # pyright: ignore[reportPrivateUsage]
from .test_draft_layers import c6_holds, reads_back
from .test_ds_rules import _ds, _lan, _network, _port, _seg  # pyright: ignore[reportPrivateUsage]
from .test_names import LOOKUP
from .test_target_lists import rule
from .test_three_way import _three_way, _unheld_and_unnamed  # pyright: ignore[reportPrivateUsage]

if TYPE_CHECKING:
    from .strategies import ThreeWayCase

_RULE: Json = {
    "type": "source",
    "insideCidrIp": "",
    "insideCidrPrefix": 0,
    "insideNetmask": "",
    "outsideCidrIp": "",
    "outsideCidrPrefix": 0,
    "outsideNetmask": "",
}

START: Json = {
    "ha": {
        "vmacoverride": False,
        "nodes": [
            {"instanceId": 1, "__extra_0": {"": None}, "__extra_1": [None, None, None]}
        ],
    },
    "lan": {"visibility": {"mode": "IP", "__extra_0": 0, "__extra_1": False}},
    "radioSettings": {"country": "", "__extra_0": None},
    "segments": [
        {"edgeDirect": {"__extra_0": None}, "segment": {"name": ""}},
        {
            "handOffGateways": {
                "autoSelect": False,
                "gateways": [{"logicalId": ""}],
                "__extra_0": None,
                "__extra_1": "",
            },
            "segment": {"name": "a"},
            "vpn": {"enabled": False},
            "nat": {"rules": [_RULE, _RULE]},
            "css": {"sites": [{"data": {}}, {"data": {}}, {"data": {}}]},
        },
    ],
}

_NIL = "-".join("0" * size for size in (8, 4, 4, 4, 12))

_ADDRESSING: Json = {
    "internalRouterIp": "",
    "internalRouterMask": "",
    "internalZenIp": "",
    "internalZenMask": "",
}

_SITE: Json = {
    "data": {
        "linkInternalLogicalId": _NIL,
        "primaryAddressing": _ADDRESSING,
        "secondaryAddressing": _ADDRESSING,
    }
}

FIRST: Json = {"segments": {"a": {"css": {"sites": [_SITE, _SITE]}}}}

SECOND: Json = {
    "segments": {
        "a": {"css": {"sites": [{"data": {"ikeIdType": "FQDN"}}, {"data": {}}]}}
    }
}


DS = schema_of(DeviceSettingsData)


def _later_level_holds(scope: Scope, stored: Json, first: Json, second: Json) -> None:
    ctx = Context(scope)
    found = target(DS, compose(DS, first, second), stored, ctx=ctx)
    assert diff(DS, found, target(DS, second, found, ctx=ctx), scope) == ()


def test_composing_two_edge_device_settings_documents_reads() -> None:
    _later_level_holds(Scope("edge", "deviceSettings"), START, FIRST, SECOND)


SECOND_IN_THE_SECOND_SITE: Json = {
    "segments": {
        "a": {"css": {"sites": [{"data": {}}, {"data": {"pskType": "alpha"}}]}}
    }
}


def test_composing_two_profile_documents_keeps_a_key_on_a_later_item() -> None:
    stored: Json = {"segments": [{"segment": {"name": "a"}, "css": {"sites": []}}]}
    scope = Scope("profile", "deviceSettings")
    _later_level_holds(scope, stored, FIRST, SECOND_IN_THE_SECOND_SITE)


_GATEWAYS = [f"00000000-0000-0000-0000-00000000000{n}" for n in (3, 2, 1, 0)]


def _moved(gateway: str) -> Json:
    after: Json = {"_position": {"after": _GATEWAYS[1]}}
    return {"segments": {"a": {"handOffGateways": {"gatewayList": {gateway: after}}}}}


def test_two_moves_that_put_a_gateway_list_back_as_stored_plan_nothing() -> None:
    scope = Scope("edge", "deviceSettings")
    listed: list[Json] = [{"logicalId": g} for g in _GATEWAYS]
    gateways: Json = {"gatewayList": listed, "override": False}
    stored_: Json = {
        "segments": [{"segment": {"name": "a"}, "handOffGateways": gateways}]
    }
    composed = compose(DS, _moved(_GATEWAYS[3]), _moved(_GATEWAYS[2]))
    found = target(DS, composed, stored_, ctx=Context(scope))
    assert diff(DS, stored_, found, scope) == ()


FIRST_RULE: Json = {"name": "", "match": {}, "action": {"type": "port_forwarding"}}
LEFT: Json = {
    "firewall_enabled": True,
    "inbound": {
        "__fresh_0": {"_op": "delete"},
        "__fresh_1": {"match": {}, "action": {"type": "port_forwarding"}},
    },
}
RIGHT: Json = {
    "inbound": {
        "a": {"name": "a", "match": {"dip": "a"}, "action": {"type": "port_forwarding"}}
    }
}


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "side by side: with a stored rule whose name is empty, the two orders of two "
        "documents that do not conflict put an added rule in different places"
    ),
)
def test_two_documents_beside_a_rule_with_an_empty_name_commute() -> None:
    root, scope = schema_of(FirewallData), Scope("edge", "firewall")
    stored: Json = {"inbound": [FIRST_RULE]}
    ctx = Context(scope)
    one = target(root, compose(root, LEFT, RIGHT), stored, ctx=ctx)
    other = target(root, compose(root, RIGHT, LEFT), stored, ctx=ctx)
    assert (
        diff(
            root,
            blank_new_ids(root, stored, one),
            blank_new_ids(root, stored, other),
            scope,
        )
        == ()
    )


def test_an_earlier_list_value_of_ha_nodes_holds_outside_a_later_one() -> None:
    ctx = Context(Scope("edge", "deviceSettings"))
    stored: Json = {
        "ha": {
            "enabled": False,
            "nodes": [
                {"serialNumber": "", "instanceId": 1},
                {"serialNumber": "x", "instanceId": 2},
            ],
        }
    }
    p: Json = {
        "ha": {
            "nodes": [
                {"instanceId": 1, "serialNumber": None},
                {"instanceId": 2, "serialNumber": ""},
            ]
        }
    }
    q: Json = {
        "ha": {
            "enabled": True,
            "nodes": [
                {"serial_number": "", "instance_id": 1},
                {"instance_id": 2},
            ],
        }
    }
    t = target(DS, compose(DS, p, q), stored, ctx=ctx)
    earlier = read_document(DS, p, t, ctx=ctx)
    assert c8c_outside(DS, ctx.scope, (p, q), (t, earlier.value)) == []


_NEIGHBOR_ID = "00000000-0000-0000-0000-000000000001"


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a composer fault: the composer pairs the first document's statement on a "
        "neighbor against the second document's list value by address, while the "
        "reading pairs by ID, so a rename by the list value drops the first "
        "document's edit"
    ),
)
def test_an_edit_beside_a_list_value_that_renames_its_item_by_id_is_kept() -> None:
    ctx = Context(Scope("edge", "deviceSettings"))
    neighbor: Json = {
        "neighborIp": "10.0.0.1",
        "neighborAS": "65000",
        "id": _NEIGHBOR_ID,
    }
    stored: Json = {
        "segments": [
            {"segment": {"segmentId": 0, "name": "g"}, "bgp": {"neighbors": [neighbor]}}
        ]
    }
    p: Json = {
        "segments": {"g": {"bgp": {"neighbors": {"10.0.0.1": {"neighborAS": "65001"}}}}}
    }
    renamed: Json = {"neighborIp": "10.0.0.9", "id": _NEIGHBOR_ID}
    q: Json = {"segments": {"g": {"bgp": {"neighbors": [renamed]}}}}
    in_turn = target(DS, q, target(DS, p, stored, ctx=ctx), ctx=ctx)
    assert target(DS, compose(DS, p, q), stored, ctx=ctx) == in_turn


_HUB = "00000000-0000-0000-0000-000000000000"


@pytest.mark.xfail(
    strict=True,
    raises=DocumentError,
    reason=(
        "a composer fault: an item operation of the second document is folded into "
        "an item the first document's list value builds, where reading refuses any "
        "operation but an add as a directive, though each document reads"
    ),
)
@pytest.mark.parametrize(
    "hubs",
    [
        {"vpn_hubs": {"Gone": {"_op": "delete"}}},
        {
            "vpnHubs": {
                _HUB: {
                    "name": "",
                    "type": "edgeHub",
                    "logicalId": _HUB,
                    "_position": "first",
                }
            }
        },
    ],
    ids=["delete", "placed"],
)
def test_an_item_operation_inside_a_built_item_composes(hubs: Json) -> None:
    stored: Json = {"segments": [{"segment": {"name": "a"}}]}
    first: Json = {"segments": [{"segment": {"name": "a"}}, {"segment": {"name": "1"}}]}
    second: Json = {"segments": {'"1"': {"vpn": {"edgeToEdgeHub": hubs}}}}
    _later_level_holds(Scope("profile", "deviceSettings"), stored, first, second)


_PORT: dict[str, Json] = {"match": {}, "action": {"type": "port_forwarding"}}


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "side by side: two documents that each add one named rule to the same "
        "ordered list, neither saying where, report no conflict and the two orders "
        "of the composition put the rules in different places"
    ),
)
def test_two_added_rules_with_no_position_conflict_or_commute() -> None:
    root, scope = schema_of(FirewallData), Scope("edge", "firewall")
    stored: Json = {"inbound": [{"name": "Web", **_PORT}]}
    p: Json = {"inbound": {"A": _PORT}}
    q: Json = {"inbound": {"B": _PORT}}
    if conflicts(root, p, q):
        return
    ctx = Context(scope)
    one = target(root, compose(root, p, q), stored, ctx=ctx)
    other = target(root, compose(root, q, p), stored, ctx=ctx)
    assert diff(root, one, other, scope) == ()


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a reading fault, atypical: with two networks whose names are empty, a "
        "delete of '1' names one of them by its VLAN ID on the first read and the "
        "network named '1' by its label on the second, with no note that the "
        "document is not idempotent"
    ),
)
def test_a_delete_by_key_then_by_label_reads_twice_alike() -> None:
    scope = Scope("profile", "deviceSettings")
    held: Json = {
        "lan": {
            "networks": [
                {"name": "", "vlanId": 1},
                {"name": "", "vlanId": -1},
                {"name": "1", "vlanId": 0},
            ]
        }
    }
    doc: Json = {"lan": {"networks": {"1": {"_op": "delete"}}}}
    ctx = Context(scope)
    once = target(DS, doc, held, ctx=ctx)
    assert diff(DS, once, target(DS, doc, once, ctx=ctx), scope) == ()


@pytest.mark.xfail(
    strict=True,
    raises=DocumentError,
    reason=(
        "a variant fault, atypical: an IPsec cloud security config that holds no "
        "key of the generic kind alone is read as the Zscaler kind, so the document "
        "of an edit that states a generic-only IKE key is refused as unknown"
    ),
)
def test_a_generic_ike_key_added_to_an_ipsec_config_reads_back() -> None:
    scope = Scope("edge", "deviceSettings")
    s = css_config({"tunnelingProtocol": "IPSEC", "IKEPROP": {}})
    t = css_config({"tunnelingProtocol": "IPSEC", "IKEPROP": {"DHGroup": 2}})
    doc = document(DS, diff(DS, s, t, scope), s, scope)
    assert diff(DS, t, target(DS, doc, s, ctx=Context(scope)), scope) == ()


@pytest.mark.xfail(
    strict=True,
    raises=DocumentError,
    reason=(
        "a variant fault, atypical: a cloud security config an edit builds with a "
        "generic-only IKE key and no tunneling protocol is read as the Zscaler kind, "
        "so its document is refused as unknown; the laws excuse this refusal"
    ),
)
def test_a_built_css_config_with_a_generic_ike_key_reads_back() -> None:
    scope = Scope("profile", "deviceSettings")
    s = _ds(_seg(0, css={"override": False}))
    config = {"encryptionAlgorithm": "none", "IKEPROP": {"DHGroup": 2}}
    t = _ds(_seg(0, css={"override": False, "config": config}))
    doc = document(DS, diff(DS, s, t, scope), s, scope)
    assert diff(DS, t, target(DS, doc, s, ctx=Context(scope)), scope) == ()


_PF: Json = {"type": "port_forwarding"}


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a composer fault, atypical: a rename of a stored rule to a name, a delete "
        "of that name and a re-add of it read with the rule's ID kept in one "
        "bracketing and not in the other"
    ),
)
def test_a_rename_then_delete_then_add_keeps_ids_alike_in_both_bracketings() -> None:
    root, ctx = schema_of(FirewallData), Context(Scope("profile", "firewall"))
    stored: Json = {
        "inboundV6": [
            {"name": "b", "match": {}, "action": _PF, "ruleLogicalId": ""},
            {"name": "a1", "match": {}, "action": _PF},
        ]
    }
    p: Json = {"inboundV6": {"b": {"name": "a"}}}
    q: Json = {"inboundV6": {"a": {"_op": "delete"}}}
    added: Json = {"name": "a", "match": {}, "action": _PF, "_position": "first"}
    r: Json = {"inboundV6": {"a1": {"_op": "delete"}, "a": added}}
    left = target(root, compose(root, compose(root, p, q), r), stored, ctx=ctx)
    right = target(root, compose(root, p, compose(root, q, r)), stored, ctx=ctx)
    assert lasting_ids(root, stored, blank_new_ids(root, stored, left)) == lasting_ids(
        root, stored, blank_new_ids(root, stored, right)
    )


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a checked apply fault, atypical: an add of a second copy of a value a "
        "by-value list already holds once is read as already done, so the checked "
        "apply keeps one copy where the plain apply makes two"
    ),
)
def test_a_checked_add_of_a_held_value_adds_a_second_copy() -> None:
    root = schema_of(FirewallData)
    scope = Scope("edge", "firewall")
    held: Json = {"services": {"ssh": {"allowSelectedIp": ["70", "", ""]}}}
    at = Path((FieldStep("services"), FieldStep("ssh"), FieldStep("allowSelectedIp")))
    edits = (Add(at, "70", ItemStep("70")),)
    checked, clashes = apply_checked(root, edits, held, scope)
    assert clashes == ()
    assert diff(root, apply(root, edits, held, scope), checked, scope) == ()


def test_dropping_an_enabled_netflow_with_its_collectors_reads() -> None:
    root = schema_of(DeviceSettingsData)
    ctx = Context(Scope("edge", "deviceSettings"))
    segment: Json = {"segment": {"name": "a"}}
    collector: Json = {"logical_id": "00000000-0000-0000-0000-000000000001"}
    netflow: Json = {
        "enabled": True,
        "collectors": [{**collector, "name": "c", "type_": ""}],
    }
    before: Json = {"segments": [{**segment, "netflow": netflow}]}
    now = target(root, before, {"segments": [segment]}, ctx=ctx)
    at = Path((FieldStep("segments"), AtStep(0), FieldStep("netflow")))
    refused = None
    try:
        _ = three_way(root, before, {"segments": [segment]}, now, ctx=ctx)
    except DocumentError as error:
        refused = (error.rule, error.path)
    assert refused != ("invalid", at)


@pytest.mark.xfail(
    strict=True,
    raises=EditError,
    reason="a checked apply of a field under an object the VCO stored as a list "
    "raises instead of reporting a clash",
)
def test_a_field_under_an_object_the_vco_stored_as_a_list_clashes() -> None:
    root = schema_of(DeviceSettingsData)
    ctx = Context(Scope("edge", "deviceSettings"))
    service: Json = {"service": "00000000-0000-0000-0000-000000000000"}
    ref: Json = {"ref": "deviceSettings:segment:netflowFilters"}
    before: Json = {"segments": {'"1"': {"dns": {"primaryProvider": service}}}}
    after: Json = {
        "segments": {'"1"': {"dns": {"primaryProvider": {**service, **ref}}}}
    }
    dns: Json = {
        "primaryProvider": [],
        "backupProvider": {},
        "privateProviders": {},
        "override": True,
    }
    now: Json = {"segments": [{"segment": {"name": "1"}, "dns": dns}]}
    three_way(root, before, after, now, ctx=ctx)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="deferred to the device-settings phase: a filter with a new-item id "
    "nested under a replaced segment gets a fresh id on every read",
)
def test_a_new_id_item_nested_under_a_replaced_item_keeps_its_id_when_read_again() -> (
    None
):
    root = schema_of(DeviceSettingsData)
    scope = Scope("edge", "deviceSettings")
    ctx = Context(scope)
    segment: Json = {"segmentId": 0, "name": "Global Segment", "segmentLogicalId": "x"}
    s: Json = {"segments": [{"segment": segment, "bgp": {"enabled": True}}]}
    bgp: Json = {"enabled": True, "filters": {"f1": {}}}
    d: Json = {"segments": {"Global Segment": {"_op": "replace", "bgp": bgp}}}
    first = read_document(root, d, s, ctx=ctx)
    t = apply(root, plan_edits(root, s, first, scope), s, scope)
    assert plan_edits(root, t, read_document(root, d, t, ctx=ctx), scope) == ()


@pytest.mark.xfail(
    strict=True,
    raises=EditError,
    reason="a list of plain values with repeats: a move pairs a repeated value "
    "with itself",
)
def test_a_list_of_plain_values_with_repeats_applies_three_way() -> None:
    root, ctx = schema_of(FirewallData), Context(Scope("edge", "firewall"))
    before: Json = {"services": {"snmp": {"allowSelectedIpV6": ["1", "", "b", "a"]}}}
    after: Json = {
        "services": {"snmp": {"allowSelectedIpV6": ["1", "1", "b", "", "b"]}}
    }
    now = target(root, before, {}, ctx=ctx)
    cast("Any", now)["services"]["snmp"]["allowSelectedIpV6"] = ["", "b", "a"]
    _ = three_way(root, before, after, now, ctx=ctx)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="a rule moved to one address family that keeps an address of the "
    "other, which the VCO refuses: the reading drops the address the document "
    "does not state",
)
def test_a_rule_moved_to_ipv4_keeping_an_ipv6_address_reads_back() -> None:
    s = qos(rule("a", match={"sipV6": ""}))
    t = copy_json(s)
    cast("Any", t)["segments"][0]["rules"][0]["match"]["ipVersion"] = "IPv4"
    doc = document(QOS, diff(QOS, s, t, EDGE_QOS), s, EDGE_QOS)
    assert diff(QOS, t, target(QOS, doc, s, ctx=Context(EDGE_QOS)), EDGE_QOS) == ()


def _refused(stored: Json, ends: Json) -> set[tuple[str, str]]:
    found = judge_save("edge", {"deviceSettings": stored}, {"deviceSettings": ends})
    return {(render(f.path, DS, "wire"), f.rule) for f in refusals(found)}


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a network with IPv6 disabled set to prefix delegation without a tag is "
        "refused, though the VCO checks the tag only while IPv6 is on"
    ),
)
def test_prefix_delegation_without_a_tag_on_a_network_with_ipv6_off_is_valid() -> None:
    stored = _ds(lan={"networks": [_network(1, disableV6=True)]})
    ends = copy_json(stored)
    ends["lan"]["networks"][0]["v6Detail"] = {"addressing": {"type": "DHCP_PD"}}
    refused = _refused(stored, ends)
    assert (
        "lan.networks[1].v6Detail.addressing.tagLogicalId",
        "active_field_missing",
    ) not in refused


def test_a_disabled_wireless_interface_with_no_vlan_is_valid() -> None:
    stored = _lan(
        [_network(1, "WLAN1")], [_port("WLAN1", 1, ssid="s", securityMode="Open")]
    )
    ends = copy_json(stored)
    ends["lan"]["interfaces"].append(
        _port("WLAN2", ssid="t", securityMode="Open", disabled=True)
    )
    assert _refused(stored, ends) == set()


def test_an_enabled_wireless_interface_with_no_vlan_is_refused() -> None:
    stored = _lan(
        [_network(1, "WLAN1")], [_port("WLAN1", 1, ssid="s", securityMode="Open")]
    )
    ends = copy_json(stored)
    ends["lan"]["interfaces"].append(_port("WLAN2", ssid="t", securityMode="Open"))
    assert ("lan.interfaces[WLAN2].vlanIds", "too_few_items") in _refused(stored, ends)


def test_removing_a_network_an_enabled_interface_lists_is_refused() -> None:
    stored = _lan([_network(1, "GE1"), _network(2)], [_port("GE1", 1, 2)])
    ends = copy_json(stored)
    del ends["lan"]["networks"][1]
    refused = _refused(stored, ends)
    assert ("lan.interfaces[GE1].vlanIds[2]", "reference_unknown") in refused


def test_a_disabled_trunk_port_untagged_outside_its_vlans_is_valid() -> None:
    stored = _lan([_network(1, "GE1"), _network(2)], [_port("GE1", 1)])
    ends = copy_json(stored)
    trunk = {"portMode": "trunk", "untaggedVlan": 2, "disabled": True}
    ends["lan"]["interfaces"].append(_port("GE2", 1, **trunk))
    assert _refused(stored, ends) == set()
    trunk["disabled"] = False
    ends["lan"]["interfaces"][-1] = _port("GE2", 1, **trunk)
    assert ("lan.interfaces[GE2].untaggedVlan", "relation_broken") in _refused(
        stored, ends
    )


def test_removing_a_network_a_disabled_interface_lists_is_valid() -> None:
    stored = _lan(
        [_network(1, "GE1"), _network(2)], [_port("GE1", 1, 2, disabled=True)]
    )
    ends = copy_json(stored)
    del ends["lan"]["networks"][1]
    assert _refused(stored, ends) == set()


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a stored service whose ref names another kind of row: the rows planned "
        "carry that ref, which the client does not read for device settings; the "
        "VCO stores each service under its own kind"
    ),
)
def test_a_service_ref_naming_another_kind_plans_rows_the_client_reads() -> None:
    root = schema_of(DeviceSettingsData)
    service = "77777777-7777-4777-8777-777777777777"
    authentication = {
        "ref": "deviceSettings:segment:netflowFilters",
        "service": service,
    }
    read = _ds(_seg(0, authentication=authentication))
    payload = _ds(_seg(0))
    planned = plan_rows(root, read, payload, {}, lambda _name, _row: None)
    assert client_refs(root) >= {k.ref for k in planned.added | planned.removed}


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a profile document stating an edge-local object (a subinterface's DHCP "
        "server): the reading fills it with the edge's defaults, which the "
        "document never stated"
    ),
)
def test_a_profile_edge_local_object_sends_only_what_is_stated() -> None:
    sub = {"subinterfaceId": 1, "segmentId": -1, "subinterfaceType": "SECONDARY_IP"}
    routed = {"name": "SFP2", "segmentId": -1, "subinterfaces": [sub]}
    stored = _ds(
        _seg(0),
        models={"edge6X0": {"lan": {"interfaces": []}, "routedInterfaces": [routed]}},
    )
    held = {**sub, "dhcpServer": {"baseDhcpAddr": 5}}
    routes = cast("Json", {"routedInterfaces": {"SFP2": {"subinterfaces": [held]}}})
    after: Json = {"models": {"edge6X0": routes}}
    ctx = Context(Scope("profile", "deviceSettings"), names=LOOKUP)
    case: ThreeWayCase = (schema_of(DeviceSettingsData), ctx, {}, after, stored, False)
    left, _ = _unheld_and_unnamed(case, _three_way(case).payload)
    assert left == []


@pytest.mark.xfail(
    strict=True,
    raises=DocumentError,
    reason=(
        "a CSS sites list holding a Zscaler GRE site beside a site with empty "
        "data: the site's IPsec defaults are offered for the GRE site, and "
        "pinning one is refused; the VCO never stores such a list"
    ),
)
def test_each_absent_default_of_a_css_site_can_be_pinned() -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("profile", "deviceSettings")
    addressing = dict.fromkeys(
        ("internalRouterIp", "internalRouterMask", "internalZenIp", "internalZenMask"),
        "",
    )
    gre = {
        "linkInternalLogicalId": "00000000-0000-0000-0000-000000000000",
        "primaryAddressing": addressing,
        "secondaryAddressing": addressing,
    }
    sites = [{"data": gre}, {"data": {}}]
    stored = _ds(_seg(0, css={"sites": sites}))
    for path, held in _absent_defaults(root, stored, scope):
        _ = read_document(root, nest(path, {"_pin": held}), stored, ctx=Context(scope))


_SUB: Final = {"subinterfaceId": 1, "segmentId": -1, "subinterfaceType": "SECONDARY_IP"}
_V6: Final = {"v6Detail": {"addressing": {"type": "STATIC"}}}


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a profile document giving a routed interface or a subinterface its "
        "IPv6 details: the reading builds them with the edge-local DHCP server "
        "and its edge defaults, which the document never stated; the law draws "
        "leave new IPv6 details off profiles until edge-local fields leave "
        "the profile"
    ),
)
@pytest.mark.parametrize(
    ("held", "stated_v6"),
    [
        ({}, _V6),
        ({"subinterfaces": [_SUB]}, {"subinterfaces": [{**_SUB, **_V6}]}),
    ],
    ids=["routed interface", "subinterface"],
)
def test_a_profile_document_adding_ipv6_details_sends_only_what_it_states(
    held: Json, stated_v6: Json
) -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("profile", "deviceSettings")
    routed = cast(
        "Json", {"name": "GE4", "segmentId": -1, **cast("dict[str, Json]", held)}
    )
    stored = _ds(
        _seg(0),
        models={"edge6X0": {"lan": {"interfaces": []}, "routedInterfaces": [routed]}},
    )
    v6 = {"GE4": stated_v6}
    doc = cast("Json", {"models": {"edge6X0": {"routedInterfaces": v6}}})
    reading = read_document(root, doc, stored, ctx=Context(scope))
    edits = plan_edits(root, stored, reading, scope)
    assert stated(root, doc, stored, scope).unheld(edits) == []


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a document giving a BGP neighbour, named by its id, a new neighbour "
        "address and another changed field: the change of that field is sent "
        "under the new address, and what the document states does not hold it; "
        "the law draws leave this shape out until it is fixed"
    ),
)
def test_a_renamed_bgp_neighbour_sends_only_what_the_document_states() -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    neighbour_id = "00000000-0000-0000-0000-000000005e3d"
    held = {"neighborIp": "10.0.0.1", "id": neighbour_id}
    stored = cast("Json", {"segments": [{**_seg(0), "bgp": {"neighbors": [held]}}]})
    renamed = {"neighbor_ip": "10.0.0.2", "id_": neighbour_id, "max_hop": "5"}
    segment = {"segment": {"name": "S0"}, "bgp": {"neighbors": [renamed]}}
    doc = cast("Json", {"segments": [segment]})
    reading = read_document(root, doc, stored, ctx=Context(scope))
    edits = plan_edits(root, stored, reading, scope)
    assert stated(root, doc, stored, scope).unheld(edits) == []


def test_a_reordered_filter_without_an_action_is_refused() -> None:
    advertise: Json = {"cidrIp": "10.0.0.0", "cidrPrefix": "24", "action": "ADVERTISE"}
    bare: Json = {"cidrIp": "10.0.1.0", "cidrPrefix": "24"}
    learn: Json = {"cidrIp": "10.0.2.0", "cidrPrefix": "24", "action": "LEARN"}

    def doc(filters: list[Json]) -> Json:
        learning: Json = {"inboundRouteLearning": {"filters": filters}}
        return {
            "models": {
                "edge500": {"routedInterfaces": {"INTERNET1": {"ospf": learning}}}
            }
        }

    ospf = {
        "enabled": True,
        "area": [0],
        "inboundRouteLearning": {"defaultAction": "LEARN"},
    }
    routed = {"name": "INTERNET1", "segmentId": -1, "ospf": ospf}
    stored = cast(
        "Json",
        {"segments": [_seg(0)], "models": {"edge500": {"routedInterfaces": [routed]}}},
    )
    scope = Scope("profile", "deviceSettings")
    p = doc([advertise, bare, learn])
    with pytest.raises(DocumentError) as raised:
        _ = read_document(DS, p, stored, ctx=Context(scope))
    assert raised.value.rule == "item_incomplete"
    assert raised.value.data == {"field": "action"}


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a reading fault, atypical: a profile document giving a segment that "
        "holds no BGP section its BGP settings builds that section with the "
        "edge-only isEdge and override flags, which the document never stated; "
        "a profile always holds its BGP section, so the VCO does not store this "
        "shape; the document laws leave out profile readings that build an "
        "object holding edge-only fields"
    ),
)
def test_a_profile_segment_given_bgp_sends_only_what_is_stated() -> None:
    scope = Scope("profile", "deviceSettings")
    stored = cast("Json", {"segments": [_seg(0), _seg(1)]})
    segment = {"segment": {"name": "S1"}, "bgp": {"enabled": False}}
    doc = cast("Json", {"segments": [segment]})
    reading = read_document(DS, doc, stored, ctx=Context(scope))
    edits = plan_edits(DS, stored, reading, scope)
    assert stated(DS, doc, stored, scope).unheld(edits) == []


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a selector fault, atypical: a Zscaler sub-location whose name another "
        "sub-location's internal ID spells is selected by its own internal ID, not "
        "by its name; the law leaves this shape out"
    ),
)
def test_a_name_another_items_id_spells_still_selects_its_item() -> None:
    scope = Scope("edge", "deviceSettings")
    items: list[Json] = [
        {"internalId": "", "name": "a"},
        {"internalId": "a", "name": "b"},
    ]
    value: Json = {"zscaler": {"config": {"subLocations": items}}}
    at = Path((FieldStep("zscaler"), FieldStep("config"), FieldStep("subLocations")))
    place = place_at(DS, value, at, scope)
    assert place is not None
    key = key_of(place, items[0], scope)
    assert key is not None
    assert selector_of(place, items, 0, scope) == key_text(key)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a check fault, atypical: a rule whose VCO-issued ID is changed plans a "
        "remove and an add of one name; with the remove left out of what is "
        "stored, the check reports the add lost and the remove held"
    ),
)
def test_a_rule_given_another_id_has_its_dropped_remove_reported_lost() -> None:
    held = qos(built_rule({"name": "Web", "match": {"appid": 5}, "ruleLogicalId": "x"}))
    wanted = qos(
        built_rule({"name": "Web", "match": {"appid": 6}, "ruleLogicalId": "y"})
    )
    edits = diff(QOS, held, wanted, PROFILE_QOS)
    sent = apply(QOS, edits, held, PROFILE_QOS)
    stored = apply(QOS, edits[1:], held, PROFILE_QOS)
    assert check(QOS, edits, sent, stored, PROFILE_QOS).lost == edits[:1]


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a reading fault, atypical: a document giving a stored CSS section with no "
        "provider its provider builds that object with its default ref, which the "
        "document never stated; the document laws leave this shape out"
    ),
)
def test_a_css_provider_built_by_a_document_sends_only_what_is_stated() -> None:
    scope = Scope("profile", "deviceSettings")
    stored = _ds(_seg(0), _seg(1, css={"enabled": False}))
    provider: Json = {"logicalId": "00000000-0000-0000-0000-000000003707"}
    doc: Json = {"segments": {"S1": {"css": {"provider": provider}}}}
    reading = read_document(DS, doc, stored, ctx=Context(scope))
    edits = plan_edits(DS, stored, reading, scope)
    assert stated(DS, doc, stored, scope).unheld(edits) == []


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a reading fault: a document adding an edge's IPv6 static route that states "
        "its netmask plans an add that what the document states does not hold; the "
        "same route added as IPv4 holds"
    ),
)
def test_an_ipv6_static_route_added_with_its_netmask_sends_only_what_is_stated() -> (
    None
):
    scope = Scope("edge", "deviceSettings")
    global_segment: Json = {
        "segment": {"name": "Global Segment"},
        "routes": {"staticV6": []},
    }
    stored: Json = {"segments": [global_segment]}
    route: Json = {"netmask": "ffff:ffff:ffff:ffff::"}
    key = '"2001:db8:2::","64","2001:db8::1",GE3'
    doc: Json = {
        "segments": {'"Global Segment"': {"routes": {"staticV6": {key: route}}}}
    }
    reading = read_document(DS, doc, stored, ctx=Context(scope, names=LOOKUP))
    edits = plan_edits(DS, stored, reading, scope)
    assert stated(DS, doc, stored, scope).unheld(edits) == []


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a reading fault, atypical: a document giving a profile segment that holds "
        "no VPN section its VPN settings and edge hubs builds that section and its "
        "edge hub object each with its default ref, which the document never "
        "states; a profile always holds its VPN section; the document laws leave "
        "this shape out"
    ),
)
def test_a_vpn_section_with_hubs_built_by_a_document_sends_only_what_is_stated() -> (
    None
):
    scope = Scope("profile", "deviceSettings")
    stored = _ds(_seg(0))
    vpn: Json = {"enabled": True, "edgeToEdgeHub": {"vpnHubs": []}}
    doc: Json = {"segments": {"S0": {"vpn": vpn}}}
    reading = read_document(DS, doc, stored, ctx=Context(scope))
    edits = plan_edits(DS, stored, reading, scope)
    assert stated(DS, doc, stored, scope).unheld(edits) == []


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a reading fault, atypical: a later document giving a profile segment that "
        "holds no VPN section its VPN settings builds that section with its default "
        "ref, which neither document states; a profile always holds its VPN "
        "section; the composition laws leave this shape out"
    ),
)
def test_a_vpn_section_built_by_a_later_document_changes_only_what_is_stated() -> None:
    scope = Scope("profile", "deviceSettings")
    ctx = Context(scope)
    stored = _ds(_seg(0), _seg(1))
    p: Json = {"segments": {"S1": {"ospf": {"defaultPrefixes": False}}}}
    detail: Json = {"edgeToEdgeDetail": {"encryptionProtocol": "AES_128_GCM"}}
    q: Json = {"segments": {"S1": {"vpn": detail}}}
    t = target(DS, compose(DS, p, q), stored, ctx=ctx)
    between = target(DS, p, stored, ctx=ctx)
    assert c8d_outside(DS, scope, (p, q), (stored, between, t)) == []


def _dual_rule(inside: str) -> dict[str, Json]:
    return {
        "srcInsideCidrIp": inside,
        "srcInsideCidrPrefix": 24,
        "srcOutsideCidrIp": "10.9.0.0",
        "srcOutsideCidrPrefix": 24,
        "destInsideCidrIp": "",
        "destInsideCidrPrefix": -1,
        "destOutsideCidrIp": "",
        "destOutsideCidrPrefix": -1,
    }


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a positional diff fault, atypical: after a document that stated the NAT "
        "dual rules (an ordered positional list) and the VCO appended one, a "
        "document leaving them out sends the VCO's rule alone, which is right, but "
        "the edits it sends write that rule over the first, remove the second and "
        "move one, and nothing stated holds the move; the law leaves this shape out"
    ),
)
def test_dual_rules_a_document_leaves_out_send_no_move_it_does_not_hold() -> None:
    descriptor: Json = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}

    def settings(*inside: str) -> Json:
        rules = cast("Json", [_dual_rule(ip) for ip in inside])
        return {"segments": [{"segment": descriptor, "nat": {"dualRules": rules}}]}

    before = settings("10.0.0.0", "10.1.0.0")
    stored = settings("10.0.0.0", "10.1.0.0", "10.2.0.0")
    ctx = Context(Scope("profile", "deviceSettings"), names=LOOKUP)
    case: ThreeWayCase = (DS, ctx, before, {}, stored, True)
    change = _three_way(case)
    assert change.clashes == ()
    left, _ = _unheld_and_unnamed(case, change.payload)
    assert left == []


@pytest.mark.xfail(
    strict=True,
    raises=DocumentError,
    reason="a stored key the model does not know: a pin of the stored object "
    "carries it into the draft's document, where reading refuses it",
)
def test_a_pinned_qos_object_holding_an_unknown_key_reads_back() -> None:
    raw: Json = {
        "serviceRateLimit": {"inputType": "percent"},
        "qoe": {"video": {"latency": {"yellow": 0, "red": 0}, "__extra_0": None}},
    }
    profile: Json = {"serviceRateLimit": {"inputType": "percent"}, "qoe": {}}
    with edit_one(QosData[Edge], raw, layer="edge", profile=profile) as (qos, d):
        _ = qos.qoe.localize()  # pyright: ignore[reportAttributeAccessIssue] (a draft node typed as the model's Owned)
    reads_back(d, UnitKey("QOS", "edge"), QosData[Edge], raw, profile)


@pytest.mark.xfail(
    strict=True,
    raises=DocumentError,
    reason="a stored key the model does not know: a pin of the stored object "
    "carries it into the draft's document, where reading refuses it",
)
def test_a_pinned_firewall_object_holding_an_unknown_key_reads_back() -> None:
    raw: Json = {"services": {"localUi": {"enabled": False, "__extra_0": None}}}
    profile: Json = {"services": {}}
    with edit_one(FirewallData[Edge], raw, layer="edge", profile=profile) as (fw, d):
        _ = fw.services.localize()  # pyright: ignore[reportAttributeAccessIssue] (a draft node typed as the model's Owned)
    reads_back(d, UnitKey("firewall", "edge"), FirewallData[Edge], raw, profile)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="same configuration, another form: after an object is removed and the "
    "writer states it exactly, a later removal inside it reads as absent where the "
    "draft holds the default it reads as at its own place",
)
def test_a_removal_inside_an_object_removed_before_reads_back_in_its_form() -> None:
    routed: Json = {"name": "GE3", "addressing": {"type": "PPPOE", "username": "u"}}
    raw: Json = {
        "segments": [_seg(0)],
        "models": {"edge500": {"routedInterfaces": [routed]}},
    }
    with edit_one(DeviceSettingsData, raw, layer="profile") as (ds, d):
        ge3 = items(ds.models["edge500"].routed_interfaces)["GE3"]
        del ge3.addressing
        ge3.addressing.type_ = "PPPOE"
        del ge3.addressing.type_
    reads_back(d, UnitKey("deviceSettings", "profile"), DeviceSettingsData, raw, None)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="a rule moved to one address family that keeps an address of the "
    "other, set in a draft: the draft drops the address as the reading does, and "
    "its document states that removal as the default, which the reading keeps",
)
def test_a_drafted_rule_moved_to_ipv4_keeping_an_ipv6_address_reads_back() -> None:
    raw = qos(rule("a", match={"sipV6": "2001:db8::1"}))
    with edit_one(QosData[Edge], raw, layer="edge", profile={}) as (q, d):
        items(q.segment("Global Segment").rules)["a"].match.ip_version = "IPv4"
    reads_back(d, UnitKey("QOS", "edge"), QosData[Edge], raw, {})


@pytest.mark.xfail(
    strict=True,
    raises=DocumentError,
    reason="two stored segments holding one segment ID, which the VCO does not "
    "store: after another segment's ID changes in a draft, the reading of its "
    "document refuses the repeated ID",
)
def test_a_segment_id_changed_beside_two_segments_holding_one_id_reads_back() -> None:
    allow: Json = {"allow_or_deny": "allow"}
    raw: Json = {
        "segments": [
            {"segment": {"segmentId": 2, "name": "b"}},
            {
                "segment": {"segmentId": 0, "name": "1"},
                "outbound": [{"name": "a", "match": {}, "action": allow}],
            },
            {
                "segment": {"name": "a", "segmentId": 2},
                "outbound": [{"name": "a", "match": {}, "action": allow}],
            },
        ]
    }
    with edit_one(FirewallData[Profile], raw, layer="profile") as (fw, d):
        items(fw.segments)["1"].segment.segment_id = 1
    root = schema_of(FirewallData[Profile])
    c6_holds(d, UnitKey("firewall", "profile"), root, raw, None)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="a pin inside a segment whose segment ID a draft changes: the writer "
    "states the segment list whole and leaves the pin out of it, so the reading "
    "holds no pin",
)
def test_a_pin_in_a_segment_whose_id_changes_reads_back_as_a_pin() -> None:
    zero: Json = {"high": {"value": 0}, "normal": {"value": 0}, "low": {"value": 0}}
    cos: Json = {"transactional": zero, "realtime": copy_json(zero)}
    raw: Json = {
        "segments": [{"segment": {"name": "1", "segmentId": 0}, "cosMapping": cos}],
        "serviceRateLimit": {"inputType": "percent"},
        "qoe": {},
    }
    profile: Json = {"serviceRateLimit": {"inputType": "percent"}, "qoe": {}}
    with edit_one(QosData[Edge], raw, layer="edge", profile=profile) as (q, d):
        segment = items(q.segments)["1"]
        segment.cos_mapping.localize()  # pyright: ignore[reportAttributeAccessIssue] (a draft node typed as the model's Owned)
        segment.segment.segment_id = 1
    c6_holds(d, UnitKey("QOS", "edge"), schema_of(QosData[Edge]), raw, profile)


_NETWORK_FLAG_REASON = (
    "a flag fault: the legacy flag rule turns flags on for profile documents and "
    "reads an added item differently from the same item read again, so a profile "
    "document that replaces a LAN network by a list value turns its override flag "
    "on when read again; the VCO never reads this flag on a profile, and flags set "
    "only by edge documents replace the rule; the law that a document read "
    "twice plans nothing leaves this shape out"
)


def _replaced_network_read_again(network: Json) -> None:
    scope = Scope("profile", "deviceSettings")
    segment: Json = {
        "segment": {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}
    }
    stored: Json = {
        "lan": {"networks": [{"name": "", "vlanId": 412, "segmentId": 0}]},
        "segments": [segment],
    }
    doc: Json = {"lan": {"_exact": {"networks": [network]}}}
    first = read_document(DS, doc, stored, ctx=Context(scope))
    t = apply(DS, plan_edits(DS, stored, first, scope), stored, scope)
    again = read_document(DS, doc, t, ctx=Context(scope))
    assert plan_edits(DS, t, again, scope) == ()


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=_NETWORK_FLAG_REASON)
def test_a_profile_network_replaced_by_a_list_value_reads_twice_alike() -> None:
    _replaced_network_read_again({"name": "", "vlanId": 97, "segmentId": 0})


@pytest.mark.xfail(strict=True, raises=DocumentError, reason=_NETWORK_FLAG_REASON)
def test_a_profile_network_replaced_with_its_flag_off_reads_twice_alike() -> None:
    network: Json = {"name": "", "vlanId": 97, "segmentId": 0, "override": False}
    _replaced_network_read_again(network)


_EDGE_NETWORK_FLAG_REASON = (
    "a flag fault: the legacy flag rule turns a flag on when the same item is "
    "read again, so an edge document that replaces the LAN networks by a list "
    "value turns the new network's override flag on when read again, or refuses "
    "a stated DHCP override that is off; flags set by a declared layer encoding "
    "replace the rule; the law that a document read twice plans nothing leaves "
    "this shape out"
)


def _edge_network_read_again(network: Json, profile: Json | None = None) -> None:
    scope = Scope("edge", "deviceSettings")
    ctx = Context(scope) if profile is None else Context(scope, profile=profile)
    stored: Json = {"lan": {"networks": []}, "segments": []}
    doc: Json = {"lan": {"_exact": {"networks": [network]}}}
    first = read_document(DS, doc, stored, ctx=ctx)
    t = apply(DS, plan_edits(DS, stored, first, scope), stored, scope)
    again = read_document(DS, doc, t, ctx=ctx)
    assert plan_edits(DS, t, again, scope) == ()


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=_EDGE_NETWORK_FLAG_REASON)
def test_an_edge_network_added_by_a_list_value_reads_twice_alike() -> None:
    _edge_network_read_again({"name": "", "vlanId": 0})


@pytest.mark.xfail(strict=True, raises=DocumentError, reason=_EDGE_NETWORK_FLAG_REASON)
def test_an_edge_network_with_its_dhcp_override_off_reads_twice_alike() -> None:
    dhcp: Json = {"leaseTimeSeconds": 22, "override": False}
    network: Json = {"name": "", "vlanId": 0, "dhcp": dhcp}
    _edge_network_read_again(network, {"lan": {"networks": []}})


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a three-way fault, atypical: an ICMP responder the before renames by its "
        "ID, and the VCO has renamed since, is kept when the after leaves out the "
        "list the before stated; the three-way law leaves this shape out"
    ),
)
def test_a_responder_renamed_since_the_before_is_removed_when_left_out() -> None:
    logical_id = "00000000-0000-0000-0000-0000000001d9"
    responders: Json = [{"name": "0", "logicalId": logical_id}]
    before: Json = {"segments": {"a": {"routes": {"icmpResponders": responders}}}}
    held: Json = [{"name": "a", "logicalId": logical_id}]
    now: Json = {
        "segments": [{"segment": {"name": "a"}, "routes": {"icmpResponders": held}}]
    }
    ctx = Context(Scope("edge", "deviceSettings"), names=LOOKUP)
    change = _three_way((DS, ctx, before, {}, now, True))
    assert change.clashes == ()
    segment = cast("Any", change.payload)["segments"][0]
    kept = segment.get("routes", {}).get("icmpResponders", [])
    assert [r for r in kept if r.get("logicalId") == logical_id] == []


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a check fault, atypical: items added, moved or removed in a list with no "
        "item identity cannot be told apart, so the check reports every such edit "
        "in that list lost when any one is"
    ),
)
def test_one_dropped_add_in_a_list_with_no_item_identity_is_the_only_loss() -> None:
    root, scope = DS, Scope("edge", "deviceSettings")
    inside: Json = {"type": "source", "insideCidrIp": "10.0.0.0"}
    outside: Json = {"type": "dest", "outsideCidrIp": "11.0.0.0"}
    held: Json = _ds(_seg(0, nat={"dualRules": []}))
    wanted: Json = _ds(_seg(0, nat={"dualRules": [inside, outside]}))
    edits = diff(root, held, wanted, scope)
    assert len(edits) == 2
    sent = apply(root, edits, held, scope)
    stored = apply(root, edits[:1], held, scope)
    assert check(root, edits, sent, stored, scope).lost == edits[1:]


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a check fault, atypical: a segments list reordered in the same write as "
        "another edit; a move is judged held by adjacency to its anchor, so "
        "leaving one of the two edits out of stored reports both lost"
    ),
)
def test_a_dropped_move_of_a_segment_is_the_only_loss_beside_another_edit() -> None:
    root, scope = DS, Scope("profile", "deviceSettings")
    rule_: Json = {"type": "source", "insideCidrIp": "10.0.0.0"}
    held: Json = _ds(_seg(0, nat={"dualRules": []}), _seg(1))
    wanted: Json = _ds(_seg(1), _seg(0, nat={"dualRules": [rule_]}))
    edits = diff(root, held, wanted, scope)
    assert len(edits) == 2
    sent = apply(root, edits, held, scope)
    stored = apply(root, edits[:1], held, scope)
    assert check(root, edits, sent, stored, scope).lost == edits[1:]


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a check fault, atypical: a firewall document renames a segment, whose "
        "name is its key one field below the item; the check looks for the new "
        "name under the old key and reports the stored rename lost"
    ),
)
def test_a_segment_renamed_in_a_firewall_document_is_held() -> None:
    def segments(name: str) -> Json:
        return {"segments": [{"segment": {"name": name, "segmentId": 0}}]}

    edits = diff(FIREWALL, segments("2"), segments("b"), PROFILE_FW)
    assert len(edits) == 1
    sent = apply(FIREWALL, edits, segments("2"), PROFILE_FW)
    assert check(FIREWALL, edits, sent, sent, PROFILE_FW).lost == ()
