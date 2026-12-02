import pytest
from pyvelo.client.models.configuration import DeviceSettingsData, FirewallData
from pyvelo.engine.diff import diff
from pyvelo.engine.document import (
    Context,
    DocumentError,
    compose,
    conflicts,
    document,
    nest,
    read_document,
    target,
)
from pyvelo.engine.json import Json
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of

from tests.target_parity import (  # pyright: ignore[reportImplicitRelativeImport]
    blank_new_ids,
    lasting_ids,
)

from .backhaul_support import context
from .document_support import PROFILE_QOS, QOS, RULES, css_config, qos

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


@pytest.mark.xfail(
    strict=True,
    raises=DocumentError,
    reason=(
        "a composer fault: the second document's key is folded into the first "
        "document's list value, where reading refuses it as unknown, though each "
        "document reads"
    ),
)
def test_composing_two_edge_device_settings_documents_reads() -> None:
    _later_level_holds(Scope("edge", "deviceSettings"), START, FIRST, SECOND)


SECOND_IN_THE_SECOND_SITE: Json = {
    "segments": {
        "a": {"css": {"sites": [{"data": {}}, {"data": {"pskType": "alpha"}}]}}
    }
}


@pytest.mark.xfail(
    strict=True,
    raises=DocumentError,
    reason=(
        "a composer fault: the second document's key on the second item of the "
        "first document's list value is folded into that list, where reading "
        "refuses it as unknown"
    ),
)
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


_SEGMENT: dict[str, Json] = {"segmentId": 0, "name": "70", "type": "REGULAR"}


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a composer fault: the composer pairs the first document's statement on a "
        "segment against the second document's list value by name, while the "
        "reading pairs by segment ID, so a rename by the list value drops the "
        "first document's null"
    ),
)
def test_a_null_beside_a_list_value_that_renames_its_item_by_id_is_kept() -> None:
    scope = Scope("edge", "deviceSettings")
    stored: Json = {
        "segments": [{"segment": _SEGMENT, "hubInterconnect": {"enabled": False}}]
    }
    p: Json = {"segments": {'"70"': {"hubInterconnect": None}}}
    q: Json = {"segments": [{"segment": {**_SEGMENT, "name": "WLAN0"}}]}
    t = target(DS, compose(DS, p, q), stored, ctx=Context(scope))
    segments = t["segments"] if isinstance(t, dict) else None
    assert isinstance(segments, list)
    assert all(
        isinstance(item, dict) and "hubInterconnect" not in item for item in segments
    )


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


def _refusal(doc: Json, held: Json) -> str | None:
    try:
        _ = read_document(QOS, doc, held, ctx=context(PROFILE_QOS))
    except DocumentError as error:
        return error.rule
    return None


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a composer fault, atypical: over three levels, where the middle one states "
        "a field of the first level's network service, one bracketing writes the "
        "first level's conditional backhaul out as fields, which hub backhaul "
        "takes, and the other keeps it as a choice, which hub backhaul refuses"
    ),
)
def test_conditional_backhaul_then_a_field_then_hubs_reads_in_both_bracketings() -> (
    None
):
    added = nest(
        RULES,
        {
            "1": {
                "_op": "add",
                "match": {"appid": 5, "destination": "internet"},
                "network_service": "direct",
            }
        },
    )
    held = read_document(QOS, added, qos(), ctx=Context(PROFILE_QOS)).value
    p = nest(RULES, {"1": {"network_service": "direct", "conditional_backhaul": False}})
    q = nest(
        RULES, {"1": {"action": {"edge2CloudRouteAction": {"routePolicy": "direct"}}}}
    )
    r = nest(RULES, {"1": {"network_service": {"backhaul": {"hubs": ["h1"]}}}})
    left = _refusal(compose(QOS, compose(QOS, p, q), r), held)
    right = _refusal(compose(QOS, p, compose(QOS, q, r)), held)
    assert left == right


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


_PF: Json = {"type": "port_forwarding"}


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a composer fault, atypical: with a stored rule whose ruleLogicalId is "
        "empty, a rename to a name, a delete of that name and a re-add of it read "
        "with the empty ID kept in one bracketing and not in the other"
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
        "a composer fault, atypical: a rename, then an empty replace of the new "
        "name, then an item placed after the new name; the replace drops the rename, "
        "so one bracketing refuses the anchor and the other reads"
    ),
)
def test_a_rename_then_an_empty_replace_then_an_anchor_on_the_name_reads_alike() -> (
    None
):
    root = schema_of(FirewallData)
    held: Json = {"segments": [{"segment": {"segmentId": 0, "name": "A"}}]}
    p: Json = {"segments": {"A": {"segment": {"name": "a"}}}}
    q: Json = {"segments": {"a": {"_op": "replace"}}}
    r: Json = {
        "segments": {"b": {"segment": {"name": "b"}, "_position": {"after": "a"}}}
    }
    ctx = Context(Scope("profile", "firewall"))

    def outcome(doc: Json) -> str:
        try:
            _ = read_document(root, doc, held, ctx=ctx)
        except DocumentError as error:
            return error.rule
        return "read"

    left = outcome(compose(root, compose(root, p, q), r))
    right = outcome(compose(root, p, compose(root, q, r)))
    assert left == right
