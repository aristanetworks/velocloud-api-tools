import pytest
from pyvelo.client.models.configuration import DeviceSettingsData, FirewallData
from pyvelo.engine.diff import diff
from pyvelo.engine.document import (
    Context,
    DocumentError,
    compose,
    conflicts,
    nest,
    target,
)
from pyvelo.engine.json import Json
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of

from tests.target_parity import (  # pyright: ignore[reportImplicitRelativeImport]
    blank_new_ids,
)

from .document_support import QOS, RULES, qos, rules_of, sequential, stored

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
        "a composer fault: a choice written out as its fields in a composition "
        "states an empty route configuration, which merges nothing, so a stored "
        "backhaul configuration stays where the choice itself replaces it, and the "
        "earlier level read again changes a place the later level does not state"
    ),
)
def test_a_written_out_choice_clears_a_stored_route_configuration() -> None:
    scope = Scope("edge", "QOS")
    rule = stored(scope, network_service="multipath")
    action = rule["action"]
    assert isinstance(action, dict)
    cloud = action["edge2CloudRouteAction"]
    assert isinstance(cloud, dict)
    cloud["routeCfg"] = {"type": "edge", "name": "hub", "bypassGateway": False}
    p = nest(RULES, {"Web": {"network_service": "direct"}})
    q = nest(RULES, {"Web": {"action": {"routeType": "edge2Any"}}})
    (found,) = rules_of(sequential(scope, qos(rule), compose(QOS, p, q)))
    assert isinstance(found, dict)
    action = found["action"]
    assert isinstance(action, dict)
    assert action["edge2CloudRouteAction"] == {
        **cloud,
        "routePolicy": "direct",
        "routeCfg": {},
        "linkOuterDscpTag": None,
    }
