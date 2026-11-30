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

from .document_support import QOS, RULES, qos
from .test_choices import layout, sequential, stored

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


def _one_then_the_other_from(stored: Json, *documents: Json) -> Json:
    return _one_then_the_other_from_in(
        Scope("edge", "deviceSettings"), stored, *documents
    )


def _one_then_the_other_from_in(scope: Scope, stored: Json, *documents: Json) -> Json:
    root = schema_of(DeviceSettingsData)
    here = stored
    for document in documents:
        here = target(root, document, here, ctx=Context(scope))
    return blank_new_ids(root, stored, here)


def _one_then_the_other(*documents: Json) -> Json:
    return _one_then_the_other_from(START, *documents)


@pytest.mark.xfail(
    strict=True,
    raises=DocumentError,
    reason=(
        "the second document's key is folded into the first document's list value, "
        "where reading refuses it as unknown; the two documents read one after the "
        "other accept it"
    ),
)
def test_composing_two_edge_device_settings_documents_equals_reading_both() -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    want = _one_then_the_other(FIRST, SECOND)
    found = _one_then_the_other(compose(root, FIRST, SECOND))
    assert diff(root, want, found, scope) == ()


SECOND_IN_THE_SECOND_SITE: Json = {
    "segments": {
        "a": {"css": {"sites": [{"data": {}}, {"data": {"pskType": "alpha"}}]}}
    }
}


@pytest.mark.xfail(
    strict=True,
    raises=DocumentError,
    reason=(
        "the second document's key on the second item of the first document's list "
        "value is folded into that list, where reading refuses it as unknown"
    ),
)
def test_composing_two_profile_documents_keeps_a_key_on_a_later_item() -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("profile", "deviceSettings")
    stored: Json = {"segments": [{"segment": {"name": "a"}, "css": {"sites": []}}]}
    want = _one_then_the_other_from_in(scope, stored, FIRST, SECOND_IN_THE_SECOND_SITE)
    found = _one_then_the_other_from_in(
        scope, stored, compose(root, FIRST, SECOND_IN_THE_SECOND_SITE)
    )
    assert diff(root, want, found, scope) == ()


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
        "with a stored rule whose name is empty, the two orders of two documents that "
        "do not conflict put an added rule in different places"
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


_SEGMENT: Json = {"segmentId": 0, "name": "70", "type": "REGULAR"}
_RENAMED: Json = {"segment_id": 0, "name": "WLAN0", "type_": "REGULAR"}


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a null the first document sets on a field of a segment the second document, "
        "a whole list, renames by its segment ID is dropped when the two are composed"
    ),
)
def test_a_null_composed_with_a_list_that_renames_its_item_equals_reading_both() -> (
    None
):
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    stored: Json = {
        "segments": [{"segment": _SEGMENT, "hubInterconnect": {"enabled": False}}]
    }
    first: Json = {"segments": {'"70"': {"hubInterconnect": None}}}
    second: Json = {"segments": [{"segment": _RENAMED}]}
    want = _one_then_the_other_from(stored, first, second)
    found = _one_then_the_other_from(stored, compose(root, first, second))
    assert diff(root, want, found, scope) == ()


@pytest.mark.xfail(
    strict=True,
    raises=DocumentError,
    reason=(
        "a delete of nothing inside an item a list value builds is read as a "
        "directive when the two documents are composed; read one after the other, "
        "it deletes nothing"
    ),
)
def test_a_delete_of_nothing_inside_a_built_item_composes() -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("profile", "deviceSettings")
    stored: Json = {"segments": [{"segment": {"name": "a"}}]}
    first: Json = {"segments": [{"segment": {"name": "a"}}, {"segment": {"name": "1"}}]}
    hubs: Json = {"vpn_hubs": {"Gone": {"_op": "delete"}}}
    second: Json = {"segments": {'"1"': {"vpn": {"hub_edges": hubs}}}}
    want = _one_then_the_other_from_in(scope, stored, first, second)
    found = _one_then_the_other_from_in(scope, stored, compose(root, first, second))
    assert diff(root, want, found, scope) == ()


_PORT: dict[str, Json] = {"match": {}, "action": {"type": "port_forwarding"}}


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "two documents that each add one named rule to the same ordered list, "
        "neither saying where, report no conflict and the two orders of the "
        "composition put the rules in different places"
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


def _composed(*documents: Json) -> Json | None:
    try:
        return compose(QOS, *documents)
    except DocumentError:
        return None


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a field of multipath's row, with its outer tag fill unstated, between "
        "multipath and a later network service is refused when the first two are "
        "composed, and dropped by the later choice when the last two are composed first"
    ),
)
def test_a_field_of_multipath_between_two_network_services_composes_associatively() -> (
    None
):
    p = nest(RULES, {"Web": {"network_service": "multipath"}})
    q = nest(RULES, {"Web": {"action": {"routeType": "edge2Any"}}})
    r = nest(RULES, {"Web": {"network_service": "direct"}})
    inner = _composed(p, q)
    outer = _composed(q, r)
    left = None if inner is None else _composed(inner, r)
    right = None if outer is None else _composed(p, outer)
    assert (left is None) == (right is None)


def _spelled_out_against(held: Json) -> None:
    scope = Scope("edge", "QOS")
    p = nest(RULES, {"Web": {"network_service": "direct"}})
    q = nest(
        RULES,
        {"Web": {"action": {"edge2CloudRouteAction": {"linkOuterDscpTag": "CS1"}}}},
    )
    want = sequential(scope, held, p, q)
    found = sequential(scope, held, compose(QOS, p, q))
    assert diff(QOS, want, found, scope) == ()


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a choice replaces a stored route configuration with an empty one, but the "
        "fields it is spelled out as in a composition state an empty route "
        "configuration, which merges nothing"
    ),
)
def test_a_spelled_out_choice_clears_a_stored_route_configuration() -> None:
    rule = stored(Scope("edge", "QOS"), network_service="direct")
    action = rule["action"]
    assert isinstance(action, dict)
    cloud = action["edge2CloudRouteAction"]
    assert isinstance(cloud, dict)
    cloud["routeCfg"] = {"type": "edge", "name": "hub", "bypassGateway": False}
    _spelled_out_against(qos(rule))


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a choice a stored rule holds in an older layout is no change, but the fields "
        "it is spelled out as in a composition write the current layout"
    ),
)
def test_a_spelled_out_choice_keeps_a_stored_older_layout() -> None:
    rule = layout(stored(Scope("edge", "QOS")), "gateway", "gateway", "direct")
    _spelled_out_against(qos(rule))
