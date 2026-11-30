import pytest
from pyvelo.client.models.configuration import DeviceSettingsData, FirewallData
from pyvelo.engine.diff import diff
from pyvelo.engine.document import (
    Context,
    DocumentError,
    compose,
    target,
)
from pyvelo.engine.json import Json
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of

from tests.target_parity import (  # pyright: ignore[reportImplicitRelativeImport]
    blank_new_ids,
)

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
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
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
    raises=AssertionError,
    reason=(
        "an unknown key stored on a rule is kept when a list value and a rename of the "
        "rule are read one after the other, and dropped when the two are composed"
    ),
)
def test_composing_a_list_with_a_rename_keeps_an_unknown_key_of_the_item() -> None:
    root, scope = schema_of(FirewallData), Scope("edge", "firewall")
    rule: Json = {"name": "a", "match": {}, "action": {"type": "port_forwarding"}}
    stored: Json = {"inboundV6": [{**rule, "__extra_0": None}]}
    first: Json = {"inbound_v6": [{**rule, "action": {"type_": "port_forwarding"}}]}
    second: Json = {"inboundV6": {"a": {"name": "A"}}}
    ctx = Context(scope)
    want = blank_new_ids(
        root,
        stored,
        target(root, second, target(root, first, stored, ctx=ctx), ctx=ctx),
    )
    found = blank_new_ids(
        root, stored, target(root, compose(root, first, second), stored, ctx=ctx)
    )
    assert diff(root, want, found, scope) == ()
