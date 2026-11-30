import pytest
from pyvelo.client.models.configuration import DeviceSettingsData, FirewallData
from pyvelo.engine.diff import diff
from pyvelo.engine.document import (
    Context,
    DocumentError,
    compose,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.json import Json
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of

from tests.target_parity import (  # pyright: ignore[reportImplicitRelativeImport]
    blank_new_ids,
)

from .document_support import covered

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


def _one_then_the_other(*documents: Json) -> Json:
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    here = START
    for document in documents:
        here = target(root, document, here, ctx=Context(scope))
    return blank_new_ids(root, START, here)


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


UNSET_LIST: Json = {"routedInterfaces": None}
DELETE_OF_NOTHING: Json = {"routed_interfaces": {"x": {"_op": "delete"}}}


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "a delete that names an item a list stored as null does not hold reads as "
        "an empty list, and the edit that sets it is outside what the document reaches"
    ),
)
def test_a_delete_from_a_list_stored_as_null_plans_only_what_the_document_reaches() -> (
    None
):
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    reading = read_document(root, DELETE_OF_NOTHING, UNSET_LIST, ctx=Context(scope))
    for edit in plan_edits(root, UNSET_LIST, reading, scope):
        assert covered(reading, edit), edit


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


@pytest.mark.xfail(
    strict=True,
    raises=DocumentError,
    reason=(
        "a rule renamed to the name of a rule the same document deletes is refused "
        "as taken, though the deleted rule's name is free once the document is applied"
    ),
)
def test_a_rule_renamed_into_the_name_of_a_rule_the_document_deletes_is_read() -> None:
    root, scope = schema_of(FirewallData), Scope("edge", "firewall")
    stored: Json = {"inboundV6": [{"name": "4"}, {"name": "x y"}]}
    document: Json = {"inboundV6": {'"x y"': {"_op": "delete"}, '"4"': {"name": "x y"}}}
    found = target(root, document, stored, ctx=Context(scope))
    assert found == {"inboundV6": [{"name": "x y"}]}
