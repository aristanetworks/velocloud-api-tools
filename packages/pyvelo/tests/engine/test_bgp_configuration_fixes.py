import json
from typing import Any, Final, Literal, cast

import pytest
import ui_bases
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.diff import apply
from pyvelo.engine.document import plan_edits, read_document
from pyvelo.engine.effective import effective
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, copy_json, is_dict, is_list
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import Context
from pyvelo.engine.repairs import repair_document, stored_repairs
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from segment_helpers import GLOBAL, descriptor

DS: Final = schema_of(MODULE_ROOTS["deviceSettings"])
NEIGHBOR: Final = "87654321-0000-4000-8000-000000000001"
FILTER: Final = "87654321-0000-4000-8000-000000000002"
EDGE_FILTER: Final = "87654321-0000-4000-8000-000000000003"
PROFILE_FILTER: Final = "87654321-0000-4000-8000-000000000004"
type Family = Literal["v4", "v6"]


def _stored(bgp: dict[str, Json], layer: Layer = "profile") -> Json:
    entry = ui_bases.ui_segment_entry("deviceSettings", descriptor(GLOBAL), layer=layer)
    base = ui_bases.ui_segment_entry("deviceSettings", descriptor(GLOBAL))["bgp"]
    entry["bgp"] = {**base, "enabled": True, **copy_json(bgp)}
    return ui_bases.ui_module("deviceSettings", [entry], layer=layer)


def _neighbors(at: Family, *items: Json) -> dict[str, Json]:
    neighbors: dict[str, Json] = {"neighbors": list(items)}
    return neighbors if at == "v4" else {"v6Detail": neighbors}


def _neighbor(ip: str) -> dict[str, Json]:
    return {"neighborIp": ip, "neighborAS": "65000"}


def _context(layer: Layer) -> Context:
    return Context(Scope(layer, "deviceSettings"))


@pytest.mark.parametrize("layer", ["edge", "profile"])
@pytest.mark.parametrize(
    ("at", "address"),
    [("v4", "192.0.2.25/24"), ("v6", "2001:db8::25/64"), ("v4", "bad-address")],
)
def test_a_document_requires_a_bare_neighbor_address(
    layer: Layer, at: Family, address: str
) -> None:
    units = {"deviceSettings": Unit("deviceSettings", 10, 5, _stored({}, layer), {})}
    document: Json = {
        "segments": {GLOBAL[1]: {"bgp": _neighbors(at, _neighbor(address))}}
    }

    plan = plan_configuration(
        layer, 10, units, {"deviceSettings": document}, Facts(), _context(layer)
    )

    (found,) = refusals(plan.findings)
    assert found.rule == "invalid_bgp_neighbor_ip"
    assert found.data["value"] == address
    assert found.data["expected"] == "a bare IPv4 or IPv6 address without a prefix"


@pytest.mark.parametrize("layer", ["edge", "profile"])
@pytest.mark.parametrize(
    ("at", "address", "prefix", "other"),
    [
        ("v4", "192.0.2.25", "/24", "192.0.2.26"),
        ("v6", "2001:db8::25", "/64", "2001:db8::26"),
    ],
)
def test_a_stored_prefixed_neighbor_has_a_fix_that_keeps_its_other_fields(
    layer: Layer, at: Family, address: str, prefix: str, other: str
) -> None:
    held = {**_neighbor(address + prefix), "id": NEIGHBOR, "keepalive": "30"}
    sibling = _neighbor(other)
    override: dict[str, Json] = {"override": True} if layer == "edge" else {}
    raw = _stored({**_neighbors(at, held, sibling), **override}, layer)
    ctx = _context(layer)

    plan = plan_row("deviceSettings", raw, {}, ctx)
    assert plan.payload == raw
    (repair,) = plan.repairs
    assert is_dict(repair.reason)
    assert repair.reason["rule"] == "invalid_bgp_neighbor_ip"
    assert repair.fix is not None

    fixed = plan_row("deviceSettings", raw, repair.fix, ctx).payload
    expected = _neighbors(at, {**held, "neighborIp": address}, sibling)
    assert fixed == _stored({**expected, **override}, layer)
    units = {"deviceSettings": Unit("deviceSettings", 10, 5, raw, {})}
    checked = plan_configuration(
        layer, 10, units, {"deviceSettings": repair.fix}, Facts(), ctx
    )
    assert refusals(checked.findings) == ()
    assert stored_repairs(DS, fixed, ctx.scope) == ()


@pytest.mark.parametrize(
    ("at", "prefixed", "existing", "repair_count"),
    [
        ("v4", "192.0.2.25/24", "192.0.2.25", 1),
        ("v6", "2001:db8::25/64", "2001:0db8:0::25", 1),
        ("v4", "192.0.2.25/24", "192.0.2.25/32", 2),
        ("v6", "2001:db8::25/64", "2001:0db8:0::25/128", 2),
        ("v4", "192.0.2.25/99", "192.0.2.26", 1),
        ("v6", "2001:db8::25/999", "2001:db8::26", 1),
    ],
)
def test_a_stored_neighbor_with_no_safe_bare_address_has_no_automatic_fix(
    at: Family, prefixed: str, existing: str, repair_count: int
) -> None:
    raw = _stored(_neighbors(at, _neighbor(prefixed), _neighbor(existing)))

    repairs = stored_repairs(DS, raw, _context("profile").scope)

    assert len(repairs) == repair_count
    assert all(repair.fix is None for repair in repairs)
    assert repair_document(DS, repairs) == {}


def _filter(ident: str, name: str, prefix: str, version: str) -> Json:
    return {
        "id": ident,
        "name": name,
        "version": version,
        "rules": [
            {
                "match": {"type": "PREFIX", "id": prefix, "value": "192.0.2.0/24"},
                "action": {"type": "PERMIT", "values": []},
            }
        ],
    }


def _prefix(ident: str, name: str, network: str) -> Json:
    return {"id": ident, "name": name, "value": [network]}


def _bgp_of(payload: Json) -> dict[str, Json]:
    assert is_dict(payload)
    segments = payload["segments"]
    assert is_list(segments)
    segment = segments[0]
    assert is_dict(segment)
    bgp = segment["bgp"]
    assert is_dict(bgp)
    return bgp


def test_bgp_definition_ids_resolve_across_layers_into_route_maps() -> None:
    neighbor: Json = {
        **_neighbor("192.0.2.25"),
        "inboundFilter": {
            "ids": [FILTER, PROFILE_FILTER, EDGE_FILTER],
        },
    }
    edge_bgp: dict[str, Json] = {
        "filters": [
            _filter(FILTER, "Edge shared", "shared-prefix", "12"),
            _filter(EDGE_FILTER, "Edge only", "edge-prefix", "13"),
        ],
        "prefixLists": [
            _prefix("shared-prefix", "Edge shared prefix", "198.51.100.0/24"),
            _prefix("edge-prefix", "Edge-only prefix", "203.0.113.0/24"),
        ],
        "neighbors": [neighbor],
    }
    profile_bgp: dict[str, Json] = {
        "filters": [
            _filter(FILTER, "Profile shared", "profile-prefix", "10"),
            _filter(PROFILE_FILTER, "Profile only", "profile-prefix", "11"),
        ],
        "prefixLists": [
            _prefix("shared-prefix", "Profile shared prefix", "10.0.0.0/8"),
            _prefix("profile-prefix", "Profile-only prefix", "172.16.0.0/12"),
        ],
    }

    edge = _stored(edge_bgp, "edge")
    profile = _stored(profile_bgp)
    composed = effective(DS, edge, profile, "edge840").value

    bgp = _bgp_of(composed)
    assert "filters" not in bgp
    assert "prefixLists" not in bgp
    neighbors = bgp["neighbors"]
    assert is_list(neighbors)
    (item,) = neighbors
    assert is_dict(item)
    inbound = item["inboundFilter"]
    assert is_dict(inbound)
    assert "ids" not in inbound
    assert inbound["filterNames"] == ["Edge shared", "Profile only", "Edge only"]
    rules = inbound["rules"]
    assert is_list(rules)
    matches = [rule["match"] for rule in rules if is_dict(rule)]
    assert matches == [
        {
            "type": "PREFIX",
            "id": "shared-prefix",
            "name": "Edge shared prefix",
            "value": ["198.51.100.0/24"],
        },
        {
            "type": "PREFIX",
            "id": "profile-prefix",
            "name": "Profile-only prefix",
            "value": ["172.16.0.0/12"],
        },
        {
            "type": "PREFIX",
            "id": "edge-prefix",
            "name": "Edge-only prefix",
            "value": ["203.0.113.0/24"],
        },
    ]
    assert is_dict(composed)
    segments = composed["segments"]
    assert is_list(segments)
    (segment,) = segments
    assert is_dict(segment)
    assert segment["routeMapsVersion"] == "13"
    assert segment["routeMaps"] == [
        {
            "filterNamesHash": inbound["filterNamesHash"],
            "rules": [
                {**rule, "index": i} for i, rule in enumerate(rules) if is_dict(rule)
            ],
            "rulesV2": [],
            "ignoreRules": False,
            "version": "13",
        }
    ]


@pytest.mark.parametrize("selector", ["Existing filter", FILTER])
@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_a_stored_bgp_filter_can_be_edited_by_name_or_id(
    selector: str, layer: Layer
) -> None:
    chosen = _filter(FILTER, "Existing filter", "legacy-prefix", "11")
    sibling = _filter(PROFILE_FILTER, "Other filter", "legacy-prefix", "12")
    prefixes = [_prefix("legacy-prefix", "Legacy prefix", "192.0.2.0/24")]
    held: Json = {
        "filters": [chosen, sibling],
        "prefixLists": prefixes,
    }
    document: Json = {
        "segments": {GLOBAL[1]: {"bgp": {"filters": {selector: {"rules": []}}}}}
    }

    plan = plan_row("deviceSettings", _stored(held, layer), document, _context(layer))

    assert is_dict(chosen)
    bgp = _bgp_of(plan.payload)
    assert bgp["filters"] == [{**chosen, "rules": []}, sibling]
    assert bgp["prefixLists"] == prefixes


def test_a_bare_address_under_its_attribute_name_blocks_the_fix() -> None:
    raw = _stored(
        _neighbors(
            "v4",
            _neighbor("192.0.2.25/24"),
            {"neighbor_ip": "192.0.2.25", "neighbor_as": "65001"},
        )
    )

    (repair,) = stored_repairs(DS, raw, _context("profile").scope)

    assert repair.fix is None


def test_a_new_id_item_nested_under_a_replaced_item_keeps_its_id_when_read_again() -> (
    None
):
    root = DS
    scope = Scope("edge", "deviceSettings")
    ctx = Context(scope)
    segment: Json = {"segmentId": 0, "name": "Global Segment", "segmentLogicalId": "x"}
    s: Json = {"segments": [{"segment": segment, "bgp": {"enabled": True}}]}
    bgp: Json = {"enabled": True, "filters": {"f1": {}, "f2": {}}}
    d: Json = {"segments": {"Global Segment": {"_op": "replace", "bgp": bgp}}}
    first = read_document(root, d, s, ctx=ctx)
    t = apply(root, plan_edits(root, s, first, scope), s, scope)
    filters = cast("dict[str, Any]", t)["segments"][0]["bgp"]["filters"]
    assert len({item["id"] for item in filters}) == len(filters) == 2
    again = read_document(root, d, t, ctx=ctx)
    assert plan_edits(root, t, again, scope) == ()
    assert json.dumps(t, sort_keys=True) == json.dumps(again.value, sort_keys=True)


def test_a_bgp_neighbour_restated_under_replace_keeps_its_id_when_read_again() -> None:
    root = DS
    scope = Scope("profile", "deviceSettings")
    ctx = Context(scope)
    segment: Json = {"segmentId": 0, "name": "Global Segment", "segmentLogicalId": "x"}
    s: Json = {"segments": [{"segment": segment, "bgp": {"enabled": True}}]}
    bgp: Json = {"enabled": True, "neighbors": {"10.0.0.2": {"neighbor_as": "65000"}}}
    d: Json = {"segments": {"Global Segment": {"_op": "replace", "bgp": bgp}}}
    first = read_document(root, d, s, ctx=ctx)
    t = apply(root, plan_edits(root, s, first, scope), s, scope)
    again = read_document(root, d, t, ctx=ctx)
    assert plan_edits(root, t, again, scope) == ()
    assert json.dumps(t, sort_keys=True) == json.dumps(again.value, sort_keys=True)
