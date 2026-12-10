from typing import cast

import pytest
from hypothesis import event, given
from pyvelo.engine.contracts import plan_row, read_edits
from pyvelo.engine.diff import apply, diff
from pyvelo.engine.document import Context, DocumentError, nest, read_document
from pyvelo.engine.json import Json
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Levels
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of

from tests.sequence_agreement import (  # pyright: ignore[reportImplicitRelativeImport]
    blank_new_ids,
)

from .document_support import FIREWALL, PROFILE_FW, PROFILE_QOS, QOS, RULES, qos
from .laws import judged
from .strategies import PROPERTY_SETTINGS
from .test_compose import Pair, pairs, triples
from .test_target_lists import names_of, rule

_COMPLETE: Json = {"_form": "complete"}
_CASES: dict[str, tuple[str, Json, tuple[Json, ...]]] = {
    "a stored key the model lacks, under a replaced match": (
        "firewall",
        {"inboundV6": [{"name": "1", "match": {"extra_0": None}}]},
        (
            _COMPLETE,
            {
                "inbound_v6": {
                    '"1"': {"match": {}, "action": {"type": "port_forwarding"}}
                }
            },
        ),
    ),
    "a segment's logical id stated null": (
        "firewall",
        {
            "segments": [
                {
                    "segment": {
                        "name": "Global Segment",
                        "segmentLogicalId": "5f9474bd-85db-46e5-81af-4131d4bc5f6f",
                    }
                }
            ]
        },
        (
            _COMPLETE,
            {"segments": {'"Global Segment"': {"segment": {"segmentLogicalId": None}}}},
        ),
    ),
    "an empty IPv6 OSPF area list on a new LAG": (
        "deviceSettings",
        {},
        (
            {
                "_form": "complete",
                "models": {
                    "edge4100": {"lan": {"interfaces": []}, "routed_interfaces": []}
                },
            },
            {
                "models": {
                    "edge4100": {
                        "routed_interfaces": [
                            {"name": "LAG49", "v6_detail": {"ospf": {"area": []}}}
                        ]
                    }
                }
            },
        ),
    ),
    "a patch after a complete rule with conditional backhaul": (
        "QOS",
        {},
        (
            {
                "_form": "complete",
                "segments": [
                    {
                        "segment": {"name": "Global Segment"},
                        "rules": [
                            {
                                "name": "Audio/Video",
                                "action": {
                                    "edge_to_cloud_route_action": {
                                        "route_policy": "gateway"
                                    }
                                },
                                "conditional_backhaul": True,
                            }
                        ],
                    }
                ],
            },
            {"segments": {}},
        ),
    ),
    "a patch after a complete level that turns FIPS on": (
        "deviceSettings",
        {},
        ({"_form": "complete", "fips": {"enabled": True}}, {"segments": {}}),
    ),
    "three patches": (
        "firewall",
        {},
        (
            {"firewall_enabled": True},
            {"firewall_enabled": False},
            {"syslog_forwarding": True},
        ),
    ),
}


def _in_turn(root: Object, ctx: Context, s: Json, levels: tuple[Json, ...]) -> Json:
    value = s
    for level in levels:
        value = read_document(root, level, value, ctx=ctx).value
    return value


def _planned(root: Object, ctx: Context, s: Json, levels: tuple[Json, ...]) -> Json:
    edits = read_edits(root, s, Levels(levels), ctx, None)
    return apply(root, edits, s, ctx.scope)


@pytest.mark.parametrize("case", _CASES, ids=str)
@pytest.mark.parametrize("over_stored", [True, False])
def test_levels_plan_what_reading_them_in_turn_gives(
    case: str, *, over_stored: bool
) -> None:
    module, stored, levels = _CASES[case]
    root, ctx = schema_of(MODULE_ROOTS[module]), Context(Scope("profile", module))
    s = stored if over_stored else cast("Json", {})
    want = blank_new_ids(root, s, _in_turn(root, ctx, s, levels))
    found = blank_new_ids(root, s, _planned(root, ctx, s, levels))
    assert diff(root, found, want, ctx.scope) == ()


def test_a_refused_level_is_named_by_its_position() -> None:
    root, ctx = FIREWALL, Context(PROFILE_FW)
    levels = Levels(({"firewall_enabled": True}, {"nonsense": 1}))
    with pytest.raises(DocumentError) as caught:
        _ = read_edits(root, {}, levels, ctx, None)
    assert (caught.value.rule, caught.value.data["level"]) == ("unknown_key", 1)


def test_a_later_patch_naming_a_rule_an_earlier_one_renamed_is_refused() -> None:
    s = qos(rule("Web"))
    renamed = nest(RULES, {"Web": {"name": "Web2"}})
    by_old_name = nest(RULES, {"Web": {"match": {"dscp": 9}}})
    ctx = Context(PROFILE_QOS)
    with pytest.raises(DocumentError) as caught:
        _ = read_edits(QOS, s, Levels((renamed, by_old_name)), ctx, None)
    assert caught.value.rule == "compose"
    added = _in_turn(QOS, ctx, s, (renamed, by_old_name))
    assert names_of(added) == ["Web2", "Web"]


def test_a_refusal_reading_a_level_comes_before_a_conflict_between_levels() -> None:
    s = qos(rule("Web"))
    renamed = nest(RULES, {"Web": {"name": "Web2"}})
    unknown = nest(RULES, {"Web": {"nonsense": 1}})
    with pytest.raises(DocumentError) as caught:
        _ = read_edits(QOS, s, Levels((renamed, unknown)), Context(PROFILE_QOS), None)
    assert (caught.value.rule, caught.value.data["level"]) == ("unknown_key", 1)


def test_one_level_plans_as_the_document_alone() -> None:
    ctx = Context(PROFILE_FW)
    document: Json = {"firewall_enabled": True}
    alone = plan_row("firewall", {}, document, ctx)
    levelled = plan_row("firewall", {}, Levels((document,)), ctx)
    assert (levelled.edits, levelled.payload) == (alone.edits, alone.payload)


def test_levels_take_no_base_and_no_resets() -> None:
    root, ctx = FIREWALL, Context(PROFILE_FW)
    with pytest.raises(TypeError):
        _ = read_edits(root, {}, Levels(({}, {})), ctx, {})


def _refusal(root: Object, ctx: Context, s: Json, levels: tuple[Json, ...]) -> str:
    try:
        _ = _in_turn(root, ctx, s, levels)
    except DocumentError as error:
        return error.rule
    return ""


def _conflict_or_planned(
    root: Object, ctx: Context, s: Json, levels: tuple[Json, ...]
) -> Json | None:
    try:
        return _planned(root, ctx, s, levels)
    except DocumentError as error:
        if error.rule != "compose":
            raise
        return None


def _judge(case: Pair) -> None:
    root, ctx, s, levels = case
    want = _refusal(root, ctx, s, levels)
    judged()
    if want:
        event(f"refused in turn: {want}")
        with pytest.raises(DocumentError) as caught:
            _ = _planned(root, ctx, s, levels)
        assert caught.value.rule == want
        return
    planned = _conflict_or_planned(root, ctx, s, levels)
    if planned is None:
        event("patches that conflict are refused")
        return
    found = blank_new_ids(root, s, planned)
    in_turn = blank_new_ids(root, s, _in_turn(root, ctx, s, levels))
    assert diff(root, found, in_turn, ctx.scope) == ()


@PROPERTY_SETTINGS
@given(pairs())
def test_c8e_two_levels_plan_what_reading_them_in_turn_gives(case: Pair) -> None:
    _judge(case)


@PROPERTY_SETTINGS
@given(triples())
def test_c8e_three_levels_plan_what_reading_them_in_turn_gives(case: Pair) -> None:
    _judge(case)
