import time
from typing import Any, cast

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pyvelo.client.models.configuration import FirewallData
from pyvelo.core.layers import Edge, Profile
from pyvelo.engine.diff import Locator
from pyvelo.engine.document import target
from pyvelo.engine.draft import UnitKey
from pyvelo.engine.json import ABSENT, Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Layer, Scope, root_place
from pyvelo.engine.records import Context
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.views import items, segment_entry

from .draft_scripts import (
    Op,
    _sites,  # pyright: ignore[reportPrivateUsage]
    distinct_segment_ids,
    held_sites,
    run,
    scripts,
    still_held,
)
from .laws import judged
from .strategies import (
    PROPERTY_SETTINGS,
    paired_profiles,
    raw_and_edits,
    strip_extras,
)
from .test_draft_layers import c6_holds
from .test_drafts import (
    FIREWALL,
    OUTBOUND,
    PROFILE_FW,
    drafted_reads_back,
    firewall,
    fw_rule,
    names,
    profile_edit,
    rule,
)
from .test_strategies import _qos_profile  # pyright: ignore[reportPrivateUsage]

_LAYERS: tuple[Layer, ...] = ("edge", "profile")
PROFILE_QOS = UnitKey("QOS", "profile")
_DRAFTED: tuple[str, ...] = ("QOS", "firewall")
SCOPES = [(module, layer) for module in _DRAFTED for layer in _LAYERS]


@pytest.mark.parametrize(("module", "layer"), SCOPES)
@PROPERTY_SETTINGS
@given(data=st.data())
def test_c6_a_drafts_document_reads_back_to_its_edits(
    module: str, layer: Layer, data: st.DataObject
) -> None:
    cls = MODULE_ROOTS[module][Edge if layer == "edge" else Profile]  # pyright: ignore[reportIndexIssue] (the QoS and firewall roots are generic over the layer)
    root, scope, key = schema_of(cls), Scope(layer, module), UnitKey(module, layer)
    profile = (
        strip_extras(data.draw(paired_profiles(root))) if layer == "edge" else None
    )
    paired = ABSENT if profile is None else profile
    drawn = data.draw(raw_and_edits(root, layer=layer, profile=paired))
    raw = distinct_segment_ids(drawn[0])
    d = run(root, raw, scope, data.draw(scripts(root, raw, scope)), profile)
    judged()
    c6_holds(d, key, root, raw, profile)


def test_a_repeated_name_edited_by_position_reaches_only_that_item_or_is_not_expressible() -> (  # noqa: E501 (the law's name)
    None
):
    first = fw_rule("Web")
    raw = firewall(first, fw_rule("Web", loggingEnabled=True))
    with profile_edit(raw) as (fw, d):
        segment_entry(fw, "Global Segment").outbound[1].name = "Mail"
    doc = d.as_document(FIREWALL)
    read = target(schema_of(FirewallData[Profile]), doc, raw, ctx=Context(PROFILE_FW))
    held = cast("dict[str, Any]", read)["segments"][0]["outbound"]
    assert [r["name"] for r in held] == ["Web", "Mail"]
    assert held[0] == first
    assert held[1]["loggingEnabled"] is True
    drafted_reads_back(d, raw)


def test_a_rename_then_a_move_is_one_item_statement() -> None:
    raw = firewall(
        fw_rule("Mail", ruleLogicalId="m1"), fw_rule("Web", ruleLogicalId="w1")
    )
    with profile_edit(raw) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        items(rules)["Web"].name = "Web2"
        items(rules).move("Web2", first=True)
    assert names(d.edits()[FIREWALL]) == ["Set", "Move"]
    outbound = {"Web": {"name": "Web2", "_position": "first"}}
    assert d.as_document(FIREWALL) == {
        "segments": {'"Global Segment"': {"outbound": outbound}}
    }
    drafted_reads_back(d, raw)


@pytest.mark.slow
def test_an_edit_a_rename_and_an_add_in_a_2000_rule_firewall_finish_in_time() -> None:
    raw = firewall(*(fw_rule(f"R{i}") for i in range(2000)))
    started = time.perf_counter()
    with profile_edit(raw) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        items(rules)["R1000"].logging_enabled = True
        items(rules)["R100"].name = "Renamed"
        rules.append(rule("New"))
    doc = cast("dict[str, Any]", d.as_document(FIREWALL))
    spent = time.perf_counter() - started
    assert spent < 2
    held = set(doc["segments"]['"Global Segment"']["outbound"])
    assert held == {"R1000", "R100", "Renamed", "New"}


@pytest.mark.slow
def test_edits_in_a_2000_rule_segment_whose_id_changed_finish_in_time() -> None:
    raw = firewall(*(fw_rule(f"R{i}") for i in range(2000)))
    with profile_edit(raw) as (fw, d):
        segment = segment_entry(fw, "Global Segment")
        segment.segment.segment_id = 7
        rules = segment.outbound
        started = time.perf_counter()
        for i in range(40):
            items(rules)[f"R{i * 40}"].logging_enabled = True
        spent = time.perf_counter() - started
    assert spent < 2
    held = cast("dict[str, Any]", d.working(FIREWALL))["segments"][0]["outbound"]
    assert sum(r["loggingEnabled"] is True for r in held) == 40


@pytest.mark.slow
def test_appending_many_rules_to_a_new_segment_finishes_in_time() -> None:
    raw = firewall()
    with profile_edit(raw) as (fw, d):
        segment = items(fw.segments)["Guest"]
        segment.segment.segment_id = 9
        started = time.perf_counter()
        for i in range(1000):
            segment.outbound.append(rule(f"N{i}"))
        spent = time.perf_counter() - started
    assert spent < 2
    held = cast("dict[str, Any]", d.working(FIREWALL))["segments"][1]["outbound"]
    assert [r["name"] for r in held] == [f"N{i}" for i in range(1000)]


@pytest.mark.parametrize(
    ("value", "drawn"),
    [
        ({"hostname": "b.example"}, {"set", "delete"}),
        ({"dip": "10.0.0.1"}, {"set"}),
    ],
)
def test_a_field_under_a_replaced_object_is_drawn_where_the_value_holds_it(
    value: dict[str, Json], drawn: set[str]
) -> None:
    raw = firewall(fw_rule("Web", match={"hostname": "a.example"}))
    root = schema_of(FirewallData[Profile])
    match = OUTBOUND.child(ItemStep("Web")).child(FieldStep("match"))
    place = Locator(root, raw, PROFILE_FW).place_at(match)
    assert place is not None
    replaced = [(match, held_sites(place, Op("set", match, value), PROFILE_FW))]
    hostname = match.child(FieldStep("hostname"))
    found = {k for k in ("set", "delete") if still_held(k, hostname, replaced)}
    assert found == drawn
    assert not still_held("set", Path((*hostname.steps, FieldStep("x"))), replaced)


def _fixed_sites(wire: str, raw: Json, root: Any, scope: Scope) -> list[Path]:
    return [
        site.path
        for site in _sites(root_place(root), raw, scope)
        if wire in {s.wire for s in site.path.steps if isinstance(s, FieldStep)}
    ]


def _fixed_ops_valid(path: Path, wire: str, open_: set[str]) -> bool:
    steps = path.steps
    at = next(
        i for i, s in enumerate(steps) if isinstance(s, FieldStep) and s.wire == wire
    )
    if len(steps) <= at + 2:
        return False
    after = steps[at + 2]
    return isinstance(after, FieldStep) and after.wire in open_


def test_draft_sites_on_a_fixed_list_are_only_its_editable_fields() -> None:
    seen = 0
    for seed in range(300):
        root, scope, raw = _qos_profile(seed)
        for path in _fixed_sites("defaults", raw, root, scope):
            seen += 1
            assert _fixed_ops_valid(path, "defaults", {"action"}), (seed, path)
    assert seen > 0


def test_draft_sites_on_an_unfixed_keyed_list_still_offer_list_operations() -> None:
    kinds: set[str] = set()
    for seed in range(50):
        root, scope, raw = _qos_profile(seed)
        kinds.update(site.kind for site in _sites(root_place(root), raw, scope))
    assert {"append", "insert", "remove", "move_first"} <= kinds


@PROPERTY_SETTINGS
@given(data=st.data())
def test_draft_scripts_never_touch_a_qos_default_beyond_its_action(
    data: st.DataObject,
) -> None:
    root, scope = schema_of(MODULE_ROOTS["QOS"][Profile]), Scope("profile", "QOS")  # pyright: ignore[reportIndexIssue]
    raw = distinct_segment_ids(data.draw(raw_and_edits(root, layer="profile"))[0])
    for op in data.draw(scripts(root, raw, scope)):
        if any(
            isinstance(s, FieldStep) and s.wire == "defaults" for s in op.path.steps
        ):
            assert _fixed_ops_valid(op.path, "defaults", {"action"}), op.path
