import time
from typing import Any, cast

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pyvelo.client.models.configuration import FirewallData
from pyvelo.core.layers import Edge, Profile
from pyvelo.engine.document import target
from pyvelo.engine.draft import UnitKey
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import Context
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.views import items

from .draft_scripts import distinct_segment_ids, run, scripts
from .laws import judged
from .strategies import (
    PROPERTY_SETTINGS,
    documents,
    raw_and_edits,
    strip_extras,
    strip_secrets,
)
from .test_draft_layers import c6_holds
from .test_drafts import (
    FIREWALL,
    PROFILE_FW,
    drafted_reads_back,
    firewall,
    fw_rule,
    names,
    profile_edit,
    rule,
)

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
    raw = distinct_segment_ids(strip_extras(data.draw(raw_and_edits(root))[0]))
    profile = (
        strip_extras(strip_secrets(root, data.draw(documents(root))))
        if layer == "edge"
        else None
    )
    d = run(root, raw, scope, data.draw(scripts(root, raw, scope)), profile)
    judged()
    c6_holds(d, key, root, raw, profile)


def test_a_repeated_name_edited_by_position_reaches_only_that_item_or_is_not_expressible() -> (  # noqa: E501 (the law's name)
    None
):
    first = fw_rule("Web")
    raw = firewall(first, fw_rule("Web", loggingEnabled=True))
    with profile_edit(raw) as (fw, d):
        fw.segment("Global Segment").outbound[1].name = "Mail"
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
        rules = fw.segment("Global Segment").outbound
        items(rules)["Web"].name = "Web2"
        items(rules).move("Web2", first=True)
    assert names(d.edits()[FIREWALL]) == ["Set", "Move"]
    outbound = {"Web": {"name": "Web2", "_position": "first"}}
    assert d.as_document(FIREWALL) == {
        "segments": {'"Global Segment"': {"outbound": outbound}}
    }
    drafted_reads_back(d, raw)


@pytest.mark.slow
def test_an_edit_a_rename_and_an_add_in_a_5000_rule_firewall_finish_in_time() -> None:
    raw = firewall(*(fw_rule(f"R{i}") for i in range(5000)))
    started = time.perf_counter()
    with profile_edit(raw) as (fw, d):
        rules = fw.segment("Global Segment").outbound
        items(rules)["R2500"].logging_enabled = True
        items(rules)["R100"].name = "Renamed"
        rules.append(rule("New"))
    doc = cast("dict[str, Any]", d.as_document(FIREWALL))
    spent = time.perf_counter() - started
    assert spent < 2
    held = set(doc["segments"]['"Global Segment"']["outbound"])
    assert held == {"R2500", "R100", "Renamed", "New"}


@pytest.mark.slow
def test_edits_in_a_5000_rule_segment_whose_id_changed_finish_in_time() -> None:
    raw = firewall(*(fw_rule(f"R{i}") for i in range(5000)))
    with profile_edit(raw) as (fw, d):
        segment = fw.segment("Global Segment")
        segment.segment.segment_id = 7
        rules = segment.outbound
        started = time.perf_counter()
        for i in range(40):
            items(rules)[f"R{i * 100}"].logging_enabled = True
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
