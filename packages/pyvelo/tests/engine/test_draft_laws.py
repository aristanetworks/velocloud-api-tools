import time
from collections.abc import Sequence
from typing import Any, cast

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pyvelo.client.models.configuration import FirewallData
from pyvelo.core.layers import Edge, Profile
from pyvelo.engine.diff import Edit, apply, diff
from pyvelo.engine.document import read_document, target
from pyvelo.engine.draft import UnitKey
from pyvelo.engine.json import ABSENT, copy_json, same_json
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import Context
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.views import items

from .draft_scripts import run, scripts
from .laws import judged
from .strategies import (
    PROPERTY_SETTINGS,
    documents,
    raw_and_edits,
    strip_extras,
    strip_secrets,
)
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
    raw = strip_extras(data.draw(raw_and_edits(root))[0])
    profile = (
        strip_extras(strip_secrets(root, data.draw(documents(root))))
        if layer == "edge"
        else None
    )
    d = run(root, raw, scope, data.draw(scripts(root, raw, scope)), profile)
    judged()
    edits = d.edits().get(key, ())
    ctx = Context(scope, ABSENT if profile is None else copy_json(profile))
    reading = read_document(root, d.as_document(key), raw, ctx=ctx)
    working = apply(root, edits, copy_json(raw), scope)
    assert same_json(reading.value, working), diff(root, working, reading.value, scope)
    assert set(reading.pins) == set(d.pins().get(key, ()))
    if not d.pins().get(key):
        assert _sorted(diff(root, raw, reading.value, scope)) == _sorted(edits)


def _sorted(edits: Sequence[Edit]) -> list[Edit]:
    return sorted(edits, key=lambda e: (str(e.path), repr(e)))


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
def test_one_edit_and_one_add_in_a_5000_rule_firewall_finish_in_time() -> None:
    raw = firewall(*(fw_rule(f"R{i}") for i in range(5000)))
    started = time.perf_counter()
    with profile_edit(raw) as (fw, d):
        rules = fw.segment("Global Segment").outbound
        items(rules)["R2500"].logging_enabled = True
        rules.append(rule("New"))
    doc = cast("dict[str, Any]", d.as_document(FIREWALL))
    spent = time.perf_counter() - started
    assert spent < 2
    assert set(doc["segments"]['"Global Segment"']["outbound"]) == {"R2500", "New"}
