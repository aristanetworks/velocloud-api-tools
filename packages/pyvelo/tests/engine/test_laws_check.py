from collections.abc import Sequence
from typing import get_args

import pytest
from hypothesis import assume, event, given
from hypothesis import strategies as st
from pyvelo.engine.check import check
from pyvelo.engine.diff import (
    Add,
    Edit,
    EditError,
    Move,
    Remove,
    Rules,
    Set,
    apply,
    diff,
)
from pyvelo.engine.json import Json, same_json
from pyvelo.engine.paths import AtStep, FieldStep, Path
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of

from .laws import judged
from .strategies import LAW_MODULES, PROPERTY_SETTINGS, raw_and_edits

CASES = [
    pytest.param(module, layer, rules, id=f"{module}-{layer}-{rules}")
    for module in LAW_MODULES
    for layer in get_args(Layer.__value__)
    for rules in get_args(Rules.__value__)
]


SCOPES = [
    pytest.param(module, layer, id=f"{module}-{layer}")
    for module in LAW_MODULES
    for layer in get_args(Layer.__value__)
]


def _positional(edits: Sequence[Edit]) -> bool:
    return any(
        (isinstance(edit, Move | Remove) and isinstance(edit.path.steps[-1], AtStep))
        or (isinstance(edit, Add) and isinstance(edit.after, AtStep))
        for edit in edits
    )


def _replaces(edits: Sequence[Edit]) -> bool:
    added = {edit.path for edit in edits if isinstance(edit, Add)}
    return any(
        isinstance(edit, Remove) and Path(edit.path.steps[:-1]) in added
        for edit in edits
    )


def _moves(edits: Sequence[Edit]) -> bool:
    return any(isinstance(edit, Move) for edit in edits)


def _renames_segments(edits: Sequence[Edit]) -> bool:
    return any(
        isinstance(edit, Set)
        and len(edit.path.steps) == 4
        and edit.path.steps[0] == FieldStep("segments")
        and edit.path.steps[2:] == (FieldStep("segment"), FieldStep("name"))
        for edit in edits
    )


def _renames_a_sub_location_beside_its_properties(edits: Sequence[Edit]) -> bool:
    places = ("zscaler", "config", "subLocations")
    renamed = {
        edit.path.steps[3]
        for edit in edits
        if isinstance(edit, Set)
        and len(edit.path.steps) == 5
        and edit.path.steps[:3] == tuple(FieldStep(p) for p in places)
        and edit.path.steps[4] == FieldStep("name")
    }
    return any(
        len(edit.path.steps) > 5
        and edit.path.steps[3] in renamed
        and edit.path.steps[4] == FieldStep("gwProperties")
        for edit in edits
    )


def _applied(
    root: Object, edits: tuple[Edit, ...], raw: Json, scope: Scope
) -> Json | None:
    try:
        return apply(root, edits, raw, scope)
    except EditError:
        return None


@pytest.mark.parametrize(("module", "layer", "rules"), CASES)
@PROPERTY_SETTINGS
@given(data=st.data())
def test_s1_edits_applied_by_the_vco_are_all_held(
    module: str, layer: Layer, rules: Rules, data: st.DataObject
) -> None:
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer, module)
    raw, wanted = data.draw(raw_and_edits(root))
    edits = diff(root, raw, wanted, scope, rules)
    assume(not _renames_segments(edits))
    sent = apply(root, edits, raw, scope)
    judged()
    found = check(root, edits, sent, sent, scope)
    assert found.lost == ()
    assert found.server == ()
    assert found.ok
    assert len(found.held) + len(found.left_out) == len(edits)
    event(f"edits: {min(len(edits), 3)}")


@pytest.mark.parametrize(("module", "layer"), SCOPES)
@PROPERTY_SETTINGS
@given(data=st.data())
def test_s1_an_edit_left_out_of_stored_is_lost(
    module: str, layer: Layer, data: st.DataObject
) -> None:
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer, module)
    raw, wanted = data.draw(raw_and_edits(root))
    edits = diff(root, raw, wanted, scope)
    assume(not _positional(edits) and not _replaces(edits) and not _moves(edits))
    assume(not _renames_a_sub_location_beside_its_properties(edits))
    sent = apply(root, edits, raw, scope)
    droppable: list[tuple[int, Json]] = []
    for index in range(len(edits)):
        stored = _applied(root, (*edits[:index], *edits[index + 1 :]), raw, scope)
        if stored is not None and not same_json(stored, sent):
            droppable.append((index, stored))
    assume(droppable)
    index, stored = data.draw(st.sampled_from(droppable))
    judged()
    found = check(root, edits, sent, stored, scope)
    assert [(type(e), e.path) for e in found.lost] == [
        (type(edits[index]), edits[index].path)
    ]
    assert not found.ok
    event(f"edits: {min(len(edits), 3)}")
