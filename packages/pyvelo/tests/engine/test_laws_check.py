from collections.abc import Sequence
from typing import get_args

import pytest
from hypothesis import assume, event, given
from hypothesis import strategies as st
from pyvelo.engine.check import check, followed
from pyvelo.engine.diff import (
    Add,
    Edit,
    EditError,
    Locator,
    Move,
    Remove,
    Rules,
    Set,
    apply,
    diff,
)
from pyvelo.engine.json import Json, is_list, same_json
from pyvelo.engine.pairing import index_of, key_of
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import MODULE_ROOTS, List, Object, schema_of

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


def _list_of(edit: Edit) -> Path | None:
    if isinstance(edit, Add):
        return edit.path
    if isinstance(edit, Move | Remove):
        return Path(edit.path.steps[:-1])
    return None


def _item_of(locator: Locator, edit: Edit, scope: Scope) -> Path | None:
    listing = _list_of(edit)
    if listing is None or not isinstance(edit, Add | Remove):
        return None
    place, items = locator.place_at(listing), locator.value_at(listing)
    if place is None or not isinstance(place.node, List) or not is_list(items):
        return None
    key = key_of(place, edit.item, scope)
    if key is None:
        return None
    if index_of(place, items, key, scope) is None:
        return listing
    return listing.child(ItemStep(key))


def _judged_whole(
    root: Object, edits: Sequence[Edit], sent: Json, scope: Scope
) -> set[Path]:
    locator = Locator(root, sent, scope)
    added = {_item_of(locator, edit, scope) for edit in edits if isinstance(edit, Add)}
    removed = {
        _item_of(locator, edit, scope) for edit in edits if isinstance(edit, Remove)
    }
    whole = {item for item in added & removed if item is not None}
    for edit in edits:
        listing = _list_of(edit)
        if listing is None:
            continue
        place = locator.place_at(listing)
        if (
            isinstance(edit, Move)
            or isinstance(edit.path.steps[-1], AtStep)
            or (isinstance(edit, Add) and isinstance(edit.after, AtStep))
            or (
                isinstance(edit, Add)
                and place is not None
                and isinstance(place.node, List)
                and key_of(place, edit.item, scope) is None
            )
        ):
            whole.add(listing)
    return whole


def _reach(locator: Locator, edit: Edit, scope: Scope) -> Path:
    item = _item_of(locator, edit, scope) if isinstance(edit, Add) else None
    return edit.path if item is None else item


def _within(listing: Path, path: Path) -> bool:
    return path.steps[: len(listing.steps)] == listing.steps


def _renames_segments(edits: Sequence[Edit]) -> bool:
    return any(
        isinstance(edit, Set)
        and len(edit.path.steps) == 4
        and edit.path.steps[0] == FieldStep("segments")
        and edit.path.steps[2:] == (FieldStep("segment"), FieldStep("name"))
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
    raw, wanted = data.draw(raw_and_edits(root, layer=layer))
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
    raw, wanted = data.draw(raw_and_edits(root, layer=layer))
    edits = diff(root, raw, wanted, scope)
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
    dropped = followed(root, edits, sent, stored, scope)[index]
    lost = [(type(e), e.path) for e in found.lost]
    assert (type(dropped), dropped.path) in lost
    locator = Locator(root, sent, scope)
    whole = [
        listing
        for listing in _judged_whole(root, edits, sent, scope)
        if _within(listing, _reach(locator, dropped, scope))
    ]
    others = [
        e for e in found.lost if (type(e), e.path) != (type(dropped), dropped.path)
    ]
    if others:
        event("a list without item identity, reordered or given new IDs, judged whole")
    assert all(
        any(_within(listing, _reach(locator, e, scope)) for listing in whole)
        for e in others
    )
    assert not found.ok
    event(f"edits: {min(len(edits), 3)}")
