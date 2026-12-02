from collections.abc import Iterator
from itertools import count
from typing import get_args

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pyvelo.engine.diff import Remove, Replace, Rules, Set, apply, diff
from pyvelo.engine.json import Json, Value, copy_json, is_dict, is_list, same_json
from pyvelo.engine.normalize import normalize
from pyvelo.engine.pairing import value_at
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of

from .laws import judged
from .schema_support import stated_defaults
from .strategies import (
    LAW_MODULES,
    PROPERTY_SETTINGS,
    documents,
    documents_and_edits,
    raw_and_edits,
    strip_extras,
)

SCOPES = [
    pytest.param(module, layer, id=f"{module}-{layer}")
    for module in LAW_MODULES
    for layer in get_args(Layer.__value__)
]

_TAG = "__tag_"


def _tag_extras(value: Json, tags: Iterator[int]) -> Json:
    if is_dict(value):
        return {
            key: f"{_TAG}{next(tags)}"
            if key.startswith("__extra_")
            else _tag_extras(item, tags)
            for key, item in value.items()
        }
    if is_list(value):
        return [_tag_extras(item, tags) for item in value]
    return value


def _tags(value: Value) -> set[str]:
    if is_dict(value):
        return {tag for item in value.values() for tag in _tags(item)}
    if is_list(value):
        return {tag for item in value for tag in _tags(item)}
    return {value} if isinstance(value, str) and value.startswith(_TAG) else set()


def _setup(module: str, layer: Layer) -> tuple[Object, Scope]:
    return schema_of(MODULE_ROOTS[module]), Scope(layer, module)


@pytest.mark.parametrize(("module", "layer"), SCOPES)
@PROPERTY_SETTINGS
@given(data=st.data())
def test_w1_no_edit_changes_nothing(
    module: str, layer: Layer, data: st.DataObject
) -> None:
    root, scope = _setup(module, layer)
    r = data.draw(documents(root))
    kept = copy_json(r)
    judged()
    assert same_json(apply(root, (), r, scope), r)
    assert same_json(r, kept)


@pytest.mark.parametrize(("module", "layer"), SCOPES)
@pytest.mark.parametrize("rules", get_args(Rules.__value__))
@PROPERTY_SETTINGS
@given(data=st.data())
def test_d1_a_value_has_no_difference_with_itself(
    module: str, layer: Layer, rules: Rules, data: st.DataObject
) -> None:
    root, scope = _setup(module, layer)
    a = data.draw(documents(root))
    judged()
    assert diff(root, a, a, scope, rules) == ()


@pytest.mark.parametrize(("module", "layer"), SCOPES)
@PROPERTY_SETTINGS
@given(data=st.data())
def test_d2_exact_applying_the_difference_gives_the_other_value(
    module: str, layer: Layer, data: st.DataObject
) -> None:
    root, scope = _setup(module, layer)
    a, b = data.draw(documents_and_edits(root))
    judged()
    assert same_json(apply(root, diff(root, a, b, scope, "exact"), a, scope), b)


@pytest.mark.parametrize(("module", "layer"), SCOPES)
@PROPERTY_SETTINGS
@given(data=st.data())
def test_d2_vco_applying_the_difference_leaves_no_difference(
    module: str, layer: Layer, data: st.DataObject
) -> None:
    root, scope = _setup(module, layer)
    a, b = data.draw(documents_and_edits(root))
    applied = apply(root, diff(root, a, b, scope), a, scope)
    judged()
    assert diff(root, applied, b, scope) == ()


@pytest.mark.parametrize(("module", "layer"), SCOPES)
@PROPERTY_SETTINGS
@given(data=st.data())
def test_d3_applying_to_the_raw_value_touches_only_the_edits(
    module: str, layer: Layer, data: st.DataObject
) -> None:
    root, scope = _setup(module, layer)
    raw, b = data.draw(raw_and_edits(root))
    r = _tag_extras(raw, count())
    a = strip_extras(r)
    edits = diff(root, a, b, scope, "exact")
    result = apply(root, edits, r, scope)
    judged()
    assert same_json(strip_extras(result), b)
    if not edits:
        assert same_json(result, r)
    current = r
    for edit in edits:
        target = (
            value_at(root, current, edit.path, scope=scope)
            if isinstance(edit, Set | Replace | Remove)
            else None
        )
        after = apply(root, (edit,), current, scope)
        assert _tags(current) - _tags(after) <= _tags(target)
        current = after
    assert same_json(current, result)


@pytest.mark.parametrize(("module", "layer"), SCOPES)
@PROPERTY_SETTINGS
@given(data=st.data())
def test_d4_a_value_and_its_normal_form_do_not_differ(
    module: str, layer: Layer, data: st.DataObject
) -> None:
    root, scope = _setup(module, layer)
    a = data.draw(documents(root))
    judged()
    assert diff(root, a, normalize(root, a, scope), scope) == ()


@pytest.mark.parametrize("layer", get_args(Layer.__value__))
def test_stating_a_default_is_no_difference(layer: Layer) -> None:
    changed = [
        (scope.module, obj.cls.__name__, wire)
        for scope, obj, wire, default in stated_defaults(layer)
        if diff(obj, {wire: default}, {}, scope)
        or diff(obj, {}, {wire: default}, scope)
    ]
    assert changed == []
