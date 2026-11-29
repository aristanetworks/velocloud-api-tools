from typing import get_args

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pyvelo.engine.diff import Rules, apply, diff
from pyvelo.engine.json import Json, copy_json, is_dict, is_list, same_json
from pyvelo.engine.normalize import normalize
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of

from .generate import Chooser, generate
from .mutate import edit
from .strategies import PROPERTY_SETTINGS, documents, documents_and_edits

LAWS = settings(
    PROPERTY_SETTINGS,
    suppress_health_check=[
        *PROPERTY_SETTINGS.suppress_health_check,
        HealthCheck.large_base_example,
    ],
)

SCOPES = [
    pytest.param(module, layer, id=f"{module}-{layer}")
    for module in MODULE_ROOTS
    for layer in get_args(Layer.__value__)
]


def strip_extras(value: Json) -> Json:
    if is_dict(value):
        return {
            key: strip_extras(item)
            for key, item in value.items()
            if not key.startswith("__extra_")
        }
    if is_list(value):
        return [strip_extras(item) for item in value]
    return value


def _raw_and_edit(root: Object, rng: Chooser) -> tuple[Json, Json]:
    raw = generate(root, rng, extras=True)
    return raw, edit(root, strip_extras(raw), rng)


def raw_and_edits(root: Object) -> st.SearchStrategy[tuple[Json, Json]]:
    return st.randoms(use_true_random=False).map(lambda rng: _raw_and_edit(root, rng))


def _setup(module: str, layer: Layer) -> tuple[Object, Scope]:
    return schema_of(MODULE_ROOTS[module]), Scope(layer, module)


@pytest.mark.parametrize(("module", "layer"), SCOPES)
@LAWS
@given(data=st.data())
def test_w1_no_edit_changes_nothing(
    module: str, layer: Layer, data: st.DataObject
) -> None:
    root, scope = _setup(module, layer)
    r = data.draw(documents(root))
    kept = copy_json(r)
    assert same_json(apply(root, (), r, scope), r)
    assert same_json(r, kept)


@pytest.mark.parametrize(("module", "layer"), SCOPES)
@pytest.mark.parametrize("rules", get_args(Rules.__value__))
@LAWS
@given(data=st.data())
def test_d1_a_value_has_no_difference_with_itself(
    module: str, layer: Layer, rules: Rules, data: st.DataObject
) -> None:
    root, scope = _setup(module, layer)
    a = data.draw(documents(root))
    assert diff(root, a, a, scope, rules) == ()


@pytest.mark.parametrize(("module", "layer"), SCOPES)
@LAWS
@given(data=st.data())
def test_d2_exact_applying_the_difference_gives_the_other_value(
    module: str, layer: Layer, data: st.DataObject
) -> None:
    root, scope = _setup(module, layer)
    a, b = data.draw(documents_and_edits(root))
    assert same_json(apply(root, diff(root, a, b, scope, "exact"), a, scope), b)


@pytest.mark.parametrize(("module", "layer"), SCOPES)
@LAWS
@given(data=st.data())
def test_d2_vco_applying_the_difference_leaves_no_difference(
    module: str, layer: Layer, data: st.DataObject
) -> None:
    root, scope = _setup(module, layer)
    a, b = data.draw(documents_and_edits(root))
    applied = apply(root, diff(root, a, b, scope), a, scope)
    assert diff(root, applied, b, scope) == ()


@pytest.mark.parametrize(("module", "layer"), SCOPES)
@LAWS
@given(data=st.data())
def test_d3_applying_to_the_raw_value_touches_only_the_edits(
    module: str, layer: Layer, data: st.DataObject
) -> None:
    root, scope = _setup(module, layer)
    r, b = data.draw(raw_and_edits(root))
    a = strip_extras(r)
    edits = diff(root, a, b, scope, "exact")
    result = apply(root, edits, r, scope)
    assert same_json(strip_extras(result), strip_extras(b))
    if not edits:
        assert same_json(result, r)


@pytest.mark.parametrize(("module", "layer"), SCOPES)
@LAWS
@given(data=st.data())
def test_d4_a_value_and_its_normal_form_do_not_differ(
    module: str, layer: Layer, data: st.DataObject
) -> None:
    root, scope = _setup(module, layer)
    a = data.draw(documents(root))
    assert diff(root, a, normalize(root, a, scope), scope) == ()
