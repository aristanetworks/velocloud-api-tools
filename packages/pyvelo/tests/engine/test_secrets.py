from typing import Annotated

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import Field as ModelField
from pyvelo.client.models.configuration import WanData
from pyvelo.core import VcoModel
from pyvelo.core.fields import Secret
from pyvelo.core.rebase import Path
from pyvelo.core.secrets import hide_secrets
from pyvelo.engine.json import Json, copy_json, same_json
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, Field, List, Object, schema_of
from pyvelo.engine.secrets import MASK, is_mask, is_secret, masked

from .schema_support import reachable_classes
from .strategies import PROPERTY_SETTINGS

UNSCOPED = Scope()


class Holder(VcoModel):
    password: Annotated[str, Secret()] = ""
    note: str = ""


class Outer(VcoModel):
    items: list[Holder] = ModelField(default_factory=list)
    by_name: dict[str, Holder] = ModelField(default_factory=dict)


OUTER = schema_of(Outer)


def _secret_holder() -> tuple[Object, Field]:
    return next(
        (schema_of(cls), field)
        for cls in reachable_classes(tuple(MODULE_ROOTS.values()))
        for field in schema_of(cls).fields
        if is_secret(field)
    )


def _secret_in_items() -> tuple[Object, Field, Field]:
    return next(
        (schema_of(cls), field, secret)
        for cls in reachable_classes(tuple(MODULE_ROOTS.values()))
        for field in schema_of(cls).fields
        if isinstance(field.node, List) and isinstance(field.node.item, Object)
        for secret in field.node.item.fields
        if is_secret(secret)
    )


def test_masked_hides_a_secret_and_nothing_else() -> None:
    root, secret = _secret_holder()
    value: dict[str, Json] = {secret.wire: "hunter2", "__other": {"a": [1, "x"]}}
    before = copy_json(value)
    out = masked(root, value, UNSCOPED)
    assert isinstance(out, dict)
    assert out[secret.wire] == MASK
    assert same_json(value, before)
    rest = {k: v for k, v in out.items() if k != secret.wire}
    assert same_json(rest, {k: v for k, v in value.items() if k != secret.wire})


def test_masked_leaves_null_as_null() -> None:
    root, secret = _secret_holder()
    value: dict[str, Json] = {secret.wire: None}
    assert same_json(masked(root, value, UNSCOPED), value)


def test_masked_walks_into_list_items() -> None:
    root, field, secret = _secret_in_items()
    value: dict[str, Json] = {field.wire: [{secret.wire: "a"}, {secret.wire: None}]}
    assert same_json(
        masked(root, value, UNSCOPED),
        {field.wire: [{secret.wire: MASK}, {secret.wire: None}]},
    )


def test_is_mask_is_exactly_the_mask() -> None:
    assert is_mask(MASK)
    assert not is_mask("**")
    assert not is_mask(None)
    assert not is_secret(None)


def test_an_object_where_a_list_is_declared_is_read_both_ways() -> None:
    value: Json = {"networks": {"ispKey": "hunter2", "name": "a"}}
    assert masked(schema_of(WanData), value, UNSCOPED) == {
        "networks": {"ispKey": MASK, "name": "a"}
    }
    items: Json = {"items": {"x": {"password": "a", "note": "n"}, "password": "b"}}
    assert masked(OUTER, items, UNSCOPED) == {
        "items": {"x": {"password": MASK, "note": "n"}, "password": MASK}
    }


def test_a_list_where_a_map_is_declared_is_read_both_ways() -> None:
    value: Json = {"byName": [{"password": "a"}, {"k": {"password": "b"}}, 1]}
    assert masked(OUTER, value, UNSCOPED) == {
        "byName": [{"password": MASK}, {"k": {"password": MASK}}, 1]
    }


def test_an_entry_that_is_no_object_is_read_as_a_field() -> None:
    value: Json = {"byName": {"password": "a", "note": "n", "k": {"password": "b"}}}
    assert masked(OUTER, value, UNSCOPED) == {
        "byName": {"password": MASK, "note": "n", "k": {"password": MASK}}
    }


@pytest.mark.parametrize(
    "value",
    [
        {"items": {"x": {"password": "a"}, "password": "b", "note": "n"}},
        {"byName": [{"password": "a"}, {"k": {"password": "b"}}]},
        {"byName": {"password": "a", "k": {"password": "b"}, "note": 3}},
        {"items": [{"password": "a"}], "byName": {"k": {"password": "c"}}},
        {"byName": {"k": [{"password": "a"}]}},
        {"byName": [[{"password": "a"}]]},
        {"byName": [{"k": [{"password": "a"}]}]},
        {"items": {"x": [{"password": "a"}]}},
        {"items": [[{"password": "a"}]]},
    ],
)
def test_the_mask_falls_where_the_old_one_does(value: dict[str, Json]) -> None:
    assert masked(OUTER, value, UNSCOPED) == hide_secrets(Outer, Path(()), value)


KEYS = st.sampled_from(["password", "note", "items", "byName", "k", "x"])
LEAVES = st.one_of(
    st.text(alphabet="abc", max_size=3), st.integers(0, 9), st.booleans()
)
MISSHAPEN = st.recursive(
    LEAVES,
    lambda inner: st.one_of(
        st.lists(inner, max_size=3), st.dictionaries(KEYS, inner, max_size=4)
    ),
    max_leaves=16,
)


@PROPERTY_SETTINGS
@given(st.dictionaries(KEYS, MISSHAPEN, max_size=3))
def test_a_misshapen_value_is_masked_as_the_old_mask_does(
    value: dict[str, Json],
) -> None:
    assert masked(OUTER, value, UNSCOPED) == hide_secrets(Outer, Path(()), value)
