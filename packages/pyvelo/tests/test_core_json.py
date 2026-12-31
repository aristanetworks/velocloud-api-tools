from typing import Final

import pytest
from pyvelo.core.json import (
    Json,
    JsonPath,
    JsonScalar,
    json_leaves,
    json_nodes,
    json_strings,
    map_scalars,
)

NESTED: Final[Json] = {
    "a": 1,
    "b": [None, {"c": "x"}, []],
    "d": {},
    "e": {"f": [["y"]]},
}


def test_every_value_comes_with_its_path_after_the_container_it_is_in() -> None:
    value: Json = {"a": [1, {"b": None}], "c": {}}
    assert list(json_nodes(value, at=("top",))) == [
        (("top",), value),
        (("top", "a"), [1, {"b": None}]),
        (("top", "a", 0), 1),
        (("top", "a", 1), {"b": None}),
        (("top", "a", 1, "b"), None),
        (("top", "c"), {}),
    ]


def test_each_scalar_and_empty_container_is_a_leaf_with_its_path() -> None:
    assert list(json_leaves(NESTED)) == [
        (("a",), 1),
        (("b", 0), None),
        (("b", 1, "c"), "x"),
        (("b", 2), []),
        (("d",), {}),
        (("e", "f", 0, 0), "y"),
    ]


@pytest.mark.parametrize("value", [None, "x", 0, [], {}])
def test_a_value_with_nothing_in_it_is_its_own_leaf(value: Json) -> None:
    assert list(json_leaves(value)) == [((), value)]


def test_the_strings_of_a_value_are_those_among_its_leaves() -> None:
    assert list(json_strings(NESTED)) == ["x", "y"]


def test_each_scalar_is_changed_with_its_path_known() -> None:
    def change(at: JsonPath, scalar: JsonScalar) -> Json:
        return [*at, scalar]

    assert map_scalars(NESTED, change, at=("top",)) == {
        "a": ["top", "a", 1],
        "b": [["top", "b", 0, None], {"c": ["top", "b", 1, "c", "x"]}, []],
        "d": {},
        "e": {"f": [[["top", "e", "f", 0, 0, "y"]]]},
    }


def test_changing_scalars_leaves_the_value_itself_alone() -> None:
    inner: list[Json] = []
    value: dict[str, Json] = {"a": inner, "b": "x"}
    changed = map_scalars(value, lambda _, scalar: scalar)
    assert changed == value
    inner.append("later")
    assert changed == {"a": [], "b": "x"}
