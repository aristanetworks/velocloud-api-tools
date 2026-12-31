from collections.abc import Mapping
from typing import Final

import pytest
from pyvelo.core.json import (
    ABSENT,
    Json,
    JsonPath,
    JsonScalar,
    Value,
    is_dict,
    is_list,
    json_leaves,
    json_nodes,
    json_pairs,
    json_strings,
    map_nodes,
    map_scalars,
    merged,
    path_text,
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


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ((), ""),
        (("a", "b", 0, "c"), "a.b[0].c"),
        ((1, "a"), "[1].a"),
    ],
)
def test_a_path_is_written_with_points_and_positions(path: JsonPath, text: str) -> None:
    assert path_text(path) == text


def test_the_names_of_a_path_are_written_as_the_caller_says() -> None:
    assert path_text(("a", 0, "b"), name=str.upper) == "A[0].B"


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


def test_a_container_is_changed_after_what_is_in_it() -> None:
    def change(at: JsonPath, node: Json) -> Json:
        if is_dict(node):
            return {key: item for key, item in node.items() if item is not None}
        return node if is_list(node) else None if node == 0 else [*at]

    value: Json = {"a": 0, "b": [0, {"c": 0, "d": 1}], "e": {"f": 0}}
    assert map_nodes(value, change, at=("top",)) == {
        "b": [None, {"d": ["top", "b", 1, "d"]}],
        "e": {},
    }
    assert value == {"a": 0, "b": [0, {"c": 0, "d": 1}], "e": {"f": 0}}


def test_two_values_are_paired_at_each_path_that_both_reach() -> None:
    a: Json = {"x": {"y": 1}, "only": {"in": "a"}, "l": [1, [2], 3]}
    b: Json = {"new": None, "l": [1, 5], "x": {"y": 1.5, "z": {}}}
    assert list(json_pairs(a, b, at=("top",))) == [
        (("top",), a, b),
        (("top", "x"), {"y": 1}, {"y": 1.5, "z": {}}),
        (("top", "x", "y"), 1, 1.5),
        (("top", "x", "z"), ABSENT, {}),
        (("top", "only"), {"in": "a"}, ABSENT),
        (("top", "l"), [1, [2], 3], [1, 5]),
        (("top", "l", 0), 1, 1),
        (("top", "l", 1), [2], 5),
        (("top", "l", 2), 3, ABSENT),
        (("top", "new"), ABSENT, None),
    ]


@pytest.mark.parametrize(
    ("a", "b"), [({"a": 1}, [1]), ({"a": 1}, None), ([1], "x"), (ABSENT, {"a": 1})]
)
def test_two_values_of_different_kinds_are_one_pair(a: Value, b: Value) -> None:
    assert list(json_pairs(a, b)) == [((), a, b)]


TOP: Final[Mapping[str, Json]] = {
    "own": 1,
    "null": None,
    "list": [1],
    "in": {"b": 2, "own": {}},
    "kind": {"a": 1},
}
BASE: Final[Mapping[str, Json]] = {
    "new": {"n": [0]},
    "in": {"a": 0, "b": 0},
    "list": [7, 8],
    "null": {"a": 0},
    "kind": 5,
}


def test_the_upper_of_two_merged_objects_wins_and_the_lower_fills_it() -> None:
    result = merged(TOP, BASE)
    assert result == {
        "own": 1,
        "null": None,
        "list": [1],
        "in": {"b": 2, "own": {}, "a": 0},
        "kind": {"a": 1},
        "new": {"n": [0]},
    }
    assert [*result] == [*TOP, "new"]


def test_a_merge_can_keep_only_the_keys_of_the_lower_object() -> None:
    result = merged(TOP, BASE, only_base_keys=True)
    assert result == {
        "new": {"n": [0]},
        "in": {"a": 0, "b": 2},
        "list": [1],
        "null": None,
        "kind": {"a": 1},
    }
    assert [*result] == [*BASE]


def test_a_merge_shares_nothing_with_either_object() -> None:
    held: list[Json] = [1]
    inner: list[Json] = [2]
    result = merged({"a": {"held": held}}, {"a": {"inner": inner}, "b": {"i": inner}})
    held.append("later")
    inner.append("later")
    assert result == {"a": {"held": [1], "inner": [2]}, "b": {"i": [2]}}
