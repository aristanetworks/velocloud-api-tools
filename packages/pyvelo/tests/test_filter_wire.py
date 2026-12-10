import pytest
from pydantic import TypeAdapter, ValidationError
from pyvelo.client import FilterError
from pyvelo.client.filters.wire import LINK_INSIGHTS_WIRE, TreeWire, filter_depth
from pyvelo.core.base import (
    TREE_MAX_DEPTH,
    ApiFilterTree,
    ApiTreeAnd,
    ApiTreeFilter,
    tree_depth,
)
from pyvelo.core.filters import All, Any_, Condition, F, Filter

_TREE = TypeAdapter(ApiFilterTree)


def _encoded(filter_: Filter) -> dict[str, object]:
    return LINK_INSIGHTS_WIRE.encode(filter_).model_dump(by_alias=True)


def _nested(depth: int) -> Filter:
    node: Filter = F.a == "x"
    for _ in range(depth - 1):
        node = Any_(any=[node, F.b == "y"]) if _ % 2 else All(all=[node, F.b == "y"])
    return node


def test_tree_encodes_nested_groups() -> None:
    filter_ = All(all=[F.a == "x", Any_(any=[F.b.in_(["p", "q"]), F.c >= 3])])
    assert _encoded(filter_) == {
        "and": [
            {"field": "a", "operator": "is", "value": "x"},
            {
                "or": [
                    {"field": "b", "operator": "in", "value": ["p", "q"]},
                    {"field": "c", "operator": "greaterOrEquals", "value": 3},
                ]
            },
        ]
    }


def test_single_condition_is_a_bare_leaf() -> None:
    assert _encoded(F.a != "x") == {
        "field": "a",
        "operator": "isNot",
        "value": "x",
    }


def test_single_child_groups_are_unwrapped() -> None:
    filter_ = All(all=[Any_(any=[F.a.contains("x")])])
    assert _encoded(filter_) == {
        "field": "a",
        "operator": "contains",
        "value": "x",
    }


def test_between_becomes_two_bounds() -> None:
    assert _encoded(F.a.between(1, 5)) == {
        "and": [
            {"field": "a", "operator": "greaterOrEquals", "value": 1},
            {"field": "a", "operator": "lesserOrEquals", "value": 5},
        ]
    }


def test_between_in_an_all_merges_into_the_parent() -> None:
    filter_ = All(all=[F.b == "x", F.a.between(1, 5)])
    assert _encoded(filter_) == {
        "and": [
            {"field": "b", "operator": "is", "value": "x"},
            {"field": "a", "operator": "greaterOrEquals", "value": 1},
            {"field": "a", "operator": "lesserOrEquals", "value": 5},
        ]
    }


def test_between_in_an_any_is_wrapped() -> None:
    filter_ = Any_(any=[F.b == "x", F.a.between(1, 5)])
    assert _encoded(filter_) == {
        "or": [
            {"field": "b", "operator": "is", "value": "x"},
            {
                "and": [
                    {"field": "a", "operator": "greaterOrEquals", "value": 1},
                    {"field": "a", "operator": "lesserOrEquals", "value": 5},
                ]
            },
        ]
    }


def test_in_with_one_value_stays_in() -> None:
    assert _encoded(F.a.in_(["x"])) == {
        "field": "a",
        "operator": "in",
        "value": ["x"],
    }


def test_tree_wire_encodes_models() -> None:
    tree = LINK_INSIGHTS_WIRE.encode((F.isp == "A") & F.total_flaps.between(1, 5))
    assert isinstance(tree, ApiTreeAnd)
    assert [leaf.operator for leaf in tree.and_ if isinstance(leaf, ApiTreeFilter)] == [
        "is",
        "greaterOrEquals",
        "lesserOrEquals",
    ]


def test_tree_filter_refuses_unknown_operator() -> None:
    with pytest.raises(ValidationError):
        _ = ApiTreeFilter(field="isp", operator="nonsense", value="x")  # pyright: ignore[reportArgumentType]


def test_depth_20_is_carried_and_21_is_not() -> None:
    assert LINK_INSIGHTS_WIRE.carries(_nested(20))
    assert not LINK_INSIGHTS_WIRE.carries(_nested(21))


def test_encode_refuses_depth_21_naming_the_limit() -> None:
    with pytest.raises(FilterError, match="20"):
        _ = LINK_INSIGHTS_WIRE.encode(_nested(21))


def test_a_too_deep_filter_names_its_depth_and_the_limit() -> None:
    with pytest.raises(FilterError) as raised:
        _ = LINK_INSIGHTS_WIRE.encode(_nested(21))
    assert str(raised.value) == (
        "the filter nests 21 levels but the VCO takes at most 20: it would refuse "
        "the call, so use fewer nested groups"
    )


@pytest.mark.parametrize(
    "filter_",
    [
        F.a.between(1, 5),
        All(all=[F.b == "x", F.a.between(1, 5)]),
        All(all=[F.a.between(1, 5)]),
        Any_(any=[F.b == "x", F.a.between(1, 5)]),
        Any_(any=[F.a.between(1, 5)]),
        All(all=[Any_(any=[All(all=[F.a == "x"])])]),
        All(all=[Any_(any=[F.a == "x", All(all=[Any_(any=[F.b.between(1, 2)])])])]),
        _nested(7),
    ],
)
def test_filter_depth_matches_the_encoded_tree(filter_: Filter) -> None:
    assert filter_depth(filter_) == tree_depth(LINK_INSIGHTS_WIRE.encode(filter_))


def _wrapped(inner: Filter, layers: int) -> Filter:
    node = inner
    for index in range(layers):
        sibling = F.c == "z"
        node = Any_(any=[node, sibling]) if index % 2 == 0 else All(all=[node, sibling])
    return node


def test_a_wrapped_between_counts_its_extra_level() -> None:
    inner = Any_(any=[F.a.between(1, 5), F.b == "y"])
    assert LINK_INSIGHTS_WIRE.carries(_wrapped(inner, 17))
    assert not LINK_INSIGHTS_WIRE.carries(_wrapped(inner, 18))


def test_a_merged_between_adds_no_level() -> None:
    inner = All(all=[F.a.between(1, 5), F.b == "y"])
    assert LINK_INSIGHTS_WIRE.carries(_wrapped(inner, 18))
    assert not LINK_INSIGHTS_WIRE.carries(_wrapped(inner, 19))


@pytest.mark.parametrize(
    "condition",
    [
        F.a.starts_with("x"),
        F.a.not_starts_with("x"),
        F.a.ends_with("x"),
        F.a.not_ends_with("x"),
        F.a.is_null(),
        F.a.is_not_null(),
    ],
)
def test_ops_without_a_wire_name_are_not_carried(condition: Condition) -> None:
    assert not LINK_INSIGHTS_WIRE.carries(condition)
    assert not LINK_INSIGHTS_WIRE.carries(All(all=[F.b == "x", condition]))
    with pytest.raises(FilterError, match=condition.op):
        _ = LINK_INSIGHTS_WIRE.encode(condition)


def test_between_needs_both_bounds_in_the_wire_ops() -> None:
    wire = TreeWire({">=": "greaterOrEquals"})
    assert not wire.carries(F.a.between(1, 2))
    with pytest.raises(FilterError, match="between"):
        _ = wire.encode(F.a.between(1, 2))


def test_bool_values_are_not_carried() -> None:
    assert not LINK_INSIGHTS_WIRE.carries(F.a == True)  # noqa: E712
    with pytest.raises(FilterError, match="bool"):
        _ = LINK_INSIGHTS_WIRE.encode(F.a.in_([True]))


def test_a_null_test_is_not_carried_even_with_a_wire_name() -> None:
    wire = TreeWire({"is_null": "is"})
    assert not wire.carries(F.a.is_null())
    with pytest.raises(FilterError, match="no value"):
        _ = wire.encode(F.a.is_null())


def test_max_depth_is_configurable() -> None:
    wire = TreeWire({"==": "is"}, max_depth=2)
    assert wire.carries(All(all=[F.a == "x", F.b == "y"]))
    assert not wire.carries(All(all=[F.a == "x", Any_(any=[F.b == "y", F.c == "z"])]))


def test_max_depth_above_the_vco_limit_refused() -> None:
    assert LINK_INSIGHTS_WIRE.max_depth == TREE_MAX_DEPTH
    with pytest.raises(FilterError, match=f"at most {TREE_MAX_DEPTH}"):
        _ = TreeWire({"==": "is"}, max_depth=TREE_MAX_DEPTH + 1)


@pytest.mark.parametrize(
    "filter_",
    [
        F.a == "x",
        All(all=[F.a == "x", Any_(any=[F.b.in_([1, 2]), F.c.between(1.5, 2)])]),
        Any_(any=[F.a.not_contains("x"), F.b < 3]),
    ],
)
def test_the_wire_model_round_trips_the_encoded_tree(filter_: Filter) -> None:
    encoded = _encoded(filter_)
    model = _TREE.validate_python(encoded)
    assert _TREE.dump_python(model, by_alias=True) == encoded


def test_a_request_model_dumps_the_and_or_keys() -> None:
    model = _TREE.validate_python(
        {"or": [{"field": "a", "operator": "is", "value": "x"}]}
    )
    assert model.model_dump() == {  # pyright: ignore[reportAttributeAccessIssue]
        "or": [{"field": "a", "operator": "is", "value": "x"}]
    }


@pytest.mark.parametrize(
    "bad",
    [
        {"fieldName": "a", "operator": "is", "value": "x"},
        {"field": "a", "op": "is", "value": "x"},
        {"field": "a", "operator": "is", "value": "x", "extra": 1},
        {"field": "a", "operator": "is", "value": True},
        {"and": []},
        {"and": [{"field": "a", "operator": "is", "value": "x"}], "or": []},
    ],
)
def test_the_wire_model_refuses_what_the_vco_would_refuse(bad: object) -> None:
    with pytest.raises(ValidationError):
        _ = _TREE.validate_python(bad)


def test_the_wire_model_refuses_depth_21() -> None:
    node: object = {"field": "a", "operator": "is", "value": "x"}
    for _ in range(20):
        node = {"and": [node]}
    with pytest.raises(ValidationError, match="20"):
        _ = _TREE.validate_python(node)
    node = {"field": "a", "operator": "is", "value": "x"}
    for _ in range(19):
        node = {"and": [node]}
    _ = _TREE.validate_python(node)
