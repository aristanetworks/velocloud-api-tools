import pytest
from pydantic import ValidationError
from pyvelo.core import (
    All,
    Any_,
    Condition,
    F,
    S,
    SortKey,
    iter_conditions,
    parse_filter,
    parse_sort,
)

BUILT = F.edge_id.in_([42, 43]) & (F.isp.contains("Comcast") | (F.isp == "AT&T"))
DATA = {
    "all": [
        {"field": "edge_id", "op": "in", "value": [42, 43]},
        {
            "any": [
                {"field": "isp", "op": "contains", "value": "Comcast"},
                {"field": "isp", "op": "==", "value": "AT&T"},
            ]
        },
    ]
}


def test_builder_builds_the_data_form() -> None:
    assert BUILT.model_dump(by_alias=True) == DATA
    assert parse_filter(DATA) == BUILT


def test_parse_filter_accepts_a_filter() -> None:
    assert parse_filter(BUILT) is BUILT


def test_and_flattens() -> None:
    a, b, c = F.a == 1, F.b == 2, F.c == 3
    for joined in ((a & b) & c, a & (b & c), a & b & c):
        assert isinstance(joined, All)
        assert joined.all == [a, b, c]


def test_or_flattens() -> None:
    a, b, c = F.a == 1, F.b == 2, F.c == 3
    for joined in ((a | b) | c, a | (b | c)):
        assert isinstance(joined, Any_)
        assert joined.any == [a, b, c]


def test_and_does_not_flatten_an_any() -> None:
    a, b, c = F.a == 1, F.b == 2, F.c == 3
    joined = a & (b | c)
    assert isinstance(joined, All)
    assert [type(child) for child in joined.all] == [Condition, Any_]


@pytest.mark.parametrize(
    ("op", "value"),
    [
        ("in", []),
        ("in", 1),
        ("not_in", []),
        ("not_in", "x"),
        ("between", [1]),
        ("between", [1, 2, 3]),
        ("between", 1),
        ("is_null", 1),
        ("is_not_null", [1]),
        ("==", [1]),
        ("==", None),
        ("==", {"a": 1}),
        ("contains", ["a"]),
        ("in", [[1]]),
    ],
)
def test_value_rules_refuse(op: str, value: object) -> None:
    with pytest.raises(ValidationError):
        Condition.model_validate({"field": "x", "op": op, "value": value})


@pytest.mark.parametrize("value", [[90, 10], [2.5, 1], ["b", "a"]])
def test_between_refuses_high_before_low(value: list[object]) -> None:
    with pytest.raises(ValidationError, match="low end first"):
        Condition.model_validate({"field": "x", "op": "between", "value": value})


@pytest.mark.parametrize(
    ("op", "value"),
    [
        ("in", [1]),
        ("not_in", ["a", "b"]),
        ("between", [1, 5]),
        ("is_null", None),
        ("is_not_null", None),
        ("between", [5, 5]),
        ("between", ["a", "b"]),
        ("between", [10, "a"]),
        ("==", 0),
        ("==", False),
        ("starts_with", "a"),
        (">=", 1.5),
    ],
)
def test_value_rules_accept(op: str, value: object) -> None:
    condition = Condition.model_validate({"field": "x", "op": op, "value": value})
    assert condition.value == value


def test_null_operators_take_no_value_in_the_builder() -> None:
    assert F.x.is_null() == Condition(field="x", op="is_null")
    assert F.x.is_not_null() == Condition(field="x", op="is_not_null")


def test_builder_methods_cover_every_operator() -> None:
    ref = F.x
    built = [
        ref == 1,
        ref != 1,
        ref > 1,
        ref >= 1,
        ref < 1,
        ref <= 1,
        ref.in_([1]),
        ref.not_in([1]),
        ref.contains("a"),
        ref.not_contains("a"),
        ref.starts_with("a"),
        ref.not_starts_with("a"),
        ref.ends_with("a"),
        ref.not_ends_with("a"),
        ref.is_null(),
        ref.is_not_null(),
        ref.between(1, 2),
    ]
    assert [condition.op for condition in built] == [
        "==",
        "!=",
        ">",
        ">=",
        "<",
        "<=",
        "in",
        "not_in",
        "contains",
        "not_contains",
        "starts_with",
        "not_starts_with",
        "ends_with",
        "not_ends_with",
        "is_null",
        "is_not_null",
        "between",
    ]
    assert built[-1].value == [1, 2]


def test_builder_refuses_a_list_under_equals_at_build_time() -> None:
    with pytest.raises(ValidationError):
        _ = F.x == [1, 2]


def test_unknown_op_refused_naming_ops() -> None:
    with pytest.raises(ValidationError) as caught:
        parse_filter({"field": "x", "op": "is", "value": 1})
    assert "==" in str(caught.value)


def test_unknown_key_refused() -> None:
    with pytest.raises(ValidationError):
        parse_filter({"field": "x", "op": "==", "value": 1, "extra": 1})


def test_empty_groups_refused() -> None:
    with pytest.raises(ValidationError):
        parse_filter({"all": []})
    with pytest.raises(ValidationError):
        parse_filter({"any": []})


def test_parse_filter_refuses_a_non_filter() -> None:
    with pytest.raises(ValidationError):
        parse_filter("edge_id == 1")


def test_nesting_has_no_fixed_depth() -> None:
    data: dict[str, object] = {"field": "x", "op": "==", "value": 1}
    for kind in ("all", "any") * 4:
        data = {kind: [data]}
    assert parse_filter(data).model_dump() == data


def test_filters_are_frozen() -> None:
    condition = F.x == 1
    with pytest.raises(ValidationError):
        condition.field = "y"  # pyright: ignore[reportAttributeAccessIssue]


def test_iter_conditions_walks_in_order() -> None:
    conditions = list(iter_conditions(BUILT))
    assert [(c.field, c.op) for c in conditions] == [
        ("edge_id", "in"),
        ("isp", "contains"),
        ("isp", "=="),
    ]
    single = F.x == 1
    assert list(iter_conditions(single)) == [single]


def test_sort_form() -> None:
    sort = [S.edge_name.asc(), S.total_flaps.desc()]
    assert [key.model_dump() for key in sort] == [
        {"field": "edge_name", "dir": "asc"},
        {"field": "total_flaps", "dir": "desc"},
    ]
    assert parse_sort([key.model_dump() for key in sort]) == sort


def test_sort_dir_defaults_to_asc_and_refuses_others() -> None:
    assert parse_sort([{"field": "x"}]) == [SortKey(field="x")]
    with pytest.raises(ValidationError):
        parse_sort([{"field": "x", "dir": "up"}])


def test_parse_sort_refuses_a_non_list() -> None:
    with pytest.raises(ValidationError):
        parse_sort({"field": "x"})


def test_builder_refuses_private_names() -> None:
    with pytest.raises(AttributeError):
        F._x  # noqa: B018
    with pytest.raises(AttributeError):
        S.__x__  # noqa: B018


def test_between_compares_times_by_instant() -> None:
    F.last_updated.between("2026-12-01T10:00:00+05:00", "2026-12-01T06:00:00Z")
    with pytest.raises(ValidationError, match="low end first"):
        F.last_updated.between("2026-12-01T06:00:00Z", "2026-12-01T10:00:00+05:00")


def test_condition_value_refuses_objects() -> None:
    with pytest.raises(ValidationError):
        Condition(field="isp", op="==", value={"a": 1})  # pyright: ignore[reportArgumentType]
