from enum import StrEnum
from typing import final

import pytest
from pyvelo.client import FilterError
from pyvelo.client.filters.spec import (
    Bool,
    EnumOf,
    Field,
    FilterSpec,
    IdOf,
    Number,
    Text,
    ValueType,
    client,
    param,
    server,
)
from pyvelo.core.filters import Condition, Filter, Op


class Color(StrEnum):
    RED = "RED"
    BLUE = "BLUE"


class _Wire:
    def encode(self, server: Filter) -> object:
        return server

    def carries(self, filter: Filter) -> bool:  # noqa: A002
        return isinstance(filter, Condition)


@final
class _Edge:
    def __init__(self, id: int, logical_id: str) -> None:  # noqa: A002
        self.id = id
        self.logical_id = logical_id


def _spec() -> FilterSpec:
    return FilterSpec(
        fields=(
            Field("name", Text, server("name")),
            Field("count", Number, client("stats.count")),
        ),
        wire=_Wire(),
    )


def test_field_lookup_refuses_naming_declared() -> None:
    spec = _spec()
    assert spec.field("name").name == "name"
    with pytest.raises(FilterError, match=r"'nope'.*name.*count"):
        spec.field("nope")


def test_ops_narrow_defaults() -> None:
    field = Field("name", Text, server("name"), ops=frozenset({"==", "contains"}))
    field.check_op("contains")
    with pytest.raises(FilterError, match=r"starts_with.*==.*contains"):
        field.check_op("starts_with")


def test_ops_outside_type_defaults_refused_at_declaration() -> None:
    with pytest.raises(FilterError, match=r"'>'"):
        Field("name", Text, server("name"), ops=frozenset({">"}))


@pytest.mark.parametrize(
    ("type_", "allowed", "refused"),
    [
        (Text, "starts_with", "between"),
        (Number, "between", "contains"),
        (Bool, "==", "is_null"),
        (EnumOf(Color), "in", ">"),
        (
            IdOf(_Edge, lambda e: e.id, lambda e: e.logical_id, "logicalId"),
            "not_in",
            "contains",
        ),
    ],
)
def test_default_ops_per_type(type_: ValueType, allowed: Op, refused: Op) -> None:
    field = Field("f", type_, server("f"))
    field.check_op(allowed)
    with pytest.raises(FilterError):
        field.check_op(refused)


def test_where_kinds_carry_their_names() -> None:
    assert server("a").vco_name == "a"
    assert param("b").request_field == "b"
    assert client("c.d").accessor == "c.d"


def test_empty_where_names_refused() -> None:
    with pytest.raises(FilterError):
        server("")
    with pytest.raises(FilterError):
        client("")


def test_duplicate_field_refused() -> None:
    with pytest.raises(FilterError, match="name"):
        FilterSpec(
            fields=(Field("name", Text, server("a")), Field("name", Text, server("b"))),
            wire=_Wire(),
        )


def test_default_on_undeclared_field_refused() -> None:
    with pytest.raises(FilterError, match=r"'ghost'.*name.*count"):
        FilterSpec(
            fields=_spec().fields,
            wire=_Wire(),
            defaults=(Condition(field="ghost", op="==", value=1),),
        )


def test_json_schema_lists_fields_and_ops() -> None:
    value_text = {
        "anyOf": [
            {"type": "string"},
            {"type": "array", "items": {"type": "string"}, "minItems": 1},
        ]
    }
    spec = FilterSpec(
        fields=(
            Field("name", Text, server("name"), ops=frozenset({"==", "in"})),
            Field("color", EnumOf(Color), param("colors")),
        ),
        wire=_Wire(),
    )
    schema = spec.json_schema()
    conditions = schema["oneOf"][:2]
    assert conditions[0] == {
        "type": "object",
        "properties": {
            "field": {"enum": ["name"]},
            "op": {"enum": ["==", "in"]},
            "value": value_text,
        },
        "required": ["field", "op"],
        "additionalProperties": False,
    }
    enum_scalar = {"enum": ["RED", "BLUE"]}
    assert conditions[1]["properties"] == {
        "field": {"enum": ["color"]},
        "op": {"enum": ["==", "!=", "in", "not_in"]},
        "value": {
            "anyOf": [
                enum_scalar,
                {"type": "array", "items": enum_scalar, "minItems": 1},
            ]
        },
    }
    assert schema["oneOf"][2:] == [
        {
            "type": "object",
            "properties": {
                "all": {"type": "array", "items": {"$ref": "#"}, "minItems": 1}
            },
            "required": ["all"],
            "additionalProperties": False,
        },
        {
            "type": "object",
            "properties": {
                "any": {"type": "array", "items": {"$ref": "#"}, "minItems": 1}
            },
            "required": ["any"],
            "additionalProperties": False,
        },
    ]


def test_json_schema_value_types_and_between() -> None:
    spec = FilterSpec(
        fields=(
            Field("n", Number, server("n")),
            Field("flag", Bool, server("flag")),
            Field(
                "edge_id",
                IdOf(_Edge, lambda e: e.id, lambda e: e.logical_id, "logicalId"),
                param("edge_ids"),
            ),
        ),
        wire=_Wire(),
    )
    props = {
        c["properties"]["field"]["enum"][0]: c["properties"]
        for c in spec.json_schema()["oneOf"][:3]
    }
    assert {"type": "number"} in props["n"]["value"]["anyOf"]
    assert {"type": "boolean"} in props["flag"]["value"]["anyOf"]
    assert {"type": "integer"} in props["edge_id"]["value"]["anyOf"]
    assert "between" in props["n"]["op"]["enum"]
    assert "value" in props["n"]


def test_null_only_field_has_no_value_schema() -> None:
    spec = FilterSpec(
        fields=(Field("name", Text, server("name"), ops=frozenset({"is_null"})),),
        wire=_Wire(),
    )
    assert "value" not in spec.json_schema()["oneOf"][0]["properties"]
