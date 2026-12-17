import json
from enum import IntEnum, StrEnum
from typing import Any, Literal, TypedDict, final

import pytest
from pydantic import BaseModel
from pyvelo.client import FilterError
from pyvelo.client.filters.spec import (
    Bool,
    Date,
    EnumOf,
    Field,
    FilterSpec,
    IdOf,
    Number,
    Text,
    ValueType,
    Where,
    Widen,
    client,
    param,
    server,
)
from pyvelo.client.filters.translate import split
from pyvelo.client.filters.wire import EDGES_WIRE, CheckedSortItem
from pyvelo.client.schemas.enterprise import EnterpriseEdgeLink
from pyvelo.client.schemas.route_table_filter_spec import ROUTE_TABLE_WIRE
from pyvelo.core.filters import (
    EQUALITY_OPS,
    Condition,
    F,
    Filter,
    Op,
    S,
    SortKey,
    iter_conditions,
)


class Color(StrEnum):
    RED = "RED"
    BLUE = "BLUE"


class _Wire:
    def encode(self, server: Filter) -> object:
        return server

    def carries(self, filter: Filter) -> bool:  # noqa: A002
        return isinstance(filter, Condition)

    def conditions(self, filter: Filter) -> list[Condition]:  # noqa: A002
        return list(iter_conditions(filter))


@final
class _Edge:
    def __init__(self, id: int, logical_id: str) -> None:  # noqa: A002
        self.id = id
        self.logical_id = logical_id


def _schema(spec: FilterSpec[object]) -> dict[str, Any]:
    return spec.json_schema()


def _spec() -> FilterSpec[object]:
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
    schema: dict[str, Any] = spec.json_schema()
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
    ref = schema["$id"]
    assert schema["oneOf"][2:] == [
        {
            "type": "object",
            "properties": {
                "all": {"type": "array", "items": {"$ref": ref}, "minItems": 1}
            },
            "required": ["all"],
            "additionalProperties": False,
        },
        {
            "type": "object",
            "properties": {
                "any": {"type": "array", "items": {"$ref": ref}, "minItems": 1}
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
            Field("logical_id", Text, param("logicalId")),
        ),
        wire=_Wire(),
    )
    props = {
        c["properties"]["field"]["enum"][0]: c["properties"]
        for c in _schema(spec)["oneOf"][:3]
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
    assert "value" not in _schema(spec)["oneOf"][0]["properties"]


def _resources(schema: object, found: dict[str, object]) -> None:
    if isinstance(schema, dict):
        if isinstance(schema.get("$id"), str):
            found[schema["$id"]] = schema
        for value in schema.values():
            _resources(value, found)
    elif isinstance(schema, list):
        for value in schema:
            _resources(value, found)


def _valid(instance: object, schema: dict[str, Any], found: dict[str, object]) -> bool:  # noqa: C901, PLR0911, PLR0912
    if "$ref" in schema:
        return _valid(instance, found[schema["$ref"]], found)  # pyright: ignore[reportArgumentType]
    if "oneOf" in schema:
        return sum(_valid(instance, sub, found) for sub in schema["oneOf"]) == 1
    if "anyOf" in schema:
        return any(_valid(instance, sub, found) for sub in schema["anyOf"])
    if "enum" in schema:
        return instance in schema["enum"]
    kind = schema.get("type")
    if kind == "object":
        if not isinstance(instance, dict):
            return False
        props = schema.get("properties", {})
        if any(key not in instance for key in schema.get("required", [])):
            return False
        if schema.get("additionalProperties") is False and set(instance) - set(props):
            return False
        return all(
            _valid(v, props[k], found) for k, v in instance.items() if k in props
        )
    if kind == "array":
        if not isinstance(instance, list) or len(instance) < schema.get("minItems", 0):
            return False
        return all(_valid(item, schema["items"], found) for item in instance)
    if kind == "integer":
        return isinstance(instance, int) and not isinstance(instance, bool)
    if kind == "number":
        return isinstance(instance, int | float) and not isinstance(instance, bool)
    if kind == "string":
        return isinstance(instance, str)
    if kind == "boolean":
        return isinstance(instance, bool)
    return True


def _tool_schema() -> dict[str, Any]:
    spec = FilterSpec(
        fields=(
            Field("name", Text, server("name")),
            Field("count", Number, client("stats.count")),
        ),
        wire=_Wire(),
    )
    return {
        "type": "object",
        "properties": {
            "filters": spec.json_schema(),
            "limit": {"type": "integer"},
        },
        "required": ["limit"],
        "additionalProperties": False,
    }


def _accepts(filters: object) -> bool:
    tool = _tool_schema()
    found: dict[str, object] = {}
    _resources(tool, found)
    return _valid({"limit": 5, "filters": filters}, tool, found)


def test_embedded_schema_validates_nested_groups() -> None:
    nested = {
        "all": [
            {
                "any": [
                    {"field": "name", "op": "contains", "value": "a"},
                    {"field": "count", "op": "between", "value": [1, 2]},
                ]
            },
            {"field": "count", "op": ">", "value": 3},
        ]
    }
    assert _accepts(nested)


def test_embedded_schema_rejects_bad_nested_op() -> None:
    bad = {"all": [{"any": [{"field": "name", "op": ">", "value": "a"}]}]}
    assert not _accepts(bad)


def test_embedded_schema_group_refs_do_not_point_at_the_outer_root() -> None:
    assert '"#"' not in json.dumps(_tool_schema())


def test_ops_declared_empty_refused() -> None:
    with pytest.raises(FilterError, match="no operators"):
        Field("name", Text, server("name"), ops=frozenset())


def test_max_sort_keys_below_one_refused() -> None:
    with pytest.raises(FilterError, match="max_sort_keys"):
        FilterSpec(fields=_spec().fields, wire=_Wire(), max_sort_keys=0)


def test_server_sort_needs_a_server_field() -> None:
    Field("name", Text, server("name"), sort="server")
    Field("count", Number, client("count"), sort="client")
    with pytest.raises(FilterError, match="sorts on the server"):
        Field("count", Number, param("counts"), sort="server")


def test_server_sort_on_a_client_field_needs_sort_name() -> None:
    Field("when", Date, client("when"), sort="server", sort_name="lastUpdated")
    with pytest.raises(FilterError, match="sort_name"):
        Field("when", Date, client("when"), sort="server")


def test_local_text_when_on_a_ranked_spec_refused() -> None:
    with pytest.raises(FilterError, match="ranked"):
        FilterSpec(
            fields=_spec().fields,
            wire=_Wire(),
            ranked=True,
            local_text_when=frozenset({"count"}),
        )


def test_local_text_when_on_an_undeclared_field_refused() -> None:
    with pytest.raises(FilterError, match=r"'nope'.*name.*count"):
        FilterSpec(
            fields=_spec().fields,
            wire=_Wire(),
            local_text_when=frozenset({"nope"}),
        )


class Level(IntEnum):
    LOW = 0
    HIGH = 1


def test_enum_by_name_takes_member_names() -> None:
    by_name = EnumOf(Level, by_name=True)
    assert by_name.values == ("LOW", "HIGH")
    assert by_name.wire(Level.HIGH) == "HIGH"
    assert EnumOf(Color).values == ("RED", "BLUE")
    assert EnumOf(Color).wire(Color.BLUE) == "BLUE"
    spec = FilterSpec(fields=(Field("level", by_name, server("level")),), wire=_Wire())
    schema: dict[str, Any] = spec.json_schema()
    value = schema["oneOf"][0]["properties"]["value"]
    assert value["anyOf"][0] == {"enum": ["LOW", "HIGH"]}


def test_a_dotted_item_path_through_a_named_tuple_is_checked() -> None:
    with pytest.raises(FilterError, match="no 'nope'"):
        _ = FilterSpec(
            (Field("x", Text, client("link.nope")),),
            EDGES_WIRE,
            item_type=EnterpriseEdgeLink,
        )


def test_a_dotted_item_path_through_a_model_is_checked() -> None:
    with pytest.raises(FilterError, match="no 'nope'"):
        _ = FilterSpec(
            (Field("x", Text, client("edge.nope")),),
            EDGES_WIRE,
            item_type=EnterpriseEdgeLink,
        )


def test_item_path_past_unwalkable_attribute_is_refused() -> None:
    class Tagged(BaseModel):
        tags: list[str]

    with pytest.raises(FilterError, match="'tags'"):
        _ = FilterSpec(
            (Field("x", Text, client("tags.name")),), EDGES_WIRE, item_type=Tagged
        )


def test_plain_tuple_item_type_is_refused() -> None:
    with pytest.raises(TypeError):
        _ = FilterSpec((Field("x", Text, client("a")),), EDGES_WIRE, item_type=tuple)


def _kind_spec(
    *,
    widen: tuple[Widen, ...] = (),
    default_sort: tuple[SortKey, ...] = (),
    max_sort_keys: int = 1,
) -> FilterSpec[object]:
    return FilterSpec(
        fields=(
            Field("kind", Text, server("kind"), server_values=frozenset({"a"})),
            Field("config", Number, server("configId"), sort="server"),
            Field("count", Number, client("count"), sort="client"),
            Field("when", Date, server("when"), sort="server"),
        ),
        wire=_Wire(),
        widen=widen,
        default_sort=default_sort,
        max_sort_keys=max_sort_keys,
        sort_item=CheckedSortItem.of,
    )


@pytest.mark.parametrize("type_", [Number, Date, EnumOf(Color)])
def test_server_values_on_a_field_that_is_not_text_is_refused(type_: ValueType) -> None:
    with pytest.raises(FilterError, match=r"server_values.*text"):
        _ = Field("kind", type_, server("kind"), server_values=frozenset({"a"}))


def test_vco_refusal_names_the_operators_the_vco_takes() -> None:
    field_ = Field("name", Text, server("name"), server_ops=frozenset({"contains"}))
    reason = field_.vco_refusal(Condition(field="name", op="==", value="a"))
    assert reason is not None
    assert "'contains'" in reason


def test_vco_refusal_names_the_values_the_vco_takes() -> None:
    field_ = Field("kind", Text, server("kind"), server_values=frozenset({"a"}))
    assert field_.vco_refusal(Condition(field="kind", op="in", value=["a"])) is None
    for condition in (
        Condition(field="kind", op="in", value=["a", "b"]),
        Condition(field="kind", op="is_null"),
    ):
        reason = field_.vco_refusal(condition)
        assert reason is not None
        assert "'a'" in reason


def test_vco_refusal_on_a_client_field_says_pyvelo_tests_it() -> None:
    field_ = Field("kind", Text, client("kind"))
    reason = field_.vco_refusal(Condition(field="kind", op="==", value="a"))
    assert reason is not None
    assert "client" in reason


def test_server_values_on_a_client_field_is_refused() -> None:
    with pytest.raises(FilterError, match="server_values"):
        Field("kind", Text, client("kind"), server_values=frozenset({"a"}))


def test_empty_server_values_is_refused() -> None:
    with pytest.raises(FilterError, match="server_values"):
        Field("kind", Text, server("kind"), server_values=frozenset())


def test_widen_on_an_undeclared_field_is_refused() -> None:
    with pytest.raises(FilterError, match="'missing'"):
        _kind_spec(widen=(Widen("missing", F.missing.is_null()),))


def test_widen_with_a_condition_on_another_field_is_refused() -> None:
    every = F.config.is_null() | F.count.is_not_null()
    with pytest.raises(FilterError, match="'count'"):
        _kind_spec(widen=(Widen("config", every),))


def test_widen_with_an_operator_the_field_does_not_take_is_refused() -> None:
    with pytest.raises(FilterError, match="'contains'"):
        _kind_spec(widen=(Widen("config", F.config.contains("x")),))


def test_widen_on_a_field_the_vco_does_not_filter_is_refused() -> None:
    with pytest.raises(FilterError, match="widen"):
        _kind_spec(widen=(Widen("count", F.count.is_null()),))


def test_widen_with_a_value_outside_server_values_is_refused() -> None:
    with pytest.raises(FilterError, match="widen"):
        _kind_spec(widen=(Widen("kind", F.kind.in_(["a", "b"])),))


def test_a_default_sort_on_a_field_the_vco_cannot_sort_is_refused() -> None:
    with pytest.raises(FilterError, match="default_sort"):
        _kind_spec(default_sort=(S.count.asc(),))


def test_a_default_sort_longer_than_the_vco_takes_is_refused() -> None:
    _kind_spec(default_sort=(S.when.desc(), S.config.asc()), max_sort_keys=2)
    with pytest.raises(FilterError, match="default_sort"):
        _kind_spec(default_sort=(S.when.desc(), S.config.asc()))


def test_server_ops_on_a_client_field_is_refused() -> None:
    with pytest.raises(FilterError, match="server_ops"):
        Field("name", Text, client("name"), server_ops=frozenset({"contains"}))


def test_empty_server_ops_is_refused() -> None:
    with pytest.raises(FilterError, match="server_ops"):
        Field("name", Text, server("name"), server_ops=frozenset())


def test_server_ops_outside_the_fields_ops_is_refused() -> None:
    with pytest.raises(FilterError, match="'is_null'"):
        Field(
            "name",
            Text,
            server("name"),
            ops=frozenset({"==", "contains"}),
            server_ops=frozenset({"contains", "is_null"}),
        )


class _VcoOnlyExtras(TypedDict, total=False):
    server_values: frozenset[str]
    server_ops: frozenset[Op]
    sort: Literal["server", "client"]
    item: str


@pytest.mark.parametrize(
    ("where", "declared", "match"),
    [
        (client("name"), {}, "server"),
        (param("name"), {}, "server"),
        (server("name"), {"server_values": frozenset({"a"})}, "server_values"),
        (server("name"), {"server_ops": frozenset({"=="})}, "'in'"),
        (server("name"), {"sort": "client"}, "sorts on the client"),
        (server("name"), {"item": "name"}, "declares item 'name'"),
    ],
)
def test_a_vco_only_field_the_vco_alone_cannot_filter_is_refused(
    where: Where, declared: _VcoOnlyExtras, match: str
) -> None:
    with pytest.raises(FilterError, match=match):
        Field(
            "name", Text, where, ops=frozenset({"==", "in"}), vco_only=True, **declared
        )


def test_a_root_only_field_not_filtered_by_the_vco_is_refused() -> None:
    with pytest.raises(FilterError, match="root_only"):
        _ = Field("name", Text, client("name"), root_only=True)


def test_a_vco_only_field_taking_an_operator_the_wire_drops_is_refused() -> None:
    field_ = Field("name", Text, server("name"), ops=EQUALITY_OPS, vco_only=True)
    with pytest.raises(FilterError, match=r"takes '!=', 'not_in', which this read"):
        _ = FilterSpec((field_,), ROUTE_TABLE_WIRE)


def test_a_vco_only_field_skips_the_item_path_check() -> None:
    field_ = Field("absent", Text, server("absent"), vco_only=True)
    spec = FilterSpec((field_,), _Wire(), item_type=EnterpriseEdgeLink)
    assert spec.field("absent").vco_only


class _Ranked(BaseModel):
    size: str
    kind: str
    rank: int


def _vco_only_sort_spec() -> FilterSpec[object]:
    return FilterSpec(
        (
            Field("name", Text, server("name"), sort="server", vco_only=True),
            Field("size", Text, server("size"), sort="server"),
            Field("kind", Text, server("kind"), sort="server"),
            Field("rank", Number, client("rank"), sort="client"),
        ),
        _Wire(),
        max_sort_keys=2,
        item_type=_Ranked,
        sort_item=CheckedSortItem.of,
    )


@pytest.mark.parametrize(
    "sort",
    [
        [S.rank.asc(), S.name.asc()],
        [S.name.asc(), S.rank.asc()],
        [S.size.asc(), S.rank.desc(), S.name.asc()],
        [S.size.asc(), S.kind.desc(), S.name.asc()],
    ],
)
def test_a_vco_only_sort_key_left_to_pyvelo_is_refused(sort: list[SortKey]) -> None:
    with pytest.raises(
        FilterError,
        match=r"cannot reproduce the VCO's order on 'name'.*Sort by at most 2 keys",
    ):
        _ = split(None, _vco_only_sort_spec(), None, sort=sort)


def test_a_vco_only_sort_key_the_vco_sorts_is_sent() -> None:
    sort = [S.size.asc(), S.name.desc()]
    report = split(None, _vco_only_sort_spec(), None, sort=sort).report
    assert (report.sort_sent, report.sort_local) == (tuple(sort), ())


def test_server_ops_decide_which_conditions_the_vco_filters() -> None:
    field_ = Field("name", Text, server("name"), server_ops=frozenset({"contains"}))
    assert field_.vco_filters(Condition(field="name", op="contains", value="a"))
    assert not field_.vco_filters(Condition(field="name", op="==", value="a"))
    assert not field_.vco_filters(Condition(field="name", op="is_null"))
