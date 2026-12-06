from typing import TYPE_CHECKING, Annotated, Literal
from uuid import UUID

import pytest
from pydantic import MISSING, Field
from pyvelo.client.models.configuration import FirewallData
from pyvelo.client.models.configuration.device_settings.lan import LanWiredInterface
from pyvelo.client.models.configuration.device_settings.segment import (
    DnsPrimaryProvider,
)
from pyvelo.core import Alias, DefaultingModel, DefaultingScalar, NoneIsZero, VcoModel
from pyvelo.engine.schema import (
    FieldValueError,
    List,
    check_value,
    field_json,
    item_json,
    read_field,
    read_item,
    schema_of,
)

if TYPE_CHECKING:
    from pyvelo.engine.json import Json


class _Switch(VcoModel):
    ports: Annotated[list[LanWiredInterface], Alias("PortList")]
    metric: Annotated[int, Field(gt=0), NoneIsZero] = 1


@pytest.mark.parametrize("layer", ["profile", "edge", None])
def test_a_bad_wired_port_reports_the_alias_and_list_position(
    layer: Literal["profile", "edge"] | None,
) -> None:
    switch = schema_of(_Switch)
    ports = switch.field("ports")
    value: list[Json] = [{"name": "GE1", "override": None, "portMode": "unknown"}]
    errors = (((0, "override"), "bool_type"), ((0, "portMode"), "literal_error"))
    assert check_value(switch, {"PortList": value}, layer) == tuple(
        (("PortList", *where), kind) for where, kind in errors
    )
    with pytest.raises(FieldValueError) as field:
        field_json(switch, ports, value, layer)
    assert field.value.errors == errors
    with pytest.raises(FieldValueError) as read:
        read_field(switch, ports, value)
    assert read.value.errors == errors


def test_a_document_preserves_scalar_constraints_and_checks_enum_items() -> None:
    switch = schema_of(_Switch)
    metric = switch.field("metric")
    for value, kind in [(None, "int_type"), (0, "greater_than")]:
        with pytest.raises(FieldValueError) as refusal:
            field_json(switch, metric, value)
        assert refusal.value.errors == (((), kind),)
    mode = schema_of(LanWiredInterface).field("port_mode")
    assert read_item(mode.node, "trunk") == "trunk"
    with pytest.raises(FieldValueError) as refusal:
        read_item(mode.node, "unknown")
    assert refusal.value.errors == (((), "literal_error"),)


def test_a_ref_row_value_is_read_from_a_document_and_ignored_in_wire_data() -> None:
    uid = "00000000-0000-4000-9000-000000000001"
    root = schema_of(DnsPrimaryProvider)
    service = root.field("service")
    assert DnsPrimaryProvider.model_validate({"service": uid}).service is MISSING
    assert check_value(root, {"service": uid}, "profile") == ()
    assert read_field(root, service, uid) == UUID(uid)
    assert field_json(root, service, uid, "edge") == uid
    assert check_value(root, {"service": "invalid"}, "edge") == (
        (("service",), "uuid_parsing"),
    )


class _FallbackTypes(VcoModel):
    scalar: Annotated[int | None, DefaultingScalar(int, default=7)]
    children: Annotated[
        list[_Switch] | None | MISSING,
        DefaultingModel(list[_Switch], default_factory=list),
    ] = MISSING


def test_the_declared_nullable_types_apply_to_document_fields() -> None:
    root = schema_of(_FallbackTypes)
    raw: dict[str, Json] = {"scalar": None, "children": None}
    typed = _FallbackTypes.model_validate(raw)
    assert (typed.scalar, typed.children) == (7, [])
    assert check_value(root, raw, None) == ()
    for name in raw:
        assert read_field(root, root.field(name), None) is None


@pytest.mark.parametrize("layer", ["edge", "profile", None])
def test_a_layered_alias_checks_the_inner_value(
    layer: Literal["edge", "profile"] | None,
) -> None:
    root = schema_of(FirewallData)
    raw: dict[str, Json] = {"syslog_forwarding": "unknown"}
    assert check_value(root, raw, layer) == ((("syslog_forwarding",), "bool_parsing"),)
    with pytest.raises(FieldValueError) as error:
        field_json(root, root.field("syslog_forwarding"), "unknown", layer)
    assert error.value.errors == (((), "bool_parsing"),)


class _Metrics(VcoModel):
    plain: list[int]
    limited: list[Annotated[int, Field(gt=0), NoneIsZero]]
    groups: list[
        Annotated[list[Annotated[int, Field(gt=0), NoneIsZero]], Field(min_length=1)]
    ]


def test_item_adapters_keep_each_items_constraints_and_skip_stored_conversions() -> (
    None
):
    root = schema_of(_Metrics)
    plain = root.field("plain").node
    limited = root.field("limited").node
    groups = root.field("groups").node
    assert isinstance(plain, List)
    assert isinstance(limited, List)
    assert isinstance(groups, List)
    assert plain.item == limited.item
    assert read_item(plain.item, 0) == 0
    for value, error in [(0, "greater_than"), (None, "int_type")]:
        with pytest.raises(FieldValueError) as refusal:
            read_item(limited.item, value)
        assert refusal.value.errors == (((), error),)
    assert item_json(plain.item, 0) == 0
    with pytest.raises(FieldValueError) as nested:
        item_json(groups.item, [0])
    assert nested.value.errors == (((0,), "greater_than"),)
    with pytest.raises(FieldValueError) as empty:
        item_json(groups.item, [])
    assert empty.value.errors == (((), "too_short"),)


type _Nonempty = Annotated[list[int], Field(min_length=1)]
type _Positive = Annotated[int, Field(gt=0)]


class _AliasedItems(VcoModel):
    nullable: list[_Nonempty | None]
    mixed: list[_Nonempty | int]
    scalar: list[_Positive | str]


@pytest.mark.parametrize(
    ("name", "bad"),
    [("nullable", []), ("mixed", []), ("scalar", -1)],
)
def test_item_errors_match_the_model_for_named_types_in_unions(
    name: str,
    bad: "Json",
) -> None:
    root = schema_of(_AliasedItems)
    node = root.field(name).node
    assert isinstance(node, List)
    raw: dict[str, Json] = {
        k: [bad] if k == name else [] for k in ("nullable", "mixed", "scalar")
    }
    expected = tuple(
        (location[2:], error) for location, error in check_value(root, raw, None)
    )
    assert expected
    with pytest.raises(FieldValueError) as read:
        read_item(node.item, bad)
    with pytest.raises(FieldValueError) as written:
        item_json(node.item, bad)
    assert read.value.errors == written.value.errors == expected
