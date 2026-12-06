from types import MappingProxyType
from typing import Annotated, Any, Literal, NewType, cast

import pytest
from pydantic import Discriminator
from pydantic import Field as PydanticField
from pyvelo.client.models.configuration import (
    ControlPlaneData,
    DeviceSettingsData,
    FirewallData,
    ImageUpdateData,
    ManagementPlaneData,
    QosData,
    WanData,
)
from pyvelo.client.models.configuration.device_settings.root import (
    ModelLanInterfaces,
)
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    AdslSettings,
    RoutedInterfaceSfpDsl,
    VdslSettings,
)
from pyvelo.client.models.configuration.device_settings.segment import (
    DeviceSegment,
    SegmentMulticast,
)
from pyvelo.client.models.configuration.qos.rule import QosRule
from pyvelo.client.models.enterprise.service_data import AwsNvsBackupServer
from pyvelo.core import VcoModel
from pyvelo.core.layers import Edge, Profile
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    ROOTS,
    ByValue,
    Keyed,
    List,
    Map,
    Object,
    Opaque,
    Positional,
    Scalar,
    SchemaError,
    Tuple,
    Union,
    Whole,
    any_below,
    schema_of,
)

from .schema_support import reachable_classes

UserId = NewType("UserId", str)
type Plain = int
type Generic[T] = list[T]


class _A(VcoModel):
    kind: Literal["a"]


class _B(VcoModel):
    kind: Literal["b"]


class _Shapes(VcoModel):
    pair: tuple[str, int]
    tail: tuple[str, ...]
    mapped: dict[str, _A]
    mapped_nullable: dict[str, _A | None]
    dict_of_dicts: dict[str, dict[str, Any]]
    dict_of_lists: dict[str, list]  # pyright: ignore[reportMissingTypeArgument]  # a bare list is the shape under test
    dict_of_any: dict[str, Any]
    bare_dict: dict  # pyright: ignore[reportMissingTypeArgument]  # a bare dict is the shape under test
    numbers: int | str
    literal: Literal["x", "y"]
    mixed: Literal["x"] | int
    user: Annotated[UserId, "meta"]
    users: dict[str, list[UserId]]
    plain: Plain
    plain_map: dict[str, Plain]
    ordered: list[_A]
    models: dict[str, list[_A]]
    values: dict[str, list[str]]
    others: dict[str, list[float]]
    tagged: Annotated[_A | _B, Discriminator("kind")] | None = None
    renamed: str = PydanticField(alias="Renamed", default="")


class _Bad(VcoModel):
    bad: Generic[int]


class _Recursive(VcoModel):
    child: "_Recursive | None" = None


def test_any_below_stops_at_a_cycle() -> None:
    assert not any_below(schema_of(_Recursive), lambda _: False)


def test_any_below_finds_a_node_below_container_variants() -> None:
    target = Scalar((Literal["a"],))
    variants = Union((schema_of(_Recursive), schema_of(_A)), tag=None)
    root = Tuple((List(Map(Scalar((str,)), variants), Whole()),))

    assert any_below(root, lambda node: node is root)
    assert any_below(root, lambda node: node == target)


def test_layers_share_one_schema() -> None:
    assert schema_of(QosData[Edge]) is schema_of(QosData[Profile]) is schema_of(QosData)


def test_qos_segments_and_rules_are_keyed() -> None:
    segments = schema_of(QosData).field("segments")
    assert segments.wire == "segments"
    assert isinstance(segments.node, List)
    assert segments.node.identity == Keyed(
        ("segment.name",), alt="segment.segment_id", lasting=True
    )
    rules = cast("Object", segments.node.item).field("rules")
    assert cast("List", rules.node).identity == Keyed(
        ("name",), alt="rule_logical_id", renames=True, lasting=True, alt_form="uuid"
    )


def test_wan_links_are_keyed_by_two_fields_with_a_label() -> None:
    links = schema_of(WanData).field("links")
    assert cast("List", links.node).identity == Keyed(
        ("internal_id", "addressing_version"), label="name", renames=True
    )


def test_an_undeclared_list_of_models_is_positional_not_declared() -> None:
    listed = schema_of(_Shapes).field("ordered").node
    assert isinstance(listed, List)
    assert listed.identity == Positional(declared=False)


def test_a_field_is_read_under_every_key() -> None:
    field = schema_of(QosRule).field("rule_logical_id")
    assert field.wire == "ruleLogicalId"
    assert field.keys == ("rule_logical_id", "ruleLogicalId")


def test_a_discriminated_union_reads_its_variant() -> None:
    node = cast("List", schema_of(ModelLanInterfaces).field("interfaces").node).item
    assert isinstance(node, Union)
    assert node.tag is not None
    assert {type(v) for v in node.variants} == {Object}


def test_every_root_and_every_class_below_it_reads() -> None:
    for cls in reachable_classes(ROOTS):
        assert len(schema_of(cls).fields) == len(cls.model_fields)


def test_the_roots_are_the_configuration_modules_then_the_enterprise_models() -> None:
    assert ROOTS[:7] == (
        DeviceSettingsData,
        QosData,
        FirewallData,
        WanData,
        ControlPlaneData,
        ImageUpdateData,
        ManagementPlaneData,
    )
    assert len(ROOTS) > 7


def test_a_field_typed_only_none_is_a_nullable_scalar_with_no_types() -> None:
    field = schema_of(SegmentMulticast).field("igmp_max_query_response")
    assert field.node == Scalar(())
    assert field.nullable


def test_a_root_model_field_reads_as_its_root_type() -> None:
    field = schema_of(DeviceSegment).field("vrrp")
    assert field.node == Map(Scalar((str,)), Opaque())
    assert field.nullable
    assert not field.required


def test_a_discriminator_declared_on_the_field_makes_a_tag() -> None:
    node = schema_of(RoutedInterfaceSfpDsl).field("dsl_settings").node
    assert isinstance(node, Union)
    assert [cast("Object", v).cls for v in node.variants] == [
        AdslSettings,
        VdslSettings,
    ]
    assert node.tag is not None
    assert node.tag.read({"mode": "adsl2"}) == 0
    assert node.tag.read({"mode": "vdsl2"}) == 1
    assert node.tag.read({"mode": "other"}) is None


def test_a_discriminated_union_inside_a_nullable_is_a_tagged_union() -> None:
    field = schema_of(_Shapes).field("tagged")
    assert field.nullable
    assert isinstance(field.node, Union)
    assert field.node.tag is not None
    assert field.node.tag.read({"kind": "b"}) == 1


def test_a_dict_whose_value_is_opaque_stays_a_map() -> None:
    shapes = schema_of(_Shapes)
    assert shapes.field("dict_of_dicts").node == Map(
        Scalar((str,)), Map(Scalar((str,)), Opaque())
    )
    assert shapes.field("dict_of_lists").node == Map(Scalar((str,)), Opaque())


def test_a_dict_of_any_is_a_map_and_a_bare_dict_is_opaque() -> None:
    shapes = schema_of(_Shapes)
    assert shapes.field("dict_of_any").node == Map(Scalar((str,)), Opaque())
    assert shapes.field("bare_dict").node == Opaque()


def test_a_fixed_tuple_has_one_node_per_item() -> None:
    assert schema_of(_Shapes).field("pair").node == Tuple(
        (Scalar((str,)), Scalar((int,)))
    )


def test_a_variable_tuple_is_a_list() -> None:
    assert schema_of(_Shapes).field("tail").node == List(Scalar((str,)), ByValue())


def test_a_map_has_a_scalar_key_and_a_nullable_flag_for_its_value() -> None:
    shapes = schema_of(_Shapes)
    assert shapes.field("mapped").node == Map(Scalar((str,)), schema_of(_A))
    assert shapes.field("mapped_nullable").node == Map(
        Scalar((str,)), schema_of(_A), value_nullable=True
    )


def test_scalar_members_make_one_scalar_and_a_literal_stays_one_type() -> None:
    shapes = schema_of(_Shapes)
    assert shapes.field("numbers").node == Scalar((int, str))
    assert shapes.field("literal").node == Scalar((Literal["x", "y"],))
    assert shapes.field("mixed").node == Scalar((Literal["x"], int))


def test_a_new_type_and_a_plain_alias_unwrap_at_every_depth() -> None:
    shapes = schema_of(_Shapes)
    assert shapes.field("user").node == Scalar((str,))
    assert shapes.field("users").node == Map(
        Scalar((str,)), List(Scalar((str,)), ByValue())
    )
    assert shapes.field("plain").node == Scalar((int,))
    assert shapes.field("plain_map").node == Map(Scalar((str,)), Scalar((int,)))


def test_a_generic_alias_raises_naming_the_field() -> None:
    with pytest.raises(SchemaError, match=r"test_schema_shape\._Bad\.bad"):
        _ = schema_of(_Bad).fields


def test_a_field_is_found_under_each_of_its_keys() -> None:
    qos_rule = schema_of(QosRule)
    field = qos_rule.field("rule_logical_id")
    assert qos_rule.by_key("rule_logical_id") is field
    assert qos_rule.by_key("ruleLogicalId") is field
    assert qos_rule.by_key("missing") is None
    with pytest.raises(KeyError):
        _ = qos_rule.field("missing")


def test_a_stored_key_reads_the_field_whose_dump_key_it_is() -> None:
    server = schema_of(AwsNvsBackupServer)
    assert server.by_key("address_family") is server.field("address_family_legacy")
    assert server.by_key("addressFamily") is server.field("address_family")


def test_the_module_roots_are_read_only() -> None:
    assert isinstance(MODULE_ROOTS, MappingProxyType)


def test_a_field_key_is_listed_once() -> None:
    renamed = schema_of(_Shapes).field("renamed")
    assert renamed.wire == "Renamed"
    assert renamed.keys == ("renamed", "Renamed")


def test_a_field_with_no_annotations_has_none_of_any_kind() -> None:
    field = schema_of(_Shapes).field("values")
    assert field.annotations == ()
    assert field.annotation(Positional) is None


def test_lists_nested_in_a_map_read_their_identity_from_the_item() -> None:
    shapes = schema_of(_Shapes)
    assert cast("Map", shapes.field("models").node).value == List(
        schema_of(_A), Positional(declared=False)
    )
    assert cast("Map", shapes.field("values").node).value == List(
        Scalar((str,)), ByValue()
    )
    assert cast("Map", shapes.field("others").node).value == List(
        Scalar((float,)), Whole()
    )
