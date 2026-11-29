from typing import cast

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
    NtpServer,
)
from pyvelo.client.models.configuration.device_settings.segment import (
    DeviceSegment,
    SegmentMulticast,
)
from pyvelo.client.models.configuration.qos.rule import QosRule
from pyvelo.core.layers import Edge, Profile
from pyvelo.engine.schema import (
    ROOTS,
    Keyed,
    List,
    Object,
    Opaque,
    Positional,
    Scalar,
    Union,
    schema_of,
)

from .schema_support import reachable_classes


def test_layers_share_one_schema() -> None:
    assert schema_of(QosData[Edge]) is schema_of(QosData[Profile]) is schema_of(QosData)


def test_qos_segments_and_rules_are_keyed() -> None:
    segments = schema_of(QosData).field("segments")
    assert segments.wire == "segments"
    assert isinstance(segments.node, List)
    assert segments.node.identity == Keyed(("segment.name",), alt="segment.segment_id")
    rules = cast("Object", segments.node.item).field("rules")
    assert cast("List", rules.node).identity == Keyed(("name",), alt="rule_logical_id")


def test_wan_links_are_keyed_by_two_fields_with_a_label() -> None:
    links = schema_of(WanData).field("links")
    assert cast("List", links.node).identity == Keyed(
        ("internal_id", "addressing_version"), label="name"
    )


def test_an_undeclared_list_of_models_is_positional_not_declared() -> None:
    keys = schema_of(NtpServer).field("keys")
    assert cast("List", keys.node).identity == Positional(declared=False)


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
    assert field.node == Opaque()
    assert field.nullable
    assert not field.required
