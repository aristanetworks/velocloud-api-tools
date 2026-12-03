import pytest
from pyvelo.client.models.configuration import QosData
from pyvelo.client.models.configuration.common import SegmentMetadata
from pyvelo.client.models.configuration.qos import QosRule
from pyvelo.client.models.configuration.qos.rule import QosRuleMatch
from pyvelo.core.enums import NetworkSegmentType
from pyvelo.engine.json import Json, copy_json
from pyvelo.engine.schema import (
    FieldValueError,
    List,
    field_json,
    item_json,
    model_of,
    read_field,
    schema_of,
)

SEGMENT: Json = {"segmentId": 0, "name": "Global Segment"}


def test_an_enum_field_reads_as_its_enum() -> None:
    owner = schema_of(SegmentMetadata)
    assert read_field(owner, owner.field("type_"), "CDE") == NetworkSegmentType.CDE


def test_a_python_value_is_written_by_its_alias_and_type() -> None:
    owner = schema_of(QosRule)
    match = QosRuleMatch(source_ip="10.0.0.1", source_port_low=80)
    assert field_json(owner, owner.field("match"), match) == {
        "sip": "10.0.0.1",
        "sport_low": 80,
    }
    inner = schema_of(QosRuleMatch)
    assert field_json(inner, inner.field("dscp"), 46) == 46


def test_an_item_is_written_by_its_node() -> None:
    root = schema_of(QosData)
    node = root.field("segments").node
    assert isinstance(node, List)
    held = model_of(root, {"segments": [{"segment": SEGMENT}]}, "profile")
    segments = getattr(held, "segments")  # noqa: B009 (the model is generic over its layer)
    assert item_json(node.item, segments[0]) == {"segment": SEGMENT}
    with pytest.raises(FieldValueError):
        _ = item_json(node.item, {"segment": SEGMENT})


def test_a_value_of_the_wrong_type_is_refused() -> None:
    owner = schema_of(QosRuleMatch)
    with pytest.raises(FieldValueError) as raised:
        _ = field_json(owner, owner.field("dscp"), "loud")
    assert raised.value.errors
    assert all(isinstance(loc, tuple) for loc, _ in raised.value.errors)


def test_model_of_is_a_copy() -> None:
    root = schema_of(QosData)
    value: Json = {"segments": [{"segment": SEGMENT}]}
    kept = copy_json(value)
    found = model_of(root, value, "profile")
    found.segments.clear()  # pyright: ignore[reportAttributeAccessIssue]
    assert value == kept
