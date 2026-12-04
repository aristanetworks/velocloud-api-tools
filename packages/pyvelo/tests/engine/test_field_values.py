import uuid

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

LOGICAL_ID = uuid.UUID("00000000-0000-4000-9000-000000000000")
SEGMENT: Json = {"segmentId": 0, "name": "Global Segment"}


def test_a_field_reads_as_its_type() -> None:
    owner = schema_of(SegmentMetadata)
    logical = owner.field("segment_logical_id")
    assert read_field(owner, logical, str(LOGICAL_ID)) == LOGICAL_ID
    kind = owner.field("type_")
    assert read_field(owner, kind, NetworkSegmentType.CDE) == "CDE"
    assert type(read_field(owner, kind, NetworkSegmentType.CDE)) is str
    with pytest.raises(FieldValueError) as raised:
        _ = read_field(owner, kind, "BOGUS")
    assert raised.value.errors == (((), "enum"),)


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
    assert raised.value.errors == (((), "int_parsing"),)


def test_model_of_is_a_copy() -> None:
    root = schema_of(QosData)
    value: Json = {"segments": [{"segment": SEGMENT}]}
    kept = copy_json(value)
    found = model_of(root, value, "profile")
    assert isinstance(value, dict)
    segments = value["segments"]
    assert isinstance(segments, list)
    segments.clear()
    assert model_of(root, kept, "profile") == found
