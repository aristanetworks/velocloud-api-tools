"""Tests for QoS data model annotations."""

from pyvelo.client.models.configuration.qos.root import QosData
from pyvelo.client.models.configuration.qos.rule import QosRuleMatch
from pyvelo.core.fields import get_key_field, get_resolvable


class TestQosKeyFields:
    def test_segments_keyed(self) -> None:
        key_field = get_key_field(QosData.model_fields["segments"])
        assert key_field is not None
        assert key_field.key_paths == ("segment.name",)
        assert key_field.alt == "segment.segment_id"


class TestQosResolvable:
    def test_application_id(self) -> None:
        r = get_resolvable(QosRuleMatch.model_fields["application_id"])
        assert r is not None
        assert r.attribute == "id"

    def test_source_address_group(self) -> None:
        r = get_resolvable(QosRuleMatch.model_fields["source_address_group"])
        assert r is not None
        assert r.attribute == "logical_id"

    def test_destination_address_group(self) -> None:
        r = get_resolvable(QosRuleMatch.model_fields["destination_address_group"])
        assert r is not None

    def test_source_port_group(self) -> None:
        r = get_resolvable(QosRuleMatch.model_fields["source_port_group"])
        assert r is not None

    def test_destination_port_group(self) -> None:
        r = get_resolvable(QosRuleMatch.model_fields["destination_port_group"])
        assert r is not None
