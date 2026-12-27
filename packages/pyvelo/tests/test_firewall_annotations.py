"""Tests for firewall data model annotations."""

from pyvelo.client.models.configuration.firewall.root import FirewallData
from pyvelo.client.models.configuration.firewall.rule_match import OutboundRuleMatch
from pyvelo.client.models.configuration.firewall.segment import FirewallSegment
from pyvelo.core.fields import (
    get_key_field,
    get_resolvable,
)


class TestFirewallKeyFields:
    def test_segments_has_keyfield(self) -> None:
        fi = FirewallData.model_fields["segments"]
        key_field = get_key_field(fi)
        assert key_field is not None
        assert key_field.key_paths == ("segment.name",)
        assert key_field.alt == "segment.segment_id"


def test_a_firewall_segment_has_no_outbound_override_field() -> None:
    assert "outbound_override" not in FirewallSegment.model_fields


class TestFirewallResolvable:
    def test_application_id_resolvable(self) -> None:
        fi = OutboundRuleMatch.model_fields["application_id"]
        r = get_resolvable(fi)
        assert r is not None
        assert r.attribute == "id"

    def test_source_address_group_resolvable(self) -> None:
        fi = OutboundRuleMatch.model_fields["source_address_group"]
        r = get_resolvable(fi)
        assert r is not None
        assert r.attribute == "logical_id"

    def test_destination_address_group_resolvable(self) -> None:
        fi = OutboundRuleMatch.model_fields["destination_address_group"]
        r = get_resolvable(fi)
        assert r is not None
        assert r.attribute == "logical_id"

    def test_source_port_group_resolvable(self) -> None:
        fi = OutboundRuleMatch.model_fields["source_port_group"]
        r = get_resolvable(fi)
        assert r is not None

    def test_destination_port_group_resolvable(self) -> None:
        fi = OutboundRuleMatch.model_fields["destination_port_group"]
        r = get_resolvable(fi)
        assert r is not None
