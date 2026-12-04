import pytest
from pyvelo.client.enums.enterprise import NetworkSegmentType
from pyvelo.client.models.configuration.common import SegmentMetadata
from pyvelo.client.models.configuration.firewall.rule_match import OutboundRuleMatch
from pyvelo.client.models.configuration.firewall.segment import FirewallSegment
from pyvelo.core import ConfigContext
from pyvelo.core.fields import has_override_flag
from pyvelo.core.layers import Edge


def _make_segment(
    name: str = "Global Segment", segment_id: int = 0
) -> FirewallSegment[Edge]:
    return FirewallSegment[Edge](
        segment=SegmentMetadata(
            name=name, segment_id=segment_id, type_=NetworkSegmentType.REGULAR
        ),
        outbound=[],
    )


class TestNoOverrideFlag:
    """A firewall segment has no outbound override flag: the VCO has none."""

    def test_firewall_segment_declares_no_override_flag(self) -> None:
        flagged = [
            name
            for name, fi in FirewallSegment.model_fields.items()
            if has_override_flag(fi)
        ]
        assert flagged == []

    def test_firewall_segment_has_no_outbound_override_field(self) -> None:
        assert "outbound_override" not in FirewallSegment.model_fields
        assert "outbound_override" not in _make_segment().model_dump()
        assert "outboundOverride" not in _make_segment().model_dump(by_alias=True)


class TestOutboundRuleMatchKeepsItsConfigLevel:
    """``OutboundRuleMatch.model_post_init`` calls up, so the level is not dropped."""

    @pytest.mark.parametrize("version", ["IPv4", "IPv6", "IPv4v6"])
    @pytest.mark.parametrize("level", [ConfigContext.EDGE, ConfigContext.PROFILE])
    def test_a_match_keeps_the_config_level_it_was_validated_at(
        self, version: str, level: ConfigContext
    ) -> None:
        match = OutboundRuleMatch.model_validate(
            {"ipVersion": version}, context={"config_level": level}
        )
        assert match.config_context is level

    def test_a_match_validated_without_a_level_has_none(self) -> None:
        assert OutboundRuleMatch.model_validate({}).config_context is None
