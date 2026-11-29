"""Tests for QoS module markers: KeyField, the cosMapping flag, Resolvable."""

from pyvelo.client.enums.enterprise import NetworkSegmentType
from pyvelo.client.models.configuration.common import SegmentMetadata
from pyvelo.client.models.configuration.qos.root import QosData
from pyvelo.client.models.configuration.qos.segment import QosSegment
from pyvelo.core import Edge, add


def _seg_meta(name: str = "Global Segment", segment_id: int = 0) -> SegmentMetadata:
    return SegmentMetadata(
        name=name, segment_id=segment_id, type_=NetworkSegmentType.REGULAR
    )


class TestQosMerge:
    def test_merge_rule_into_segment(self) -> None:
        """Merge a rule into a QoS segment by name."""
        seg = QosSegment[Edge](
            segment=_seg_meta(),
            rules=[],
        )
        data = QosData[Edge](segments=[seg])

        _ = data.merge_patch(
            {
                "segments": {
                    "Global Segment": {
                        "rules": {
                            "new-rule": add(
                                {
                                    "name": "new-rule",
                                    "match": {},
                                    "action": {
                                        "route_type": "edge2Any",
                                        "edge2EdgeRouteAction": {"interface": "auto"},
                                        "edge2DataCenterRouteAction": {
                                            "interface": "auto"
                                        },
                                        "edge2CloudRouteAction": {"interface": "auto"},
                                        "QoS": {"type": "transactional"},
                                    },
                                }
                            )
                        }
                    }
                }
            }
        )

        assert len(data.segments[0].rules) == 1
        assert data.segments[0].rules[0].name == "new-rule"
