"""Tests for segment sub-model annotations."""

from pyvelo.client.models.configuration.device_settings.segment import (
    BgpBase,
    SegmentCss,
    SegmentRoutes,
)
from pyvelo.core import KeySpec
from pyvelo.core.fields import get_key_spec


class TestSegmentCss:
    def test_css_default_is_false(self) -> None:
        css = SegmentCss.model_validate({})
        assert css.override is False


class TestSegmentKeyFields:
    def test_bgp_neighbors(self) -> None:
        assert get_key_spec(BgpBase.model_fields["neighbors"]) == KeySpec(
            ("neighbor_ip",), alt="id_"
        )

    def test_bgp_filters(self) -> None:
        assert get_key_spec(BgpBase.model_fields["filters"]) == KeySpec(
            ("name",), alt="id_"
        )

    def test_icmp_probes(self) -> None:
        assert get_key_spec(SegmentRoutes.model_fields["icmp_probes"]) == KeySpec(
            ("name",), alt="logical_id"
        )

    def test_icmp_responders(self) -> None:
        assert get_key_spec(SegmentRoutes.model_fields["icmp_responders"]) == KeySpec(
            ("name",), alt="logical_id"
        )
