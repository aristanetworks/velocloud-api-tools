"""Tests for segment sub-model annotations."""

from pyvelo.client.models.configuration.device_settings.segment import (
    SegmentCss,
)


class TestSegmentOverrideFlags:
    def test_css_default_is_false(self) -> None:
        css = SegmentCss.model_validate({})
        assert css.override is False
