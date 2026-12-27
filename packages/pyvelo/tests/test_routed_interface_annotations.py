"""Tests for routed interface data model annotations."""

from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceBase,
)
from pyvelo.core.fields import (
    get_resolvable,
)


class TestRoutedInterfaceResolvable:
    def test_segment_id_resolvable(self) -> None:
        r = get_resolvable(RoutedInterfaceBase.model_fields["segment_id"])
        assert r is not None
        assert r.attribute == "segment_id"
