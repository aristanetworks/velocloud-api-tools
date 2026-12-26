"""Tests for routed interface data model annotations."""

from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceBase,
)
from pyvelo.core.fields import (
    get_resolvable,
)


class TestRoutedInterfaceOverrideFlag:
    def test_override_none_coerced_to_false(self) -> None:
        ri = RoutedInterfaceBase.model_validate({"override": None})
        assert ri.override is False


class TestRoutedInterfaceResolvable:
    def test_segment_id_resolvable(self) -> None:
        r = get_resolvable(RoutedInterfaceBase.model_fields["segment_id"])
        assert r is not None
        assert r.attribute == "segment_id"
