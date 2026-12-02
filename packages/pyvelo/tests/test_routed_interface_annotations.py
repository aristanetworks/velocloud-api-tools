"""Tests for routed interface data model annotations."""

from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceBase,
)
from pyvelo.core.fields import (
    get_resolvable,
    has_override_flag,
    is_edge_local,
)


class TestRoutedInterfaceOverrideFlag:
    def test_override_flag(self) -> None:
        assert has_override_flag(RoutedInterfaceBase.model_fields["override"])

    def test_override_none_coerced_to_false(self) -> None:
        ri = RoutedInterfaceBase.model_validate({"override": None})
        assert ri.override is False

    def test_dhcp_server_edge_local(self) -> None:
        assert is_edge_local(RoutedInterfaceBase.model_fields["dhcp_server"])

    def test_description_edge_local(self) -> None:
        assert is_edge_local(RoutedInterfaceBase.model_fields["description"])


class TestRoutedInterfaceResolvable:
    def test_segment_id_resolvable(self) -> None:
        r = get_resolvable(RoutedInterfaceBase.model_fields["segment_id"])
        assert r is not None
        assert r.attribute == "segment_id"
