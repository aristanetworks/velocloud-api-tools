"""Tests for LAN data model annotations."""

from pyvelo.client.models.configuration.device_settings.lan import (
    LanInterfaceBase,
    LanNetwork,
)
from pyvelo.core.fields import (
    has_override_flag,
)


class TestLanOverrideFlags:
    def test_interface_override(self) -> None:
        assert has_override_flag(LanInterfaceBase.model_fields["override"])

    def test_override_none_coerced_to_false(self) -> None:
        n = LanNetwork.model_validate({"name": "test", "vlanId": 1, "override": None})
        assert n.override is False
