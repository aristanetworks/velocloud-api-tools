"""Tests for LAN data model annotations."""

from pyvelo.client.models.configuration.device_settings.lan import (
    LanNetwork,
    LanSettings,
)
from pyvelo.core.fields import (
    get_key_spec,
    get_resolvable,
)


class TestLanKeyFields:
    def test_interfaces_keyed_by_name(self) -> None:
        spec = get_key_spec(LanSettings.model_fields["interfaces"])
        assert spec is not None
        assert spec.paths == ("name",)

    def test_networks_keyed_by_vlan_id(self) -> None:
        spec = get_key_spec(LanSettings.model_fields["networks"])
        assert spec is not None
        assert spec.paths == ("vlan_id",)


class TestLanOverrideFlags:
    def test_override_none_coerced_to_false(self) -> None:
        n = LanNetwork.model_validate({"name": "test", "vlanId": 1, "override": None})
        assert n.override is False


class TestLanResolvable:
    def test_segment_id_resolvable(self) -> None:
        r = get_resolvable(LanNetwork.model_fields["segment_id"])
        assert r is not None
        assert r.attribute == "segment_id"
