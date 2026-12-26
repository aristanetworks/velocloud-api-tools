"""Tests for WAN data model annotations."""

from pyvelo.client.models.configuration.wan.root import WanData
from pyvelo.core import KeySpec
from pyvelo.core.fields import get_key_spec


class TestWanKeyFields:
    def test_links_keyed_by_internal_id_and_family(self) -> None:
        assert get_key_spec(WanData.model_fields["links"]) == KeySpec(
            ("internal_id", "addressing_version")
        )

    def test_networks_keyed_by_internal_id_and_family(self) -> None:
        assert get_key_spec(WanData.model_fields["networks"]) == KeySpec(
            ("internal_id", "addressing_version")
        )
