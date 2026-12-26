"""Tests for LAN data model annotations."""

from pyvelo.client.models.configuration.device_settings.lan import (
    LanNetwork,
)
from pyvelo.core.fields import (
    get_resolvable,
)


class TestLanResolvable:
    def test_segment_id_resolvable(self) -> None:
        r = get_resolvable(LanNetwork.model_fields["segment_id"])
        assert r is not None
        assert r.attribute == "segment_id"
