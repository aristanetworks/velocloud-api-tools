"""Tests for marker introspection helpers."""

from typing import Annotated

import pytest
from pydantic import MISSING
from pyvelo.client.models.configuration.device_settings.segment import (
    BgpFilter,
    BgpNeighbor,
)
from pyvelo.client.models.configuration.firewall.rules import FirewallOutboundRule
from pyvelo.client.models.configuration.qos.rule import QosRule
from pyvelo.client.models.configuration.wan.link import WanLinkCosEntry
from pyvelo.core import VcoModel
from pyvelo.core.fields import (
    Resolvable,
    get_resolvable,
)
from pyvelo.core.identity import SegmentIdentity


class MarkedModel(VcoModel):
    segment_id: Annotated[int, Resolvable(SegmentIdentity, lambda i: i.segment_id)] = 0
    plain: str = ""


class TestGetResolvable:
    def test_returns_info_for_resolvable_field(self) -> None:
        fi = MarkedModel.model_fields["segment_id"]
        r = get_resolvable(fi)
        assert r is not None
        assert r.identity_type is SegmentIdentity
        assert r.attribute == "segment_id"

    def test_returns_none_for_non_resolvable(self) -> None:
        fi = MarkedModel.model_fields["plain"]
        assert get_resolvable(fi) is None


@pytest.mark.parametrize(
    ("model", "name"),
    [
        (FirewallOutboundRule, "rule_logical_id"),
        (QosRule, "rule_logical_id"),
        (BgpFilter, "id_"),
        (BgpNeighbor, "id_"),
        (WanLinkCosEntry, "id"),
    ],
)
def test_an_item_given_no_id_has_none(model: type[VcoModel], name: str) -> None:
    field_info = model.model_fields[name]
    assert field_info.default is MISSING
    assert field_info.default_factory is None
