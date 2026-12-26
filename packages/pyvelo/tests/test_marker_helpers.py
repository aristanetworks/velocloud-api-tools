"""Tests for marker introspection helpers."""

from typing import Annotated

from pydantic import MISSING, Field
from pyvelo.client.models.configuration.firewall.rules import FirewallOutboundRule
from pyvelo.client.models.configuration.qos.rule import QosRule
from pyvelo.core import VcoModel
from pyvelo.core.fields import (
    KeyField,
    Resolvable,
    get_key_spec,
    get_resolvable,
)
from pyvelo.core.identity import SegmentIdentity


class Item(VcoModel):
    name: str


class MarkedModel(VcoModel):
    items: Annotated[list[Item], KeyField("name")] = Field(default_factory=list)
    segment_id: Annotated[int, Resolvable(SegmentIdentity, lambda i: i.segment_id)] = 0
    plain: str = ""


class TestGetKeySpec:
    def test_returns_key_path_for_keyfield(self) -> None:
        fi = MarkedModel.model_fields["items"]
        spec = get_key_spec(fi)
        assert spec is not None
        assert spec.paths == ("name",)

    def test_returns_none_for_non_keyfield(self) -> None:
        fi = MarkedModel.model_fields["plain"]
        assert get_key_spec(fi) is None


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


def test_a_new_firewall_rule_and_a_new_qos_rule_have_no_id() -> None:
    for model in (FirewallOutboundRule, QosRule):
        rule_id = model.model_fields["rule_logical_id"]
        assert rule_id.default is MISSING
        assert rule_id.default_factory is None
