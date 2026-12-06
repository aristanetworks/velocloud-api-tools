"""Tests for composable Annotated markers.

Alias, EdgeOnly, ProfileOnly, Normalizer, ContextDefault.
"""

from typing import Annotated

from pydantic import MISSING
from pyvelo.core import (
    Alias,
    NoneIsFalse,
    VcoModel,
)
from pyvelo.core.fields import WireOmit

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_COMPACT = {"compact": True}


# ---------------------------------------------------------------------------
# Test models
# ---------------------------------------------------------------------------


class AliasModel(VcoModel):
    type_: Annotated[str, Alias("type")] = "Radius"
    dh_group: Annotated[int | MISSING, Alias("DHGroup")] = MISSING


class EdgeOnlyModel(VcoModel):
    override: Annotated[bool, WireOmit.PROFILE] = True
    enabled: Annotated[bool, WireOmit.PROFILE] = False
    name: str = "default"


class ComposedModel(VcoModel):
    override: Annotated[bool, NoneIsFalse, WireOmit.PROFILE] = True
    enabled: Annotated[bool, WireOmit.PROFILE] = False


class AliasEdgeOnly(VcoModel):
    base_dhcp_addr: Annotated[int, Alias("baseDhcpAddr"), WireOmit.PROFILE] = 13


# ---------------------------------------------------------------------------
# TestAliasMarker
# ---------------------------------------------------------------------------


class TestAliasMarker:
    def test_validates_from_vco_key(self) -> None:
        m = AliasModel.model_validate({"type": "LDAP", "DHGroup": 14})
        assert m.type_ == "LDAP"
        assert m.dh_group == 14

    def test_validates_from_python_name(self) -> None:
        m = AliasModel(type_="LDAP", dh_group=14)
        assert m.type_ == "LDAP"
        assert m.dh_group == 14

    def test_serializes_to_vco_key(self) -> None:
        m = AliasModel(type_="LDAP", dh_group=14)
        d = m.model_dump()
        assert "type" in d
        assert "DHGroup" in d
        assert d["type"] == "LDAP"
        assert d["DHGroup"] == 14

    def test_round_trip(self) -> None:
        original = {"type": "LDAP", "DHGroup": 14}
        m = AliasModel.model_validate(original)
        dumped = m.model_dump()
        assert dumped["type"] == "LDAP"
        assert dumped["DHGroup"] == 14

    def test_missing_default(self) -> None:
        m = AliasModel()
        assert m.dh_group is MISSING


# ---------------------------------------------------------------------------
# TestEdgeOnlyMarker
# ---------------------------------------------------------------------------


class TestEdgeOnlyMarker:
    def test_vco_format_omits_at_profile(self) -> None:
        m = EdgeOnlyModel(override=True, enabled=True).for_profile()
        d = m.model_dump(by_alias=False)
        assert "override" not in d
        assert "enabled" not in d
        assert d["name"] == "default"


# ---------------------------------------------------------------------------
# TestProfileOnlyMarker
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# TestNormMarker
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# TestCtxDefaultMarker
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# TestComposition
# ---------------------------------------------------------------------------


class TestComposition:
    def test_none_is_false_plus_edge_only(self) -> None:
        m = ComposedModel.model_validate({"override": None})
        assert m.override is False

    def test_alias_plus_edge_only_serializes_vco_key(self) -> None:
        m = AliasEdgeOnly(base_dhcp_addr=42)
        d = m.model_dump()
        assert "baseDhcpAddr" in d


# ---------------------------------------------------------------------------
# TestInheritance
# ---------------------------------------------------------------------------


class ParentModel(VcoModel):
    aliased: Annotated[str, Alias("aliasedKey")] = "parent"
    edge: Annotated[bool, WireOmit.PROFILE] = True


class ChildModel(ParentModel):
    child_field: str = "child"


class TestInheritance:
    def test_parent_alias_works_in_child(self) -> None:
        m = ChildModel.model_validate({"aliasedKey": "override"})
        assert m.aliased == "override"

    def test_child_serializes_parent_alias(self) -> None:
        m = ChildModel(aliased="val")
        d = m.model_dump()
        assert d["aliasedKey"] == "val"
