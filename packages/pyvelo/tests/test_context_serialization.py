"""Tests for context-aware serialization and ContextView introspection."""

from typing import Annotated, cast

import pytest
from layered_models import Mod
from pydantic import MISSING, Field
from pyvelo.client.models.configuration import DeviceSettingsData, WanData
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceDhcpServer,
    RoutedInterfaceGe,
    RoutedSubInterface,
)
from pyvelo.core import (
    Alias,
    ConfigContext,
    Edge,
    VcoModel,
)
from pyvelo.core.fields import WireOmit
from pyvelo.engine.annotations import Default, LayerFlag

from ._type_support import JsonObject


class Inner(VcoModel):
    x: int = 0
    y: str = "kept"


class EdgeProfileModel(VcoModel):
    name: str = "default_name"
    override: Annotated[bool | MISSING, WireOmit.PROFILE] = True
    enabled: bool = False
    tags: list[str] = Field(default_factory=list)
    inner: Inner = Field(default_factory=Inner)


class NestedOuter(VcoModel):
    child: EdgeProfileModel = Field(default_factory=EdgeProfileModel)
    extra: str = ""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _config_context(model: VcoModel) -> ConfigContext | None:
    return model.config_context


# ---------------------------------------------------------------------------
# Parity: model_dump(compact) matches old compact_dump behavior
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Alias control
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# No context: standard Pydantic output
# ---------------------------------------------------------------------------


class TestNoContext:
    def test_model_dump_without_context_is_standard(self) -> None:
        m = EdgeProfileModel(name="test", override=True, enabled=False)
        d = m.model_dump()
        # Standard Pydantic dump includes all fields with aliases
        assert "override" in d or "Override" in d  # by_alias=True by default
        assert "name" in d or "Name" in d

    def test_model_dump_includes_missing_as_excluded(self) -> None:
        """Standard model_dump with exclude_unset handles MISSING fields."""
        m = EdgeProfileModel()
        d = m.model_dump(exclude_unset=True)
        # This should still work via Pydantic's handler
        assert isinstance(d, dict)


# ---------------------------------------------------------------------------
class TestModelValidateContext:
    def test_model_validate_sets_context(self) -> None:
        """model_validate with config_level sets _config_context on the root."""
        m = EdgeProfileModel.model_validate(
            {"name": "test", "override": True},
            context={"config_level": ConfigContext.EDGE},
        )
        assert _config_context(m) is ConfigContext.EDGE

    def test_model_validate_propagates_to_nested(self) -> None:
        """Validation context propagates to nested VcoModel instances."""
        m = NestedOuter.model_validate(
            {"child": {"name": "inner", "override": True}, "extra": "val"},
            context={"config_level": ConfigContext.PROFILE},
        )
        assert _config_context(m) is ConfigContext.PROFILE
        assert _config_context(m.child) is ConfigContext.PROFILE

    def test_model_validate_without_context_leaves_none(self) -> None:
        """model_validate without context leaves _config_context as None."""
        m = EdgeProfileModel.model_validate({"name": "test"})
        assert _config_context(m) is None

    def test_model_validate_json_sets_context(self) -> None:
        """model_validate_json also propagates context."""
        m = EdgeProfileModel.model_validate_json(
            '{"name": "test", "override": true}',
            context={"config_level": ConfigContext.EDGE},
        )
        assert _config_context(m) is ConfigContext.EDGE


# ---------------------------------------------------------------------------
# Union-typed field with per-context defaults (bool | list | None)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# VCO-format serialization (by_alias=True, defaults preserved)
# ---------------------------------------------------------------------------


class VcoFormatModel(VcoModel):
    """Model with edge-only, profile-only, shared, and aliased fields."""

    # Edge-only: omitted at profile level
    edge_override: Annotated[bool, WireOmit.PROFILE] = True
    # Profile-only: omitted at edge level
    profile_baseline: Annotated[str | MISSING, WireOmit.EDGE] = MISSING
    # Present in both, different defaults per context
    log_level: Annotated[int, Default(0, ("profile",)), Default(1, ("edge",))] = 0
    # Shared field with no context_defaults (always present)
    description: str = "default"
    # Aliased field, edge-only
    source_port: Annotated[int, Alias("sport"), WireOmit.PROFILE] = -1
    # Aliased field, profile-only
    default_action: Annotated[str, Alias("defAction"), WireOmit.EDGE] = "allow"


def _vco_dump(model: VcoModel) -> JsonObject:
    return cast("JsonObject", model.model_dump(by_alias=True))


class TestVcoFormatSerialization:
    """VCO-format output: camelCase aliases and all defaults.

    Only context-absent (MISSING) fields are excluded.
    """

    # -- Edge serialization --------------------------------------------------

    def test_edge_includes_edge_only_fields(self) -> None:
        m = VcoFormatModel(
            edge_override=False, log_level=3, description="test"
        ).for_edge()
        d = _vco_dump(m)
        assert d["edgeOverride"] is False
        assert d["logLevel"] == 3
        assert d["description"] == "test"

    def test_edge_omits_profile_only_fields(self) -> None:
        """Profile-only fields (declared edge omission) are excluded."""
        m = VcoFormatModel(edge_override=False, description="test").for_edge()
        d = _vco_dump(m)
        assert "profileBaseline" not in d
        assert "defAction" not in d

    def test_edge_default_value_included(self) -> None:
        """edge_override=True is the field default but VCO format keeps it."""
        m = VcoFormatModel(description="test").for_edge()
        d = _vco_dump(m)
        assert d["edgeOverride"] is True

    def test_edge_alias_sport_included(self) -> None:
        m = VcoFormatModel(source_port=443, description="test").for_edge()
        d = _vco_dump(m)
        assert d["sport"] == 443
        assert "sourcePort" not in d  # alias takes precedence

    def test_edge_alias_sport_default_included(self) -> None:
        """sport=-1 is the field default but VCO format keeps it."""
        m = VcoFormatModel(description="test").for_edge()
        d = _vco_dump(m)
        assert d["sport"] == -1

    # -- Profile serialization -----------------------------------------------

    def test_profile_includes_profile_only_fields(self) -> None:
        m = VcoFormatModel(
            profile_baseline="strict", log_level=5, description="test"
        ).for_profile()
        d = _vco_dump(m)
        assert d["profileBaseline"] == "strict"
        assert d["logLevel"] == 5
        assert d["description"] == "test"

    def test_profile_omits_edge_only_fields(self) -> None:
        """Edge-only fields (declared profile omission) are excluded."""
        m = VcoFormatModel(profile_baseline="strict", description="test").for_profile()
        d = _vco_dump(m)
        assert "edgeOverride" not in d
        assert "sport" not in d

    def test_profile_alias_def_action_included(self) -> None:
        m = VcoFormatModel(default_action="deny", description="test").for_profile()
        d = _vco_dump(m)
        assert d["defAction"] == "deny"
        assert "defaultAction" not in d  # alias takes precedence

    def test_profile_alias_def_action_default_included(self) -> None:
        """defAction='allow' is the field default but VCO format keeps it."""
        m = VcoFormatModel(description="test").for_profile()
        d = _vco_dump(m)
        assert d["defAction"] == "allow"

    # -- Defaults are preserved (not omitted like compact) -------------------

    def test_edge_log_level_at_context_default_included(self) -> None:
        """log_level=1 matches edge context default but VCO format keeps it."""
        m = VcoFormatModel(log_level=1, description="test").for_edge()
        d = _vco_dump(m)
        assert d["logLevel"] == 1

    def test_profile_log_level_at_context_default_included(self) -> None:
        """log_level=0 matches profile context default but VCO format keeps it."""
        m = VcoFormatModel(log_level=0, description="test").for_profile()
        d = _vco_dump(m)
        assert d["logLevel"] == 0

    def test_shared_field_default_included(self) -> None:
        """Shared field at default value is still included in VCO format."""
        m = VcoFormatModel().for_edge()
        d = _vco_dump(m)
        assert d["description"] == "default"

    # -- MISSING-valued fields excluded --------------------------------------

    def test_missing_valued_field_excluded(self) -> None:
        """profile_baseline defaults to MISSING -> excluded from VCO output."""
        m = VcoFormatModel(description="test").for_profile()
        d = _vco_dump(m)
        assert "profileBaseline" not in d

    # -- Full round-trip: edge vs profile produce disjoint key sets ----------

    def test_edge_and_profile_key_sets_disjoint_for_exclusive_fields(self) -> None:
        """Edge-only and profile-only keys never appear in the other context."""
        edge = VcoFormatModel(
            edge_override=False, source_port=80, log_level=2, description="e"
        ).for_edge()
        profile = VcoFormatModel(
            profile_baseline="strict",
            default_action="deny",
            log_level=2,
            description="p",
        ).for_profile()
        d_edge = _vco_dump(edge)
        d_profile = _vco_dump(profile)

        edge_only_keys = {"edgeOverride", "sport"}
        profile_only_keys = {"profileBaseline", "defAction"}

        assert edge_only_keys.isdisjoint(d_profile.keys())
        assert profile_only_keys.isdisjoint(d_edge.keys())


def test_inheritable_edge_value_is_written_only_when_stored() -> None:
    assert Mod[Edge].model_validate({}).model_dump(include={"enabled"}) == {}
    assert Mod[Edge].model_validate({"enabled": True}).model_dump(
        include={"enabled"}
    ) == {"enabled": True}


def test_a_typed_profile_does_not_instantiate_missing_sections() -> None:
    settings = DeviceSettingsData.model_validate(
        {"lan": {}, "segments": []}
    ).for_profile()
    assert settings.model_dump(
        include={"ha", "ntp", "ntp_server", "radio_settings"}
    ) == {"ha": {}}


def test_an_explicit_dump_level_reaches_nested_and_default_children() -> None:
    settings = DeviceSettingsData.model_validate(
        {
            "lan": {},
            "segments": [],
            "ntp": {"enabled": True},
            "radioSettings": {"country": "US"},
        }
    ).for_edge()
    selected = {"ha", "ntp", "radio_settings", "models"}
    edge = settings.model_dump(include=selected)
    assert set(edge) == {"ha", "radioSettings"}
    assert edge["ha"]["interface"] == "GE1"
    assert edge["radioSettings"] == {"country": "US", "radios": []}
    assert settings.model_dump(
        include=selected, context={"config_level": ConfigContext.PROFILE}
    ) == {
        "ha": {},
        "ntp": {"enabled": True, "servers": []},
        "radioSettings": {"country": "US", "radios": []},
        "models": {},
    }


@pytest.mark.parametrize("by_alias", [False, True])
def test_profile_omits_stated_dhcp_fields_with_either_key_spelling(
    *, by_alias: bool
) -> None:
    wire = {"baseDhcpAddr": 22, "numDhcpAddr": 11, "enabled": False}
    python_names = {"base_dhcp_address": 22, "dhcp_address_count": 11, "enabled": False}
    dhcp = RoutedInterfaceDhcpServer.model_validate(wire)
    stated = wire if by_alias else python_names
    for level, expected in (
        (None, stated),
        (ConfigContext.EDGE, stated),
        (ConfigContext.PROFILE, {}),
    ):
        assert (
            dhcp.model_dump(
                exclude_unset=True, by_alias=by_alias, context={"config_level": level}
            )
            == expected
        )


def test_a_typed_profile_keeps_stated_wan_lists() -> None:
    wire = {"networks": [], "links": []}
    assert (
        WanData.model_validate(wire).for_profile().model_dump(exclude_unset=True)
        == wire
    )


def test_a_declared_layer_flag_is_omitted_from_a_typed_profile() -> None:
    class Flagged(VcoModel):
        selected: Annotated[bool, Alias("isSelected"), LayerFlag(shown=False)] = True

    model = Flagged(selected=False)
    assert model.for_profile().model_dump() == {}
    assert model.for_edge().model_dump() == {"isSelected": False}


@pytest.mark.parametrize(
    ("cls", "key"),
    [
        (RoutedInterfaceGe, {"name": "GE3"}),
        (
            RoutedSubInterface,
            {"subinterfaceId": 10, "subinterfaceType": "SUB_INTERFACE"},
        ),
    ],
)
@pytest.mark.parametrize("level", [ConfigContext.PROFILE, ConfigContext.EDGE])
def test_a_typed_interface_keeps_its_description_on_either_layer(
    cls: type[VcoModel], key: JsonObject, level: ConfigContext
) -> None:
    held = cls.model_validate({**key, "description": "uplink"})
    dumped = held.model_dump(
        include={"description"}, by_alias=True, context={"config_level": level}
    )
    assert dumped == {"description": "uplink"}
