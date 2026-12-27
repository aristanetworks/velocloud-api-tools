"""Tests for edge schema models and field typing."""

from typing import TYPE_CHECKING, ClassVar, cast

import pytest
from pydantic import MISSING, ValidationError
from pyvelo.client.enums.edge import HaRole
from pyvelo.client.schemas.edge import (
    GetEdgeConfigurationModules,
    GetEdgeSdwanPeers,
    GetHaInterfaces,
)
from pyvelo.core import PaginatedVcoModel, VcoModel

if TYPE_CHECKING:
    from ._type_support import JsonObject


class TestGetEdgeSdwanPeersNotPaginated:
    def test_base_class(self) -> None:
        assert issubclass(GetEdgeSdwanPeers, VcoModel)
        assert not issubclass(GetEdgeSdwanPeers, PaginatedVcoModel)

    def test_schema_has_no_next_page_link(self) -> None:
        schema = GetEdgeSdwanPeers.model_json_schema()
        assert "nextPageLink" not in schema.get("properties", {})


class TestGetHaInterfacesRole:
    _EDGE_UUID: ClassVar[str] = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

    def test_role_accepts_enum_value(self) -> None:
        obj = GetHaInterfaces.model_validate(
            {"edgeLogicalId": self._EDGE_UUID, "role": "ACTIVE"}
        )
        assert obj.role == HaRole.ACTIVE

    def test_role_rejects_invalid_value(self) -> None:
        with pytest.raises(ValidationError):
            _ = GetHaInterfaces.model_validate(
                {"edgeLogicalId": self._EDGE_UUID, "role": "INVALID"}
            )

    def test_schema_exposes_enum_values(self) -> None:
        schema = cast("JsonObject", GetHaInterfaces.model_json_schema())
        defs = schema.get("$defs")
        assert isinstance(defs, dict)
        ha_role = defs.get("HaRole")
        assert isinstance(ha_role, dict)
        enum_values = ha_role.get("enum")
        assert isinstance(enum_values, list)
        names = [value for value in enum_values if isinstance(value, str)]
        assert len(names) == len(enum_values)
        assert set(names) == {"ACTIVE", "STANDBY"}


_EDGE_UUID = "00000000-0000-4000-8000-000000000001"


class TestGetEdgeConfigurationModulesRequest:
    def test_accepts_edge_id(self) -> None:
        req = GetEdgeConfigurationModules(edge_id=42)
        assert req.edge_id == 42
        assert req.edge_logical_id is MISSING

    def test_accepts_edge_logical_id(self) -> None:
        req = GetEdgeConfigurationModules.model_validate({"edgeLogicalId": _EDGE_UUID})
        assert req.edge_id is MISSING
        assert str(req.edge_logical_id) == _EDGE_UUID

    def test_rejects_missing_both_identifiers(self) -> None:
        with pytest.raises(Exception, match="edge_id or edge_logical_id is required"):
            _ = GetEdgeConfigurationModules()

    def test_accepts_enterprise_logical_id(self) -> None:
        req = GetEdgeConfigurationModules.model_validate(
            {
                "edgeLogicalId": _EDGE_UUID,
                "enterpriseLogicalId": "00000000-0000-4000-8000-000000000002",
            }
        )
        assert req.enterprise_logical_id is not MISSING
