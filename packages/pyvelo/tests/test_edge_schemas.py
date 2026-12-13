"""Tests for edge schema models and field typing."""

from typing import ClassVar, cast

import pytest
from pydantic import MISSING, ValidationError
from pyvelo.client.enums.configuration import ConfigurationModuleType
from pyvelo.client.enums.edge import HaRole
from pyvelo.client.schemas.edge import (
    CompositeDeviceSettingsModule,
    CompositeFirewallModule,
    CompositeManagementPlaneModule,
    EdgeConfigurationModulesResult,
    GetEdgeConfigurationModules,
    GetEdgeSdwanPeers,
    GetHaInterfaces,
)
from pyvelo.core import PaginatedVcoModel, VcoModel

from ._type_support import JsonObject, require_present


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


# ---------------------------------------------------------------------------
# GetEdgeConfigurationModules request
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# EdgeConfigurationModulesResult response
# ---------------------------------------------------------------------------

_FIRMWARE_DATA = {
    "buildNumber": "R550-20240101-GA",
    "profileDeviceFamily": "EDGE5X0",
    "profileVersion": "4.5.0",
    "softwarePackageId": 100,
    "softwarePackageName": "edge550-4.5.0",
    "version": "4.5.0",
    "windowDurationMins": 120,
    "windowed": False,
    "devicefamily": ["EDGE5X0"],
}

_COMPOSITE_RESPONSE: JsonObject = cast(
    "JsonObject",
    {
        "deviceSettings": {
            "version": "1718888888000",
            "schemaVersion": "3.0.0",
            "type": "ENTERPRISE",
            "data": {
                "lan": {"management": {"cidrIp": "192.168.2.1", "cidrPrefix": 24}},
                "segments": [],
            },
        },
        "firewall": {
            "version": "1718888888000",
            "schemaVersion": "3.0.0",
            "type": "ENTERPRISE",
            "data": {},
        },
        "QOS": {
            "version": "1718888888000",
            "schemaVersion": "3.0.0",
            "type": "ENTERPRISE",
            "data": {},
        },
        "WAN": {
            "version": "1718888888000",
            "schemaVersion": "3.0.0",
            "type": "ENTERPRISE",
            "data": {},
        },
        "controlPlane": {
            "version": "1718888888000",
            "schemaVersion": "3.0.0",
            "type": "ENTERPRISE",
            "data": {
                "gatewaySelection": {
                    "primary": "auto",
                    "secondary": "auto",
                    "mode": "dynamic",
                }
            },
        },
        "managementPlane": {
            "version": "1718888888000",
            "schemaVersion": "3.0.0",
            "type": "ENTERPRISE",
            "data": {
                "heartBeatSeconds": 30,
                "managementPlaneProxy": {
                    "primary": "vco1.example.com",
                    "secondary": None,
                },
                "statsUploadSeconds": 300,
                "timeSliceSeconds": 60,
            },
        },
        "imageUpdate": {
            "version": "1718888888000",
            "schemaVersion": "3.0.0",
            "type": "ENTERPRISE",
            "data": {
                "buildNumber": "R550-20240101-GA",
                "profileDeviceFamily": "EDGE5X0",
                "profileVersion": "4.5.0",
                "softwarePackageId": 100,
                "softwarePackageName": "edge550-4.5.0",
                "version": "4.5.0",
                "windowDurationMins": 120,
                "windowed": False,
                "devicefamily": ["EDGE5X0"],
                "modemFirmware": _FIRMWARE_DATA,
                "platformFirmware": _FIRMWARE_DATA,
                "factoryFirmware": _FIRMWARE_DATA,
            },
        },
    },
)


class TestEdgeConfigurationModulesResult:
    def test_parses_full_response(self) -> None:
        result = EdgeConfigurationModulesResult.model_validate(_COMPOSITE_RESPONSE)
        device_settings = require_present(result.device_settings)
        firewall = require_present(result.firewall)
        qos = require_present(result.qos)
        wan = require_present(result.wan)
        control_plane = require_present(result.control_plane)
        management_plane = require_present(result.management_plane)
        image_update = require_present(result.image_update)
        assert isinstance(device_settings, CompositeDeviceSettingsModule)
        assert isinstance(firewall, CompositeFirewallModule)
        assert qos is not None
        assert wan is not None
        assert control_plane is not None
        assert isinstance(management_plane, CompositeManagementPlaneModule)
        assert image_update is not None
        for module in (
            device_settings,
            firewall,
            qos,
            wan,
            control_plane,
            management_plane,
            image_update,
        ):
            assert isinstance(require_present(module.data), dict)
        assert firewall.raw_data == {}

    def test_module_type_is_parsed(self) -> None:
        result = EdgeConfigurationModulesResult.model_validate(_COMPOSITE_RESPONSE)
        firewall = require_present(result.firewall)
        assert firewall is not None
        assert firewall.type_ == ConfigurationModuleType.ENTERPRISE

    def test_partial_response_only_firewall(self) -> None:
        partial: JsonObject = cast(
            "JsonObject",
            {
                "firewall": {
                    "version": "1718888888000",
                    "schemaVersion": "3.0.0",
                    "type": "ENTERPRISE",
                    "data": {},
                }
            },
        )
        result = EdgeConfigurationModulesResult.model_validate(partial)
        assert isinstance(result.firewall, CompositeFirewallModule)
        assert result.device_settings is MISSING
        assert result.qos is MISSING
        assert result.management_plane is MISSING

    def test_null_module_value(self) -> None:
        payload = {"firewall": None, "QOS": None}
        result = EdgeConfigurationModulesResult.model_validate(payload)
        assert result.firewall is None
        assert result.qos is None

    def test_roundtrip_serialization(self) -> None:
        result = EdgeConfigurationModulesResult.model_validate(_COMPOSITE_RESPONSE)
        dumped = result.model_dump(by_alias=True, exclude_unset=True)
        assert "QOS" in dumped
        assert "WAN" in dumped
        assert "deviceSettings" in dumped
        reparsed = EdgeConfigurationModulesResult.model_validate(dumped)
        reparsed_firewall = require_present(reparsed.firewall)
        result_firewall = require_present(result.firewall)
        assert reparsed_firewall is not None
        assert result_firewall is not None
        assert reparsed_firewall.version == result_firewall.version
