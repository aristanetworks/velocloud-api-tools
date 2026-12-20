"""The client's methods for the VCO itself: its version, properties and inventory.

The ``system/``, ``systemProperty/``, ``vcoDiagnostics/`` (the database
diagnostics) and ``vcoInventory/`` (the pending inventory) methods.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from pyvelo.client.operations._tagging import SYSTEM, domain_tag
from pyvelo.client.schemas.system import (
    GetSystemProperties,
    GetSystemProperty,
    GetVersionInfo,
    SystemPropertyDetailResult,
    SystemPropertyResult,
    VersionInfoResult,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.client._client_protocol import VcoClientBaseProtocol


class SystemMixin(Protocol):
    """Operations for the API endpoints of the VCO itself.

    These are the system/, systemProperty/, vcoDiagnostics/, and vcoInventory/
    endpoints.
    """

    # --- systemProperty/ endpoints ---

    @domain_tag(SYSTEM)
    async def get_system_properties(
        self: VcoClientBaseProtocol, request: GetSystemProperties
    ) -> Sequence[SystemPropertyResult]:
        """Get all VCO system properties.

        Returns the complete set of system-level properties configured on the VeloCloud
        Orchestrator. System properties are global key-value settings that control VCO
        behavior, feature flags, default values, and operational parameters across all
        enterprises and partners. Examples include session timeout, maximum API request
        sizes, feature toggles, and default configuration values. Useful for
        understanding VCO-wide settings and troubleshooting system-level behavior.

        Returns:
            Array of system property objects, each with name, value, dataType,
            defaultValue, and description
        """
        return await self.portal_list(
            "systemProperty/getSystemProperties",
            request,
            SystemPropertyResult,
        )

    @domain_tag(SYSTEM)
    async def get_system_property(
        self: VcoClientBaseProtocol, request: GetSystemProperty
    ) -> SystemPropertyDetailResult:
        """Get a specific VCO system property by name or ID.

        Retrieves a single system property identified by name or object ID. System
        properties are global VCO-level settings that control platform behavior, feature
        availability, and default configuration values. Each property has a name, value,
        data type, and default value. Useful for querying specific VCO settings without
        fetching the entire property list.

        Returns:
            System property object with name, value, dataType, defaultValue, and
            description
        """
        return await self.portal(
            "systemProperty/getSystemProperty",
            request,
            SystemPropertyDetailResult,
        )

    # --- system/ endpoints ---

    @domain_tag(SYSTEM)
    async def get_version_info(
        self: VcoClientBaseProtocol, request: GetVersionInfo
    ) -> VersionInfoResult:
        """Get the VeloCloud Orchestrator software version information.

        Returns the system version information for the VCO, including the software
        version number, build number, and release details. Useful for verifying which
        version of the orchestrator software is running, checking compatibility with
        edge software versions, and documenting the deployment for support purposes.

        Returns:
            Version information object with software version, build number, and release
            details
        """
        return await self.portal("system/getVersionInfo", request, VersionInfoResult)

    # --- vcoDiagnostics/ endpoints ---

    # --- vcoInventory/ endpoints ---
