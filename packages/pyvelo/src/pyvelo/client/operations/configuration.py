"""The client's ``configuration/`` methods: profiles, modules and applications."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, Protocol

from pydantic import (
    MISSING,
    RootModel,
)

from pyvelo.client._client_protocol import VcoClientBaseProtocol
from pyvelo.client.exceptions import (
    ConfigConflictError,
    VcoHttpError,
    VcoOperationError,
    is_precondition_answer,
    is_precondition_failure,
    is_version_conflict,
)
from pyvelo.client.operations._tagging import (
    CONFIG,
    PM_FLOW,
    domain_tag,
    vco_method,
    vco_method_of,
)
from pyvelo.client.schemas.configuration import (
    AnyConfigurationModule,
    ConfigurationModuleList,
    ConfigurationModuleVersion,
    DeleteConfiguration,
    DeleteConfigurationModule,
    EdgeConfiguration,
    EnterpriseConfigurationProfile,
    GetAllApplicationsResult,
    GetApplicationsResult,
    GetConfiguration,
    GetConfigurationModules,
    GetIdentifiableApplications,
    GetRoutableApplications,
    InsertConfigurationModule,
    InsertConfigurationModuleResult,
    InsertedConfigurationModule,
    UpdateConfiguration,
    UpdateConfigurationModule,
    UpdateConfigurationModuleResult,
)
from pyvelo.client.schemas.profiles import (
    CreateProfile,
    CreateProfileResult,
)
from pyvelo.core import RowsModifiedConfirmation, VcoModel

if TYPE_CHECKING:
    from collections.abc import Sequence


_REFS_NOT_LOADED: dict[str, object] = {"refs_loaded": False}


class _RawConfiguration(RootModel[dict[str, Any]]):
    """A configuration as the JSON object it came as.

    Its class is not known until its ``name`` is read.
    """


class _ConfigurationRows(VcoModel):
    """A configuration read with its modules.

    Each module row is left as the JSON object it came as.
    """

    modules: list[dict[str, Any]] | MISSING = MISSING


class ConfigurationMixin(Protocol):
    """Operations for configuration/ API endpoints."""

    @domain_tag(CONFIG)
    async def create_enterprise_profile(
        self: VcoClientBaseProtocol, request: CreateProfile
    ) -> CreateProfileResult:
        """Create a new enterprise configuration profile."""
        return await self.portal(
            "configuration/cloneEnterpriseTemplate", request, CreateProfileResult
        )

    @domain_tag(CONFIG)
    async def get_configuration(
        self: VcoClientBaseProtocol, request: GetConfiguration
    ) -> EdgeConfiguration | EnterpriseConfigurationProfile:
        """Retrieve a configuration by ID, optionally with its modules.

        The ID can be for an enterprise profile or for an edge configuration. Edge
        configuration IDs can be retrieved in the edge's configuration stack and
        subsequently passed to this tool.

        A configuration named ``Edge Specific Profile`` is an ``EdgeConfiguration``,
        any other an ``EnterpriseConfigurationProfile``.
        """
        raw = await self.portal(
            "configuration/getConfiguration", request, _RawConfiguration
        )
        text = json.dumps(raw.root)
        if raw.root.get("name") == "Edge Specific Profile":
            return EdgeConfiguration.model_validate_json(text)
        return EnterpriseConfigurationProfile.model_validate_json(text)

    @domain_tag(CONFIG)
    async def get_configuration_rows(
        self: VcoClientBaseProtocol, request: GetConfiguration
    ) -> list[dict[str, Any]]:
        """The module rows of a configuration, each as the JSON object it came as.

        One ``configuration/getConfiguration`` request, which holds the rows
        only when *request* asks for its modules (``with_`` holds
        ``GetConfigurationWith.MODULES``); a configuration with none answers
        an empty list. No row is parsed, so a row that does not parse as its
        module is returned like the others.

        Raises ``ValidationError`` when what the VCO answers is not a
        configuration.
        """
        config = await self.portal(
            "configuration/getConfiguration", request, _ConfigurationRows
        )
        return config.modules if config.modules is not MISSING else []

    @domain_tag(CONFIG)
    async def delete_enterprise_profile(
        self: VcoClientBaseProtocol, request: DeleteConfiguration
    ) -> RowsModifiedConfirmation:
        """Delete a configuration/profile from the enterprise."""
        return await self.portal(
            "configuration/deleteConfiguration",
            request,
            RowsModifiedConfirmation,
        )

    @domain_tag(CONFIG)
    async def update_configuration(
        self: VcoClientBaseProtocol, request: UpdateConfiguration
    ) -> RowsModifiedConfirmation:
        """Change a configuration's own attributes, such as a profile's name."""
        return await self.portal(
            "configuration/updateConfiguration",
            request,
            RowsModifiedConfirmation,
        )

    @domain_tag(CONFIG)
    async def delete_configuration_module(
        self: VcoClientBaseProtocol, request: DeleteConfigurationModule
    ) -> RowsModifiedConfirmation:
        """Delete one module of a configuration, by the module's ID.

        The result holds the answer's ``error`` and ``rows``, each None when
        the answer has none; where the VCO gives a row count, 0 means nothing
        was deleted.
        """
        return await self.portal(
            "configuration/deleteConfigurationModule",
            request,
            RowsModifiedConfirmation,
        )

    @domain_tag(CONFIG)
    async def get_configuration_modules(
        self: VcoClientBaseProtocol, request: GetConfigurationModules
    ) -> Sequence[AnyConfigurationModule]:
        """Get the module rows of a configuration, each with its data as JSON."""
        result = await self.portal(
            "configuration/getConfigurationModules",
            request,
            ConfigurationModuleList,
            validation_context=_REFS_NOT_LOADED,
        )
        return result.root

    @domain_tag(CONFIG)
    async def get_configuration_module_versions(
        self: VcoClientBaseProtocol, request: GetConfigurationModules
    ) -> Sequence[ConfigurationModuleVersion]:
        """The identity and ``version`` of each module row *request* selects.

        One ``configuration/getConfigurationModules`` request, sent with
        ``noData`` whatever *request* says, so that no row's data or refs is
        read or parsed.
        """
        return await self.portal_list(
            "configuration/getConfigurationModules",
            request.model_copy(update={"no_data": True}),
            ConfigurationModuleVersion,
        )

    @domain_tag(CONFIG)
    async def insert_configuration_module(
        self: VcoClientBaseProtocol,
        request: InsertConfigurationModule,
    ) -> InsertConfigurationModuleResult | AnyConfigurationModule:
        """Insert a new module into a profile or edge-specific configuration.

        With ``return_data`` the result is the module row as stored; otherwise, or
        from a VCO that ignores ``returnData``, the result is the new module's ID.
        """
        result: InsertConfigurationModuleResult | AnyConfigurationModule
        if request.return_data is True:
            answer = await self.portal(
                "configuration/insertConfigurationModule",
                request,
                InsertedConfigurationModule,
                validation_context=_REFS_NOT_LOADED,
            )
            result = answer.root
        else:
            result = await self.portal(
                "configuration/insertConfigurationModule",
                request,
                InsertConfigurationModuleResult,
            )
        if isinstance(result, InsertConfigurationModuleResult) and isinstance(
            result.error, str
        ):
            raise VcoOperationError("insert configuration module", result.error)
        return result

    @domain_tag(CONFIG)
    async def update_configuration_module(
        self: VcoClientBaseProtocol,
        request: UpdateConfigurationModule,
    ) -> AnyConfigurationModule | None:
        """Update an existing configuration module's data and, optionally, refs.

        A ``version`` that is not current raises ``ConfigConflictError``: a VCO
        with its conditional check on refuses with a precondition error (whatever
        the HTTP status), one with it off answers that no rows were modified, or,
        with ``return_data``, the current row unchanged, which reads as a write.
        With ``return_data`` the result is the stored row. Without it, or when the
        VCO answers a row count, the result is None.
        """
        version = request.version
        result: AnyConfigurationModule | RowsModifiedConfirmation
        try:
            if request.return_data is True:
                answer = await self.portal(
                    "configuration/updateConfigurationModule",
                    request,
                    UpdateConfigurationModuleResult,
                )
                result = answer.root
            else:
                result = await self.portal(
                    "configuration/updateConfigurationModule",
                    request,
                    RowsModifiedConfirmation,
                )
        except VcoOperationError as error:
            if is_precondition_failure(error):
                raise ConfigConflictError(
                    request.configuration_module_id,
                    "" if version is MISSING else version,
                    "the VCO refused the version",
                ) from error
            raise
        except VcoHttpError as error:
            if is_precondition_answer(error.text):
                raise ConfigConflictError(
                    request.configuration_module_id,
                    "" if version is MISSING else version,
                    "the VCO refused the version",
                ) from error
            raise
        if not isinstance(result, RowsModifiedConfirmation):
            return result
        if version is not MISSING and is_version_conflict(
            error=result.error, rows=result.rows
        ):
            raise ConfigConflictError(
                request.configuration_module_id, version, "no rows were modified"
            )
        if result.error:
            raise VcoOperationError("update configuration module", result.error)
        if result.rows is None:
            raise VcoOperationError(
                "update configuration module",
                "the result is neither a module row nor a row count",
            )
        return None

    @domain_tag(CONFIG)
    async def get_identifiable_applications(
        self: VcoClientBaseProtocol, request: GetIdentifiableApplications
    ) -> GetApplicationsResult:
        """Get all applications identifiable through Deep Packet Inspection (DPI).

        Returns the complete application map of all applications that the VeloCloud DPI
        engine can identify in network traffic. The application map includes well-known
        SaaS applications (e.g., Office 365, Salesforce, Zoom), protocol-based
        applications, and custom-defined applications. Each entry includes the
        application name, category, and identification signatures. This map is used by
        business policies and QoS rules to steer and prioritize traffic by application.
        Useful for building application-aware policies and understanding what
        applications the SD-WAN can classify.

        Returns:
            Application map with application names, IDs, categories, and DPI signatures
        """
        return await self.portal(
            "configuration/getIdentifiableApplications",
            request,
            GetApplicationsResult,
        )

    @domain_tag(CONFIG)
    async def get_routable_applications(
        self: VcoClientBaseProtocol, request: GetRoutableApplications
    ) -> GetApplicationsResult:
        """Get all first-packet routable applications for an enterprise.

        Returns all applications that support first-packet routing, meaning the SD-WAN
        can identify and route traffic for these applications from the very first packet
        without waiting for DPI classification to complete. First-packet routing uses
        DNS-based or IP-based identification to immediately steer traffic to the correct
        path (direct internet, VPN, or gateway). This enables latency-sensitive
        applications to be correctly routed without the delay of full DPI analysis.
        Useful for understanding which applications benefit from immediate path
        selection.

        Returns:
            Array of first-packet routable application objects with application name,
            ID, and routing classification data
        """
        return await self.portal(
            "configuration/getRoutableApplications",
            request,
            GetApplicationsResult,
        )

    @domain_tag(CONFIG, PM_FLOW)
    @vco_method("configuration/getApplications")
    async def get_applications(
        self: VcoClientBaseProtocol, request: GetRoutableApplications
    ) -> GetAllApplicationsResult:
        """Get all applications, both DPI and routable.

        Returns:
            Object with separate sections for routable and all application details
        """
        return await self.portal(
            vco_method_of(_ConfiguringClient.get_applications),
            request,
            GetAllApplicationsResult,
        )


class _ConfiguringClient(VcoClientBaseProtocol, ConfigurationMixin, Protocol):
    """The transport and the configuration operations, together."""
