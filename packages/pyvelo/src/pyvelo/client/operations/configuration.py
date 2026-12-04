"""The client's ``configuration/`` methods: profiles, modules and applications."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, Protocol, overload

from pydantic import (
    MISSING,
    ConfigDict,
    Discriminator,
    RootModel,
    Tag,
)

from pyvelo.client.exceptions import (
    ConfigConflictError,
    LayerUnknownError,
    VcoHttpError,
    VcoOperationError,
    is_precondition_answer,
    is_precondition_failure,
    is_version_conflict,
)
from pyvelo.client.operations._tagging import CONFIG, PM_FLOW, domain_tag
from pyvelo.client.schemas.configuration import (
    AnyConfigurationModule,
    AnyStoredModule,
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
    UpdateConfigurationModule,
    UpdateConfigurationModuleResult,
)
from pyvelo.client.schemas.profiles import (
    CreateProfile,
    CreateProfileResult,
)
from pyvelo.core import ConfigContext, RowsModifiedConfirmation, VcoModel
from pyvelo.core.layers import Edge, Profile, layer_for

if TYPE_CHECKING:
    from pyvelo.client._client_protocol import VcoClientBaseProtocol


def _level_context(
    level: ConfigContext | None, *, refs_loaded: bool = True
) -> dict[str, object] | None:
    """The validation context that puts a returned module at config level *level*.

    *refs_loaded* is false for an answer that does not promise the module's refs.
    """
    context: dict[str, object] = {}
    if level is not None:
        context["config_level"] = level
    if not refs_loaded:
        context["refs_loaded"] = False
    return context or None


def _module_layer(level: ConfigContext | None) -> type[Edge | Profile]:
    """The stored layer a module at config level *level* is read as.

    A module with no level is not a firewall module (that class takes its
    level from its layer), and the others do not depend on the layer, so the
    edge layer stands for it.
    """
    return layer_for(level) if level is not None else Edge


def _require_level_for_a_firewall_row(
    request: InsertConfigurationModule, level: ConfigContext | None
) -> None:
    """``TypeError`` when the insert *request* for a firewall module names no *level*.

    It is raised when the request asks for its row back; nothing has been sent.

    A firewall row is of the edge layer or the profile layer and the answer
    does not say which; reading it as the wrong one would not raise.
    """
    if request.return_data is True and level is None and request.name == "firewall":
        raise TypeError(
            "the insert asks for the firewall module row back (return_data), and "
            "that row is read as a module of the edge layer or of the profile "
            "layer, which the answer does not say: pass "
            "level=ConfigContext.EDGE or level=ConfigContext.PROFILE. Nothing "
            "was sent"
        )


def _is_firewall_row(value: object) -> str:
    return (
        "firewall"
        if isinstance(value, Mapping) and value.get("name") == "firewall"  # pyright: ignore[reportUnknownMemberType]
        else "other"
    )


class _UnleveledAnswer(
    RootModel[
        Annotated[
            Annotated[dict[str, Any], Tag("firewall")]
            | Annotated[UpdateConfigurationModuleResult[Edge], Tag("other")],
            Discriminator(_is_firewall_row),
        ]
    ]
):
    """An update's answer when the layer of a row is not known.

    A firewall row stays the JSON object it came as, as its layer cannot be told;
    anything else is read as it is for an update.
    """

    model_config: ClassVar[ConfigDict] = ConfigDict(hide_input_in_errors=True)


def _unleveled_firewall_row(answer: dict[str, Any]) -> LayerUnknownError:
    """The ``LayerUnknownError`` for the firewall row *answer*.

    *answer* is the row an update was answered with when it was given no level.

    The request of an update does not name its module, so this cannot be known
    before it is sent. The error carries the row as the VCO answered it.
    """
    module_id = answer.get("id")
    return LayerUnknownError(
        "the update was sent and the VCO answered with the module's row, so the "
        "write is most likely stored; the row could not be read without its "
        "layer, which it does not say. Read the module again, or call with "
        "level=ConfigContext.EDGE or level=ConfigContext.PROFILE; the row is "
        "on .answer",
        module_id=module_id if isinstance(module_id, int) else None,
        answer=dict(answer),
    )


class _RawConfiguration(RootModel[dict[str, Any]]):
    """A configuration as the JSON object it came as.

    Its layer is not known until its ``name`` is read.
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

        The layer comes from the answer: a configuration named ``Edge Specific
        Profile`` is an ``EdgeConfiguration``, any other an
        ``EnterpriseConfigurationProfile``, and its modules are of that layer.
        """
        raw = await self.portal(
            "configuration/getConfiguration", request, _RawConfiguration
        )
        text = json.dumps(raw.root)
        if raw.root.get("name") == "Edge Specific Profile":
            return EdgeConfiguration.model_validate_json(text).for_edge()
        return EnterpriseConfigurationProfile.model_validate_json(text).for_profile()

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

    @overload
    async def get_configuration_modules(
        self: VcoClientBaseProtocol,
        request: GetConfigurationModules,
        *,
        layer: type[Edge],
    ) -> Sequence[AnyConfigurationModule[Edge]]: ...
    @overload
    async def get_configuration_modules(
        self: VcoClientBaseProtocol,
        request: GetConfigurationModules,
        *,
        layer: type[Profile],
    ) -> Sequence[AnyConfigurationModule[Profile]]: ...
    @domain_tag(CONFIG)
    async def get_configuration_modules(
        self: VcoClientBaseProtocol,
        request: GetConfigurationModules,
        *,
        layer: type[Edge | Profile],
    ) -> (
        Sequence[AnyConfigurationModule[Edge]]
        | Sequence[AnyConfigurationModule[Profile]]
    ):
        """Get configuration modules for a specific configuration.

        Returns typed configuration modules associated with the specified
        configuration. Each module is parsed through the discriminated
        ``AnyConfigurationModule`` union so callers receive strongly-typed
        data (``DeviceSettingsData``, ``QosData``, etc.).

        *layer* (``Edge`` or ``Profile``) says which layer the configuration
        is, and is required: the answer does not say, and reading an edge's
        modules as a profile's would not raise. A firewall module comes back as
        ``FirewallConfigurationModule[layer]``.
        """
        rows = (
            ConfigurationModuleList[Edge]
            if layer is Edge
            else ConfigurationModuleList[Profile]
        )
        result = await self.portal(
            "configuration/getConfigurationModules",
            request,
            rows,
            validation_context=_level_context(None, refs_loaded=False),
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
        *,
        level: ConfigContext | None = None,
    ) -> InsertConfigurationModuleResult | AnyStoredModule:
        """Insert a new module into a profile or edge-specific configuration.

        With ``return_data`` the result is the module row as stored, validated
        as a module at config level *level* and of the layer it names. A
        firewall module needs *level* then (``TypeError`` before anything is
        sent); otherwise, or from a VCO that ignores ``returnData``, the result
        is the new module's ID.
        """
        _require_level_for_a_firewall_row(request, level)
        result: InsertConfigurationModuleResult | AnyStoredModule
        if request.return_data is True:
            inserted = (
                InsertedConfigurationModule[Edge]
                if _module_layer(level) is Edge
                else InsertedConfigurationModule[Profile]
            )
            answer = await self.portal(
                "configuration/insertConfigurationModule",
                request,
                inserted,
                validation_context=_level_context(level, refs_loaded=False),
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
    async def update_configuration_module(  # noqa: C901, PLR0912 (existing: split it when it next changes)
        self: VcoClientBaseProtocol,
        request: UpdateConfigurationModule,
        *,
        level: ConfigContext | None = None,
    ) -> AnyStoredModule | None:
        """Update an existing configuration module's data and, optionally, refs.

        Raises ``ConfigConflictError`` if the request carries a ``version`` that
        is not the module's current one and the VCO says so: a VCO with its
        conditional check on refuses it with a precondition error, also when
        the request asks for data, whatever HTTP status it comes with, and one
        with the check off answers that no rows were modified. A request
        without a version is not checked.

        With ``return_data`` the result is the module row as stored, validated
        as a module at config level *level* and of the layer it names, with
        its raw data and refs captured as on any read; a row that does not
        validate raises as a read does. A firewall row needs *level*: the
        request does not name its module, so ``LayerUnknownError`` (carrying
        the row as answered) is raised after it was sent when the answer is a
        firewall module and there is none. At this level a stale ``version``
        cannot be told from a write: a VCO with the check off answers both
        with a row, the stale one with the current row unchanged. Without
        ``return_data``, or from a VCO that ignores it and answers with a row
        count, the result is None.
        """
        version = request.version
        result: AnyStoredModule | RowsModifiedConfirmation
        try:
            if request.return_data is True:
                updated = (
                    UpdateConfigurationModuleResult[Edge]
                    if _module_layer(level) is Edge
                    else UpdateConfigurationModuleResult[Profile]
                )
                if level is None:
                    unleveled = await self.portal(
                        "configuration/updateConfigurationModule",
                        request,
                        _UnleveledAnswer,
                        validation_context=_level_context(None),
                    )
                    if isinstance(unleveled.root, dict):
                        raise _unleveled_firewall_row(unleveled.root)
                    answer = unleveled.root
                else:
                    answer = await self.portal(
                        "configuration/updateConfigurationModule",
                        request,
                        updated,
                        validation_context=_level_context(level),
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
    async def get_applications(
        self: VcoClientBaseProtocol, request: GetRoutableApplications
    ) -> GetAllApplicationsResult:
        """Get all applications, both DPI and routable.

        Returns:
            Object with separate sections for routable and all application details
        """
        return await self.portal(
            "configuration/getApplications",
            request,
            GetAllApplicationsResult,
        )
