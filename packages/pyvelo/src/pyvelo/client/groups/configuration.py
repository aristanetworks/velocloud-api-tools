"""The client's ``configuration/`` methods: profiles, modules and applications."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, Final, final, overload

from pydantic import (
    MISSING,
    ConfigDict,
    Discriminator,
    RootModel,
    Tag,
)

from pyvelo.client.attributes import OperationAttributes, helper, read
from pyvelo.client.endpoints import Call, Group, ListCall, RootCall
from pyvelo.client.exceptions import (
    ConfigConflictError,
    LayerUnknownError,
    VcoHttpError,
    VcoOperationError,
    is_precondition_answer,
    is_precondition_failure,
    is_version_conflict,
)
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
    InsertConfigurationModuleBase,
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
from pyvelo.core import ConfigContext, RowsModifiedConfirmation, VcoModel
from pyvelo.core.field_kind import Edge, Profile
from pyvelo.core.narrowing import is_mapping

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.core.errors import VcoError


def _level_context(
    level: ConfigContext | None, *, refs_loaded: bool = True
) -> dict[str, object] | None:
    """Set the validation level and whether the response includes refs."""
    context: dict[str, object] = {}
    if level is not None:
        context["config_level"] = level
    if not refs_loaded:
        context["refs_loaded"] = False
    return context or None


def _require_level_for_a_firewall_row(
    request: InsertConfigurationModule, level: ConfigContext | None
) -> None:
    """Require a layer before inserting a firewall and requesting its row."""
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
        "firewall" if is_mapping(value) and value.get("name") == "firewall" else "other"
    )


class UnleveledAnswer(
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
    """Preserve the returned firewall row in the missing-layer error."""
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


_INSERT: Final = "configuration/insertConfigurationModule"

_MODULES: Final = "configuration/getConfigurationModules"
_UPDATE: Final = "configuration/updateConfigurationModule"
_ROWS_NOT_LOADED: Final = _level_context(None, refs_loaded=False)


def _without_data(request: GetConfigurationModules) -> GetConfigurationModules:
    if request.no_data is False:
        raise ValueError("module versions require no_data=True")
    return request.model_copy(update={"no_data": True})


def _stale_version(
    error: VcoError, request: UpdateConfigurationModule
) -> ConfigConflictError | None:
    refused = (
        isinstance(error, VcoOperationError) and is_precondition_failure(error)
    ) or (isinstance(error, VcoHttpError) and is_precondition_answer(error.text))
    if not refused:
        return None
    version = request.version
    return ConfigConflictError(
        request.configuration_module_id,
        "" if version is MISSING else version,
        "the VCO refused the version",
    )


def _written(
    request: UpdateConfigurationModule, answer: RowsModifiedConfirmation
) -> None:
    version = request.version
    if version is not MISSING and is_version_conflict(
        error=answer.error, rows=answer.rows
    ):
        raise ConfigConflictError(
            request.configuration_module_id,
            version,
            "no rows were modified",
            skipped=True,
        )
    if answer.error:
        raise VcoOperationError("update configuration module", answer.error)
    if answer.rows is None:
        raise VcoOperationError(
            "update configuration module",
            "the result is neither a module row nor a row count",
        )


def _leveled(
    answer: dict[str, Any] | UpdateConfigurationModuleResult[Edge],
) -> AnyStoredModule | RowsModifiedConfirmation:
    if isinstance(answer, dict):
        raise _unleveled_firewall_row(answer)
    return answer.root


@final
class ConfigurationGroup(Group):
    """The VCO's ``configuration/`` methods."""

    _configuration_record = Call(
        method="configuration/getConfiguration",
        request=GetConfiguration,
        result=_RawConfiguration,
        attributes=read("configuration"),
    )
    _module_rows = Call(
        method="configuration/getConfiguration",
        request=GetConfiguration,
        result=_ConfigurationRows,
        attributes=read("configuration"),
    )
    delete_configuration_module = Call(
        attributes=OperationAttributes(kind="configuration", effect="delete"),
        method="configuration/deleteConfigurationModule",
        request=DeleteConfigurationModule,
        result=RowsModifiedConfirmation,
    )
    """Delete one module of a configuration, by the module's ID.

    The result holds the answer's ``error`` and ``rows``, each None when
    the answer has none; where the VCO gives a row count, 0 means nothing
    was deleted."""

    get_edge_configuration_modules = RootCall(
        attributes=read("configuration"),
        method=_MODULES,
        request=GetConfigurationModules,
        result=ConfigurationModuleList[Edge],
        validation_context=_ROWS_NOT_LOADED,
    )
    """An edge configuration's modules."""

    get_profile_configuration_modules = RootCall(
        attributes=read("configuration"),
        method=_MODULES,
        request=GetConfigurationModules,
        result=ConfigurationModuleList[Profile],
        validation_context=_ROWS_NOT_LOADED,
    )
    """A profile configuration's modules."""

    get_configuration_module_versions = ListCall(
        attributes=read("configuration"),
        method=_MODULES,
        request=GetConfigurationModules,
        item=ConfigurationModuleVersion,
        adjust=_without_data,
    )
    """The identity and ``version`` of each module row *request* selects.

    One ``configuration/getConfigurationModules`` request, always sent with
    ``noData``, so that no row's data or refs is read or parsed; a request with
    ``no_data=False`` raises ``ValueError``."""

    _update_configuration_module_rows = Call(
        attributes=OperationAttributes(kind="configuration", effect="update"),
        method=_UPDATE,
        request=UpdateConfigurationModule,
        result=RowsModifiedConfirmation,
        refuse=_stale_version,
    )
    """Update a module, answered with the count of rows written."""

    _update_edge_configuration_module = RootCall(
        attributes=OperationAttributes(kind="configuration", effect="update"),
        method=_UPDATE,
        request=UpdateConfigurationModule,
        result=UpdateConfigurationModuleResult[Edge],
        validation_context=_level_context(ConfigContext.EDGE),
        refuse=_stale_version,
    )
    """Update an edge's module, answered with the row as stored (or a row count)."""

    _update_profile_configuration_module = RootCall(
        attributes=OperationAttributes(kind="configuration", effect="update"),
        method=_UPDATE,
        request=UpdateConfigurationModule,
        result=UpdateConfigurationModuleResult[Profile],
        validation_context=_level_context(ConfigContext.PROFILE),
        refuse=_stale_version,
    )
    """Update a profile's module, answered with the row as stored (or a row count)."""

    _update_unleveled_configuration_module = RootCall(
        attributes=OperationAttributes(kind="configuration", effect="update"),
        method=_UPDATE,
        request=UpdateConfigurationModule,
        result=UnleveledAnswer,
        validation_context=_level_context(None),
        refuse=_stale_version,
    )
    """Update a module of an unknown level; a firewall row stays raw JSON."""

    @overload
    async def get_configuration_modules(
        self, request: GetConfigurationModules, *, layer: type[Edge]
    ) -> Sequence[AnyConfigurationModule[Edge]]: ...
    @overload
    async def get_configuration_modules(
        self, request: GetConfigurationModules, *, layer: type[Profile]
    ) -> Sequence[AnyConfigurationModule[Profile]]: ...
    @helper(
        attributes=read("configuration"),
    )
    async def get_configuration_modules(
        self, request: GetConfigurationModules, *, layer: type[Edge | Profile]
    ) -> (
        Sequence[AnyConfigurationModule[Edge]]
        | Sequence[AnyConfigurationModule[Profile]]
    ):
        """Read typed modules for a configuration.

        Supply the correct Edge or Profile layer because the response omits
        it and a wrong choice can still validate. The layer determines the
        firewall module type.
        """
        if layer is Edge:
            return await self.get_edge_configuration_modules.send(request)
        return await self.get_profile_configuration_modules.send(request)

    @helper(
        attributes=OperationAttributes(kind="configuration", effect="update"),
    )
    async def update_configuration_module(
        self,
        request: UpdateConfigurationModule,
        *,
        level: ConfigContext | None = None,
    ) -> AnyStoredModule | None:
        """Update module data and optional refs.

        A failed version precondition or zero changed rows raises
        ConfigConflictError. Omitting the version skips this check.
        With return_data, validate the stored row at the supplied level.
        A firewall row without a level raises LayerUnknownError after the write.
        A row count alone yields None. Some VCOs return an unchanged row for
        stale writes, so compare it with what was sent.
        """
        if request.return_data is not True:
            _written(
                request, await self._update_configuration_module_rows.send(request)
            )
            return None
        if level is None:
            answer = _leveled(
                await self._update_unleveled_configuration_module.send(request)
            )
        else:
            update = {
                ConfigContext.EDGE: self._update_edge_configuration_module,
                ConfigContext.PROFILE: self._update_profile_configuration_module,
            }[level]
            answer = await update.send(request)
        if isinstance(answer, RowsModifiedConfirmation):
            _written(request, answer)
            return None
        return answer

    _insert_edge = RootCall(
        method=_INSERT,
        request=InsertConfigurationModuleBase,
        result=InsertedConfigurationModule[Edge],
        attributes=OperationAttributes(kind="configuration", effect="create"),
        validation_context=_level_context(ConfigContext.EDGE, refs_loaded=False),
    )

    _insert_profile = RootCall(
        method=_INSERT,
        request=InsertConfigurationModuleBase,
        result=InsertedConfigurationModule[Profile],
        attributes=OperationAttributes(kind="configuration", effect="create"),
        validation_context=_level_context(ConfigContext.PROFILE, refs_loaded=False),
    )

    _insert_unleveled = RootCall(
        method=_INSERT,
        request=InsertConfigurationModuleBase,
        result=InsertedConfigurationModule[Edge],
        attributes=OperationAttributes(kind="configuration", effect="create"),
        validation_context=_level_context(None, refs_loaded=False),
    )

    _insert_confirmation = Call(
        method=_INSERT,
        request=InsertConfigurationModuleBase,
        result=InsertConfigurationModuleResult,
        attributes=OperationAttributes(kind="configuration", effect="create"),
    )

    create_enterprise_profile = Call(
        method="configuration/cloneEnterpriseTemplate",
        request=CreateProfile,
        result=CreateProfileResult,
        attributes=OperationAttributes(kind="configuration", effect="create"),
    )
    """Create a new enterprise configuration profile."""

    @helper(_configuration_record.attributes)
    async def get_configuration(
        self, request: GetConfiguration
    ) -> EdgeConfiguration | EnterpriseConfigurationProfile:
        """Retrieve a configuration by ID, optionally with its modules.

        The ID can be for an enterprise profile or for an edge configuration. Edge
        configuration IDs can be retrieved in the edge's configuration stack and
        subsequently passed to this tool.

        The layer comes from the answer: a configuration named ``Edge Specific
        Profile`` is an ``EdgeConfiguration``, any other an
        ``EnterpriseConfigurationProfile``, and its modules are of that layer.
        """
        raw = await self._configuration_record.send(request)
        text = json.dumps(raw.root)
        if raw.root.get("name") == "Edge Specific Profile":
            return EdgeConfiguration.model_validate_json(text).for_edge()
        return EnterpriseConfigurationProfile.model_validate_json(text).for_profile()

    @helper(_module_rows.attributes)
    async def get_configuration_rows(
        self, request: GetConfiguration
    ) -> list[dict[str, Any]]:
        """Read raw JSON module rows in one configuration request.

        Include GetConfigurationWith.MODULES in with_ to request them. A
        configuration without modules yields an empty list.

        The configuration must validate. Individual rows stay unparsed so an
        unrelated malformed module cannot block the read.
        """
        config = await self._module_rows.send(request)
        return config.modules if config.modules is not MISSING else []

    delete_enterprise_profile = Call(
        method="configuration/deleteConfiguration",
        request=DeleteConfiguration,
        result=RowsModifiedConfirmation,
        attributes=OperationAttributes(kind="configuration", effect="delete"),
    )
    """Delete a configuration/profile from the enterprise."""

    update_configuration = Call(
        method="configuration/updateConfiguration",
        request=UpdateConfiguration,
        result=RowsModifiedConfirmation,
        attributes=OperationAttributes(kind="configuration", effect="update"),
    )
    """Change a configuration's own attributes, such as a profile's name."""

    @helper(OperationAttributes(kind="configuration", effect="create"))
    async def insert_configuration_module(
        self,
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
            insert = {
                None: self._insert_unleveled,
                ConfigContext.EDGE: self._insert_edge,
                ConfigContext.PROFILE: self._insert_profile,
            }[level]
            result = await insert.send(request)
        else:
            result = await self._insert_confirmation.send(request)
        if isinstance(result, InsertConfigurationModuleResult) and isinstance(
            result.error, str
        ):
            raise VcoOperationError("insert configuration module", result.error)
        return result

    get_identifiable_applications = Call(
        method="configuration/getIdentifiableApplications",
        request=GetIdentifiableApplications,
        result=GetApplicationsResult,
        attributes=read("catalog"),
    )
    """Look up application IDs, names and categories recognized by deep packet
    inspection, including custom applications.
    """

    get_routable_applications = Call(
        method="configuration/getRoutableApplications",
        request=GetRoutableApplications,
        result=GetApplicationsResult,
        attributes=read("catalog"),
    )
    """List applications the Edge can route from the first packet, before deep packet
    inspection identifies the flow.
    """

    get_applications = Call(
        method="configuration/getApplications",
        request=GetRoutableApplications,
        result=GetAllApplicationsResult,
        attributes=read("catalog"),
    )
    """Read routable applications and the full application catalog in separate
    sections.
    """
