"""The client's ``configuration/`` methods: profiles, modules and applications."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final, final

from pydantic import (
    MISSING,
    RootModel,
)

from pyvelo.client.attributes import OperationAttributes, helper, read
from pyvelo.client.endpoints import Call, Group, ListCall, RootCall
from pyvelo.client.exceptions import (
    ConfigConflictError,
    VcoHttpError,
    VcoOperationError,
    is_precondition_answer,
    is_precondition_failure,
    is_version_conflict,
)
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleVersion,
    DeleteConfiguration,
    DeleteConfigurationModule,
    GetAllApplicationsResult,
    GetApplicationsResult,
    GetConfiguration,
    GetConfigurationModules,
    GetIdentifiableApplications,
    GetRoutableApplications,
    InsertConfigurationModule,
    InsertConfigurationModuleBase,
    InsertConfigurationModuleResult,
    UpdateConfiguration,
    UpdateConfigurationModule,
)
from pyvelo.client.schemas.profiles import (
    CreateProfile,
    CreateProfileResult,
)
from pyvelo.core import RowsModifiedConfirmation, VcoModel

if TYPE_CHECKING:
    from pyvelo.core.errors import VcoError


class _ConfigurationRows(VcoModel):
    """A configuration read with its modules.

    Each module row is left as the JSON object it came as.
    """

    modules: list[dict[str, Any]] | MISSING = MISSING


_MODULES: Final = "configuration/getConfigurationModules"
_UPDATE: Final = "configuration/updateConfigurationModule"


def _without_data(request: GetConfigurationModules) -> GetConfigurationModules:
    if request.no_data is False:
        raise ValueError("module versions require no_data=True")
    return request.model_copy(update={"no_data": True})


def _is_module_row(answer: dict[str, Any]) -> bool:
    """Whether a write was answered with the module, not with a count of rows."""
    return isinstance(answer.get("name"), str)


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


@final
class ConfigurationGroup(Group):
    """The VCO's ``configuration/`` methods."""

    _module_rows = Call(
        method="configuration/getConfiguration",
        request=GetConfiguration,
        result=_ConfigurationRows,
        attributes=read("configuration"),
    )

    _configuration = RootCall(
        method="configuration/getConfiguration",
        request=GetConfiguration,
        result=RootModel[dict[str, Any]],
        attributes=read("configuration"),
    )

    @helper(_configuration.attributes)
    async def get_configuration(self, request: GetConfiguration) -> dict[str, Any]:
        """Read a profile or an Edge's configuration by its ID, as the VCO sent it.

        Include GetConfigurationWith.MODULES in with_ to have its modules.
        """
        return await self._configuration.send(request)

    _configuration_modules = RootCall(
        attributes=read("configuration"),
        method=_MODULES,
        request=GetConfigurationModules,
        result=RootModel[list[dict[str, Any]]],
    )

    @helper(_configuration_modules.attributes)
    async def get_configuration_modules(
        self, request: GetConfigurationModules
    ) -> list[dict[str, Any]]:
        """Read the module rows of a profile or an Edge's configuration as stored."""
        return await self._configuration_modules.send(request)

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

    _update_configuration_module_rows = Call(
        attributes=OperationAttributes(kind="configuration", effect="update"),
        method=_UPDATE,
        request=UpdateConfigurationModule,
        result=RowsModifiedConfirmation,
        refuse=_stale_version,
    )
    """Update a module, answered with the count of rows written."""

    _update_configuration_module_row = RootCall(
        attributes=OperationAttributes(kind="configuration", effect="update"),
        method=_UPDATE,
        request=UpdateConfigurationModule,
        result=RootModel[dict[str, Any]],
        refuse=_stale_version,
    )
    """Update a module, answered with its row as stored (or a row count)."""

    @helper(
        attributes=OperationAttributes(kind="configuration", effect="update"),
    )
    async def update_configuration_module(
        self, request: UpdateConfigurationModule
    ) -> dict[str, Any] | None:
        """Update module data and optional refs.

        A failed version precondition or zero changed rows raises
        ConfigConflictError. Omitting the version skips this check.
        With return_data, return the module row as stored. A row count alone
        yields None. Some VCOs return an unchanged row for stale writes, so
        compare it with what was sent.
        """
        if request.return_data is not True:
            _written(
                request, await self._update_configuration_module_rows.send(request)
            )
            return None
        answer = await self._update_configuration_module_row.send(request)
        if _is_module_row(answer):
            return answer
        _written(request, RowsModifiedConfirmation.model_validate(answer))
        return None

    _insert_configuration_module = RootCall(
        method="configuration/insertConfigurationModule",
        request=InsertConfigurationModuleBase,
        result=RootModel[dict[str, Any]],
        attributes=OperationAttributes(kind="configuration", effect="create"),
    )

    @helper(_insert_configuration_module.attributes)
    async def insert_configuration_module(
        self, request: InsertConfigurationModule
    ) -> InsertConfigurationModuleResult | dict[str, Any]:
        """Insert a new module into a profile or edge-specific configuration.

        With ``return_data`` the result is the module row as stored. Otherwise,
        or from a VCO that ignores ``returnData``, it is the new module's ID.
        """
        answer = await self._insert_configuration_module.send(request)
        if request.return_data is True and _is_module_row(answer):
            return answer
        result = InsertConfigurationModuleResult.model_validate(answer)
        if isinstance(result.error, str):
            raise VcoOperationError("insert configuration module", result.error)
        return result

    create_enterprise_profile = Call(
        method="configuration/cloneEnterpriseTemplate",
        request=CreateProfile,
        result=CreateProfileResult,
        attributes=OperationAttributes(kind="configuration", effect="create"),
    )
    """Create a new enterprise configuration profile."""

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
