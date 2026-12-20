"""Part of the configuration group: declared endpoints and the methods built on them.

Each way the VCO is called is a declaration. A hand-written method only chooses
among declarations and reads their answers; it never calls the client's portal.
"""

from collections.abc import Sequence
from typing import Any, Final, final, overload

from pydantic import MISSING

from pyvelo.client.attributes import OperationAttributes, helper
from pyvelo.client.endpoints import Call, Group, ListCall, RootCall
from pyvelo.client.exceptions import (
    ConfigConflictError,
    VcoError,
    VcoHttpError,
    VcoOperationError,
    is_precondition_answer,
    is_precondition_failure,
    is_version_conflict,
)
from pyvelo.client.operations._tagging import CONFIG
from pyvelo.client.operations.configuration import (
    UnleveledAnswer,
    level_context,
    unleveled_firewall_row,
)
from pyvelo.client.schemas.configuration import (
    AnyConfigurationModule,
    AnyStoredModule,
    ConfigurationModuleList,
    ConfigurationModuleVersion,
    DeleteConfigurationModule,
    GetConfigurationModules,
    UpdateConfigurationModule,
    UpdateConfigurationModuleResult,
)
from pyvelo.core import ConfigContext, RowsModifiedConfirmation
from pyvelo.core.layers import Edge, Profile

_MODULES: Final = "configuration/getConfigurationModules"
_UPDATE: Final = "configuration/updateConfigurationModule"
_ROWS_NOT_LOADED: Final = level_context(None, refs_loaded=False)


def _without_data(request: GetConfigurationModules) -> GetConfigurationModules:
    if request.no_data is False:
        raise ValueError("module versions require no_data=True")
    return request.model_copy(update={"no_data": True})


def _row_back(request: UpdateConfigurationModule) -> UpdateConfigurationModule:
    return request.model_copy(update={"return_data": True})


def _rows_back(request: UpdateConfigurationModule) -> UpdateConfigurationModule:
    if request.return_data is not True:
        return request
    return request.model_copy(update={"return_data": MISSING})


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
            request.configuration_module_id, version, "no rows were modified"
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
        raise unleveled_firewall_row(answer)
    return answer.root


@final
class ConfigurationGroup(Group):
    """The VCO's ``configuration/`` methods (a part of them)."""

    delete_configuration_module = Call(
        attributes=OperationAttributes(
            entity="module",
            kind="configuration",
            effect="delete",
            topics=frozenset({"platform"}),
            destructive=True,
        ),
        method="configuration/deleteConfigurationModule",
        request=DeleteConfigurationModule,
        result=RowsModifiedConfirmation,
        tags=frozenset({CONFIG}),
    )
    """Delete one module of a configuration; 0 rows means nothing was deleted."""

    get_edge_configuration_modules = RootCall(
        attributes=OperationAttributes(
            entity="module",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        method=_MODULES,
        request=GetConfigurationModules,
        result=ConfigurationModuleList[Edge],
        validation_context=_ROWS_NOT_LOADED,
        tags=frozenset({CONFIG}),
    )
    """An edge configuration's modules."""

    get_profile_configuration_modules = RootCall(
        attributes=OperationAttributes(
            entity="module",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        method=_MODULES,
        request=GetConfigurationModules,
        result=ConfigurationModuleList[Profile],
        validation_context=_ROWS_NOT_LOADED,
        tags=frozenset({CONFIG}),
    )
    """A profile configuration's modules."""

    get_configuration_module_versions = ListCall(
        attributes=OperationAttributes(
            entity="module",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        method=_MODULES,
        request=GetConfigurationModules,
        item=ConfigurationModuleVersion,
        adjust=_without_data,
        tags=frozenset({CONFIG}),
    )
    """The identity and ``version`` of each module row, read without its data."""

    _update_configuration_module_rows = Call(
        attributes=OperationAttributes(
            entity="module",
            kind="configuration",
            effect="update",
            topics=frozenset({"platform"}),
        ),
        method=_UPDATE,
        request=UpdateConfigurationModule,
        result=RowsModifiedConfirmation,
        adjust=_rows_back,
        refuse=_stale_version,
        tags=frozenset({CONFIG}),
    )
    """Update a module, answered with the count of rows written."""

    _update_edge_configuration_module = RootCall(
        attributes=OperationAttributes(
            entity="module",
            kind="configuration",
            effect="update",
            topics=frozenset({"platform"}),
        ),
        method=_UPDATE,
        request=UpdateConfigurationModule,
        result=UpdateConfigurationModuleResult[Edge],
        adjust=_row_back,
        validation_context=level_context(ConfigContext.EDGE),
        refuse=_stale_version,
        tags=frozenset({CONFIG}),
    )
    """Update an edge's module, answered with the row as stored (or a row count)."""

    _update_profile_configuration_module = RootCall(
        attributes=OperationAttributes(
            entity="module",
            kind="configuration",
            effect="update",
            topics=frozenset({"platform"}),
        ),
        method=_UPDATE,
        request=UpdateConfigurationModule,
        result=UpdateConfigurationModuleResult[Profile],
        adjust=_row_back,
        validation_context=level_context(ConfigContext.PROFILE),
        refuse=_stale_version,
        tags=frozenset({CONFIG}),
    )
    """Update a profile's module, answered with the row as stored (or a row count)."""

    _update_unleveled_configuration_module = RootCall(
        attributes=OperationAttributes(
            entity="module",
            kind="configuration",
            effect="update",
            topics=frozenset({"platform"}),
        ),
        method=_UPDATE,
        request=UpdateConfigurationModule,
        result=UnleveledAnswer,
        adjust=_row_back,
        refuse=_stale_version,
        tags=frozenset({CONFIG}),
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
        OperationAttributes(
            entity="module",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        )
    )
    async def get_configuration_modules(
        self, request: GetConfigurationModules, *, layer: type[Edge | Profile]
    ) -> (
        Sequence[AnyConfigurationModule[Edge]]
        | Sequence[AnyConfigurationModule[Profile]]
    ):
        """A configuration's modules, read as modules of *layer*."""
        if layer is Edge:
            return await self.get_edge_configuration_modules.send(request)
        return await self.get_profile_configuration_modules.send(request)

    @helper(
        OperationAttributes(
            entity="module",
            kind="configuration",
            effect="update",
            topics=frozenset({"platform"}),
        )
    )
    async def update_configuration_module(
        self,
        request: UpdateConfigurationModule,
        *,
        level: ConfigContext | None = None,
    ) -> AnyStoredModule | None:
        """Update a module; with ``return_data``, the row as stored, read at *level*."""
        if request.return_data is not True:
            _written(
                request, await self._update_configuration_module_rows.send(request)
            )
            return None
        match level:
            case None:
                answer = _leveled(
                    await self._update_unleveled_configuration_module.send(request)
                )
            case ConfigContext.EDGE:
                answer = await self._update_edge_configuration_module.send(request)
            case ConfigContext.PROFILE:
                answer = await self._update_profile_configuration_module.send(request)
        if isinstance(answer, RowsModifiedConfirmation):
            _written(request, answer)
            return None
        return answer
