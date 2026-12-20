"""The client's ``configuration/`` methods, with the module writes built on them.

Beside the plain calls (profiles, configurations, modules, applications),
``write_module`` sends a ``ModulePlan`` and checks what the VCO stored, raising
a ``ModuleWriteError`` when it is not known to be stored as planned, and
``update_module`` plans and writes a module's edited data.
"""

from __future__ import annotations

# ruff: noqa: TC001  # The catalog resolves helper annotations at runtime.
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, cast, overload

from pydantic import (
    MISSING,
    ConfigDict,
    Discriminator,
    RootModel,
    Tag,
    ValidationError,
)

from pyvelo.client.enums.configuration import (
    python_module_name,
)
from pyvelo.client.exceptions import (
    ConfigConflictError,
    DetachedObjectError,
    LayerUnknownError,
    ModuleWriteError,
    VcoHttpError,
    VcoOperationError,
    WriteAnswer,
    WriteOutcomeUnknownError,
    is_precondition_answer,
    is_precondition_failure,
    is_version_conflict,
)
from pyvelo.client.models.configuration.device_settings.root import DeviceSettingsData
from pyvelo.client.models.configuration.firewall.root import FirewallData
from pyvelo.client.models.configuration.qos.root import QosData
from pyvelo.client.models.configuration.wan.root import WanData
from pyvelo.client.module_check import (
    ModuleWrite,
    check_module_write,
    has_checkable_change,
)
from pyvelo.client.module_reads import ModuleReads
from pyvelo.client.module_write import (
    ModulePlan,
    insert_request,
    plan_module,
    rebase_onto,
    update_request,
)
from pyvelo.client.schemas.configuration import (
    AnyConfigurationModule,
    AnyStoredModule,
    ConfigurationModuleBase,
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
    UpdateConfigurationModule,
    UpdateConfigurationModuleResult,
)
from pyvelo.client.schemas.profiles import (
    CreateProfile,
    CreateProfileResult,
)
from pyvelo.client.tags import (
    CONFIG,
    PM_FLOW,
)
from pyvelo.core import ConfigContext, RowsModifiedConfirmation, VcoModel
from pyvelo.core.base import IdentityLookup
from pyvelo.core.layers import Edge, Profile, layer_for

if TYPE_CHECKING:
    from pyvelo.core.response_check import ServerChange


from typing import Final, final

from pyvelo.client.attributes import OperationAttributes, helper
from pyvelo.client.endpoints import Call, Group, ListCall, RootCall, shaped
from pyvelo.client.exceptions import (
    VcoError,
)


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


def _unknown_outcome(
    module: ConfigurationModuleBase,
    plan: ModulePlan,
    detail: str,
    *,
    answer: WriteAnswer,
    module_id: int,
) -> WriteOutcomeUnknownError:
    """The error for a write whose module as stored could not be read.

    The write was sent, or was about to be sent again.
    """
    return WriteOutcomeUnknownError(
        module_id,
        module.version or "",
        detail,
        answer=answer,
        module_name=plan.name,
        plan=plan,
    )


def _parse_row(
    module: ConfigurationModuleBase, row: dict[str, Any]
) -> ConfigurationModuleBase:
    """The module row *row* as a module at the config level of *module*.

    It is parsed at no config level when *module* has none.

    Of the layer of *module* (a firewall module's class is chosen by it).
    Raises ``ValidationError`` when the row does not parse.
    """
    level = module.config_context
    rows = (
        ConfigurationModuleList[Edge]
        if _module_layer(level) is Edge
        else ConfigurationModuleList[Profile]
    )
    return rows.model_validate_json(
        json.dumps([row]), context=_level_context(level)
    ).root[0]


async def _read_held(
    client: ConfigurationGroup,
    module: ConfigurationModuleBase,
    plan: ModulePlan,
    enterprise_id: int | None,
    reads: ModuleReads,
) -> ConfigurationModuleBase:
    """*module* as the VCO holds it now, read before anything is sent.

    It is read with its refs from its configuration, or taken from what
    *reads* holds of it (``ModuleReads.row``).

    Raises ``ConfigConflictError`` with nothing sent and no module when the
    configuration no longer holds the module, and ``ValueError`` when
    *module* has no ``configuration_id``. An error of the read, or a read
    that does not parse, propagates.
    """
    configuration_id = module.configuration_id
    if configuration_id is None:
        raise ValueError("the module has no configuration ID to read it by")
    row = await reads.row(
        client.get_configuration_rows, configuration_id, enterprise_id, module.id_
    )
    if row is None:
        raise ConfigConflictError(
            module.id_,
            module.version or "",
            (
                "its configuration no longer holds the module, and nothing was "
                "sent: read the configuration again to see what is there"
            ),
            stated=False,
            sent=False,
            module_name=plan.name,
            plan=plan,
        )
    return _parse_row(module, row)


async def _check_stale[M: ConfigurationModuleBase](
    client: ConfigurationGroup,
    module: M,
    plan: ModulePlan,
    enterprise_id: int | None,
    reads: ModuleReads,
) -> ModuleWrite[M]:
    """The outcome of *plan* for a stale module, with nothing sent.

    A module is stale when its version on the VCO is not the one read.

    The module is read with its refs, as the VCO holds it now
    (``_read_held``). It is returned as the write when it already holds the
    plan's changes (a retry of a write whose answer was lost); otherwise this
    raises ``ConfigConflictError`` (``check_module_write`` with ``"stale"``).
    """
    return check_module_write(
        module,
        plan,
        await _read_held(client, module, plan, enterprise_id, reads),
        answer="stale",
    )


async def _read_stored(  # noqa: PLR0913 (existing: split it when it next changes)
    client: ConfigurationGroup,
    module: ConfigurationModuleBase,
    plan: ModulePlan,
    enterprise_id: int | None,
    *,
    answer: WriteAnswer,
    module_id: int | None = None,
    reads: ModuleReads,
) -> ConfigurationModuleBase:
    """*module* as the VCO holds it, read after a write that returned no row.

    It is read from its configuration now (``ModuleReads.fresh_rows``, which
    keeps every row read in *reads*).

    It is the module with *module_id*, by default the ID of *module* (for an
    insert, the ID the VCO answered). Only that module's row is parsed, as an
    update's returned row is: at the config level of *module*, or at none
    when it has none. *answer* is what the VCO said of the write. Raises
    ``WriteOutcomeUnknownError`` for that ID when *module* has no
    ``configuration_id``, the configuration read does not parse, it does not
    hold the module, or the row does not parse. An error of the read request
    itself propagates.
    """
    wanted = module.id_ if module_id is None else module_id
    configuration_id = module.configuration_id
    if configuration_id is None:
        raise _unknown_outcome(
            module,
            plan,
            "the module has no configuration ID to read it by",
            answer=answer,
            module_id=wanted,
        )
    try:
        held = await reads.fresh_rows(
            client.get_configuration_rows, configuration_id, enterprise_id
        )
    except ValidationError as error:
        raise _unknown_outcome(
            module,
            plan,
            "the configuration read back does not parse",
            answer=answer,
            module_id=wanted,
        ) from error
    row = next((r for r in held if r.get("id") == wanted), None)
    if row is None:
        raise _unknown_outcome(
            module,
            plan,
            "its configuration does not hold the module",
            answer=answer,
            module_id=wanted,
        )
    try:
        return _parse_row(module, row)
    except ValidationError as error:
        raise _unknown_outcome(
            module,
            plan,
            "the module row read back does not parse",
            answer=answer,
            module_id=wanted,
        ) from error


async def find_named_module(
    client: ConfigurationGroup,
    module: ConfigurationModuleBase,
    plan: ModulePlan,
    *,
    enterprise_id: int | None = None,
    reads: ModuleReads | None = None,
) -> ConfigurationModuleBase | None:
    """The module of the name of *plan* already held by the configuration of *module*.

    One read of the configuration with its modules, or what *reads* holds of
    every row of it (``ModuleReads.all_rows``). Of several rows of that
    name it is the one with the highest ID, the last inserted. Only that row
    is parsed, at the config level of *module*, as ``_read_stored`` parses its
    row. None when *module* has no ``configuration_id`` or the configuration
    holds no row of the name. Raises ``WriteOutcomeUnknownError`` when the
    configuration read does not parse or the row found does not. An error of
    the read request itself propagates. ``write_module`` with ``if_absent``
    reads it before it sends an insert again, and :func:`check_found_insert`
    says whether the module found is *module*.
    """
    configuration_id = module.configuration_id
    if configuration_id is None:
        return None
    try:
        held = await (reads or ModuleReads()).all_rows(
            client.get_configuration_rows, configuration_id, enterprise_id
        )
    except ValidationError as error:
        raise _unknown_outcome(
            module,
            plan,
            (
                "the configuration read before sending the insert again does not "
                "parse, and an earlier insert of this module may be stored"
            ),
            answer="row",
            module_id=module.id_,
        ) from error
    row: dict[str, Any] | None = None
    row_id = -1
    for candidate in held:
        candidate_id = candidate.get("id")
        if (
            candidate.get("name") == plan.name
            and isinstance(candidate_id, int)
            and candidate_id > row_id
        ):
            row, row_id = candidate, candidate_id
    if row is None:
        return None
    try:
        return _parse_row(module, row)
    except ValidationError as error:
        raise WriteOutcomeUnknownError(
            row_id,
            "",
            "the configuration holds a module of this name whose row does not parse",
            answer="row",
            module_name=plan.name,
            plan=plan,
        ) from error


def _not_this_module(
    module: ConfigurationModuleBase, plan: ModulePlan, stored: ConfigurationModuleBase
) -> str | None:
    """Why *stored* is not the module *module* was written as, or None when it is.

    It is not of the class of *module*; for an update it has another ID; or
    it is of another configuration than *module*'s, when *module* has one.
    """
    if not isinstance(stored, type(module)):
        held, sent = type(stored).__name__, type(module).__name__
        return f"the VCO holds module {stored.id_} as a {held}, not a {sent}"
    if plan.operation == "update" and stored.id_ != module.id_:
        return f"the VCO answered with module {stored.id_}, not module {module.id_}"
    if (
        module.configuration_id is not None
        and stored.configuration_id != module.configuration_id
    ):
        return (
            f"the VCO answered with a module of configuration "
            f"{stored.configuration_id}, not {module.configuration_id}"
        )
    return None


def _require_this_module[M: ConfigurationModuleBase](
    module: M,
    plan: ModulePlan,
    stored: ConfigurationModuleBase,
    *,
    answer: WriteAnswer,
) -> M:
    """*stored*, when it is the module *module* was written as.

    Otherwise raises ``WriteOutcomeUnknownError``.
    """
    mismatch = _not_this_module(module, plan, stored)
    if mismatch is not None:
        raise _unknown_outcome(
            module,
            plan,
            mismatch,
            answer=answer,
            module_id=stored.id_ if plan.operation == "insert" else module.id_,
        )
    return cast("M", stored)  # _not_this_module found it of the class of module


def check_found_insert[M: ConfigurationModuleBase](
    module: M, plan: ModulePlan, found: ConfigurationModuleBase
) -> ModuleWrite[M]:
    """*found* as the insert of *plan* for *module*, checked as an insert's answer is.

    *plan* must be an insert: one that inserts nothing has no change to look
    for, and every module of the right class and configuration would pass
    (``ValueError`` before any check; ``write_module`` sends nothing for it).
    It is the check ``write_module`` with ``if_absent`` makes of the module
    it finds (:func:`find_named_module`): the module's class and
    configuration, then whether everything the plan inserts is stored
    (``check_module_write``). What *found* holds beyond the plan is not a
    failure here: it is in the write's ``server_changes``. Returns the write
    when nothing is missing. Raises ``WriteOutcomeUnknownError`` for a module
    of another class or configuration, and the ``ModuleWriteError`` of
    ``check_module_write`` (``WriteNotAppliedError``, ``RefsDroppedError``)
    when something the plan inserts is missing or different.
    """
    if plan.operation != "insert":
        raise ValueError(
            f"the plan of {python_module_name(plan.name)} is {plan.operation!r}, "
            "not an insert, so "
            "there is nothing to check a module found by name against"
        )
    stored = _require_this_module(module, plan, found, answer="row")
    return check_module_write(module, plan, stored, answer="row")


def _require_plan_for(plan: ModulePlan, module: ConfigurationModuleBase) -> str:
    """The name of *module*, when *plan* is for a module of that name.

    It is the name as ``plan_module`` takes it: the base class declares none.
    Otherwise raises ``ValueError`` naming both modules by their python names.
    """
    module_name = str(getattr(module, "name", MISSING))
    if plan.name != module_name:
        raise ValueError(
            f"the plan is for {python_module_name(plan.name)}, not "
            f"{python_module_name(module_name)}"
        )
    return module_name


@dataclass(frozen=True)
class _Sending[M: ConfigurationModuleBase]:
    """A module write's module and plan, with what it is sent through.

    ``level`` is the config level of the module ``write_module`` was given,
    kept when a rebase replaces ``module`` and ``plan``.
    """

    client: ConfigurationGroup
    module: M
    plan: ModulePlan
    enterprise_id: int | None
    level: ConfigContext | None
    reads: ModuleReads


async def _send_insert[M: ConfigurationModuleBase](
    sending: _Sending[M], *, if_absent: bool
) -> tuple[ConfigurationModuleBase, WriteAnswer]:
    """The insert of a write sent, and the module it stored read back.

    With *if_absent* the module of the plan's name the configuration already
    holds is the answer, and nothing is sent. Returns the module as stored
    and what the VCO said of the insert.
    """
    client, module, plan = sending.client, sending.module, sending.plan
    enterprise_id = sending.enterprise_id
    answer: WriteAnswer = "row"
    insert = insert_request(module, plan, enterprise_id)
    found = (
        await find_named_module(
            client, module, plan, enterprise_id=enterprise_id, reads=sending.reads
        )
        if if_absent
        else None
    )
    if found is not None:
        return found, answer
    sending.reads.sending(module, enterprise_id, insert=True)
    try:
        inserted = await client.insert_configuration_module(insert, level=sending.level)
    except ValidationError as error:
        raise _unknown_outcome(
            module,
            plan,
            "the VCO's answer to the insert does not parse",
            answer="row",
            module_id=module.id_,
        ) from error
    if isinstance(inserted, InsertConfigurationModuleResult):
        answer = "counted"
        inserted_id = inserted.id_
    else:
        # The row says what was inserted; it promises no refs.
        inserted = _require_this_module(module, plan, inserted, answer=answer)
        inserted_id = inserted.id_
    stored = await _read_stored(
        client,
        module,
        plan,
        enterprise_id,
        answer=answer,
        module_id=inserted_id,
        reads=sending.reads,
    )
    return stored, answer


async def _version_changed[M: ConfigurationModuleBase](
    sending: _Sending[M], *, rebase: bool, version_checked: bool
) -> bool:
    """Whether the version the VCO holds for an update's module is not the one read.

    It is read (``ModuleReads.version``) with *rebase*, or when the plan sends refs
    and the caller has not checked the version itself; never for a module
    with no ``version`` or no ``configuration_id``.
    """
    module = sending.module
    return (
        (rebase or (sending.plan.refs is not None and not version_checked))
        and bool(module.version)
        and module.configuration_id is not None
        and await sending.reads.version(
            sending.client.get_configuration_module_versions.send,
            module,
            sending.enterprise_id,
        )
        != module.version
    )


async def _rebase[M: ConfigurationModuleBase](
    sending: _Sending[M],
    *,
    resolvers: IdentityLookup | None,
    profile_device_settings: ConfigurationModuleBase | None,
) -> tuple[M, _Sending[M], tuple[ServerChange, ...]]:
    """An update rebased onto its module as the VCO holds it now.

    The module is read in full (``_read_held``) and the plan rebased onto it
    (``rebase_onto``). Returns the module read, the write with the rebased
    module and plan, and what changed under the caller.
    """
    module, plan = sending.module, sending.plan
    fresh = _require_this_module(
        module,
        plan,
        await _read_held(
            sending.client, module, plan, sending.enterprise_id, sending.reads
        ),
        answer="stale",
    )
    rebased, plan, merged = rebase_onto(
        module,
        plan,
        fresh,
        resolvers=resolvers,
        profile_device_settings=profile_device_settings,
    )
    return fresh, replace(sending, module=rebased, plan=plan), merged


async def _send_update[M: ConfigurationModuleBase](
    sending: _Sending[M],
) -> tuple[ConfigurationModuleBase, WriteAnswer, ConfigConflictError | None]:
    """The update of a write sent, and the module it stored.

    The module is read back when the VCO answers with no row: it refused the
    version, or it answered with a row count. Returns the module as stored,
    what the VCO said of the update, and its refusal, when it refused.
    """
    client, module, plan = sending.client, sending.module, sending.plan
    enterprise_id = sending.enterprise_id
    refusal: ConfigConflictError | None = None
    answer: WriteAnswer = "row"
    stored: ConfigurationModuleBase | None
    update = update_request(
        module,
        plan,
        enterprise_id,
        return_data=has_checkable_change(module, plan),
    )
    sending.reads.sending(module, enterprise_id, insert=False)
    try:
        stored = await client.update_configuration_module(update, level=sending.level)
    except ConfigConflictError as error:
        # The VCO stated the refusal (its precondition error, or no rows
        # modified) and returned no row. Read in this block, so that an
        # error of the read has the refusal as its context.
        refusal = error
        answer = "refused"
        stored = await _read_stored(
            client, module, plan, enterprise_id, answer=answer, reads=sending.reads
        )
    except ValidationError as error:
        raise _unknown_outcome(
            module,
            plan,
            "the VCO's answer to the update does not parse",
            answer="row",
            module_id=module.id_,
        ) from error
    if stored is None:
        answer = "counted"
        stored = await _read_stored(
            client, module, plan, enterprise_id, answer=answer, reads=sending.reads
        )
    return stored, answer, refusal


async def _read_back_version[M: ConfigurationModuleBase](
    sending: _Sending[M], stored: ConfigurationModuleBase, *, answer: WriteAnswer
) -> M:
    """*stored*, checked as the module written, with the version it is held at.

    An update answered with a row that has no version is read again from its
    configuration, so that the next write of the module is conditional.
    """
    module, plan = sending.module, sending.plan
    checked = _require_this_module(module, plan, stored, answer=answer)
    if plan.operation == "update" and answer == "row" and not checked.version:
        # The next write of the module is conditional on this version.
        # (An insert is already read back.)
        reread = await _read_stored(
            sending.client,
            module,
            plan,
            sending.enterprise_id,
            answer=answer,
            module_id=checked.id_,
            reads=sending.reads,
        )
        checked = _require_this_module(module, plan, reread, answer=answer)
    return checked


def _check_stored[M: ConfigurationModuleBase](
    sending: _Sending[M],
    stored: M,
    *,
    answer: WriteAnswer,
    merged: tuple[ServerChange, ...],
    refusal: ConfigConflictError | None,
) -> ModuleWrite[M]:
    """The write, when *stored* holds every change of the plan.

    The changes *merged* by a rebase go first in its ``server_changes``. A
    ``ModuleWriteError`` of the check is raised from *refusal*, when the VCO
    refused the write.
    """
    try:
        write = check_module_write(sending.module, sending.plan, stored, answer=answer)
        return replace(write, server_changes=(*merged, *write.server_changes))
    except ModuleWriteError as outcome:
        if refusal is None:
            raise
        # The refusal, and the VCO's own error under it, stay in the chain.
        raise outcome from refusal


_INSERT: Final = "configuration/insertConfigurationModule"
_INSERT_ATTRIBUTES: Final = OperationAttributes(
    anchor="profile",
    entity="module",
    kind="configuration",
    effect="create",
    topics=frozenset({"platform"}),
)
_MODULES: Final = "configuration/getConfigurationModules"
_UPDATE: Final = "configuration/updateConfigurationModule"
_ROWS_NOT_LOADED: Final = _level_context(None, refs_loaded=False)


def _without_data(request: GetConfigurationModules) -> GetConfigurationModules:
    if request.no_data is False:
        raise ValueError("module versions require no_data=True")
    return request.model_copy(update={"no_data": True})


def _row_back(request: UpdateConfigurationModule) -> UpdateConfigurationModule:
    if request.return_data is False:
        raise ValueError("return_data=False conflicts with a stored row")
    return request.model_copy(update={"return_data": True})


def _rows_back(request: UpdateConfigurationModule) -> UpdateConfigurationModule:
    if request.return_data is True:
        raise ValueError("row count conflicts with return_data=True")
    return request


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
        raise _unleveled_firewall_row(answer)
    return answer.root


@final
class ConfigurationGroup(Group):
    """The VCO's ``configuration/`` methods."""

    _configuration_record = Call(
        method="configuration/getConfiguration",
        request=GetConfiguration,
        result=_RawConfiguration,
        tags=frozenset({CONFIG}),
        attributes=OperationAttributes(
            anchor="profile",
            entity="configuration",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
    )
    _module_rows = Call(
        method="configuration/getConfiguration",
        request=GetConfiguration,
        result=_ConfigurationRows,
        tags=frozenset({CONFIG}),
        attributes=OperationAttributes(
            anchor="profile",
            entity="module",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
    )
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
    """Delete one module of a configuration, by the module's ID.

    The result holds the answer's ``error`` and ``rows``, each None when
    the answer has none; where the VCO gives a row count, 0 means nothing
    was deleted."""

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
    """The identity and ``version`` of each module row *request* selects.

    One ``configuration/getConfigurationModules`` request, sent with
    ``noData`` whatever *request* says, so that no row's data or refs is
    read or parsed. ``write_module`` reads a module's version so before
    an update that sends refs."""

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
        validation_context=_level_context(ConfigContext.EDGE),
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
        validation_context=_level_context(ConfigContext.PROFILE),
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
        validation_context=_level_context(None),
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
        tags=frozenset({CONFIG}),
        attributes=OperationAttributes(
            anchor="profile",
            entity="module",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
    )
    async def get_configuration_modules(
        self, request: GetConfigurationModules, *, layer: type[Edge | Profile]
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
        if layer is Edge:
            return await self.get_edge_configuration_modules.send(request)
        return await self.get_profile_configuration_modules.send(request)

    @helper(
        tags=frozenset({CONFIG}),
        attributes=OperationAttributes(
            anchor="profile",
            entity="module",
            kind="configuration",
            effect="update",
            topics=frozenset({"platform"}),
        ),
    )
    async def update_configuration_module(
        self,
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
        with a row, the stale one with the current row unchanged.
        ``write_module`` compares the row with what was sent. Without
        ``return_data``, or from a VCO that ignores it and answers with a row
        count, the result is None.
        """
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

    _insert_edge = RootCall(
        method=_INSERT,
        request=InsertConfigurationModuleBase,
        result=InsertedConfigurationModule[Edge],
        attributes=_INSERT_ATTRIBUTES,
        tags=frozenset({CONFIG}),
        validation_context=_level_context(ConfigContext.EDGE, refs_loaded=False),
    )

    _insert_profile = RootCall(
        method=_INSERT,
        request=InsertConfigurationModuleBase,
        result=InsertedConfigurationModule[Profile],
        attributes=_INSERT_ATTRIBUTES,
        tags=frozenset({CONFIG}),
        validation_context=_level_context(ConfigContext.PROFILE, refs_loaded=False),
    )

    _insert_unleveled = RootCall(
        method=_INSERT,
        request=InsertConfigurationModuleBase,
        result=InsertedConfigurationModule[Edge],
        attributes=_INSERT_ATTRIBUTES,
        tags=frozenset({CONFIG}),
        validation_context=_level_context(None, refs_loaded=False),
    )

    _insert_confirmation = Call(
        method=_INSERT,
        request=InsertConfigurationModuleBase,
        result=InsertConfigurationModuleResult,
        attributes=_INSERT_ATTRIBUTES,
        tags=frozenset({CONFIG}),
    )

    create_enterprise_profile = Call(
        method="configuration/cloneEnterpriseTemplate",
        request=CreateProfile,
        result=CreateProfileResult,
        tags=frozenset({CONFIG}),
        attributes=OperationAttributes(
            entity="profile",
            kind="configuration",
            effect="create",
            topics=frozenset({"platform"}),
        ),
    )
    """Create a new enterprise configuration profile."""

    @shaped(_configuration_record)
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

    @shaped(_module_rows)
    async def get_configuration_rows(
        self, request: GetConfiguration
    ) -> list[dict[str, Any]]:
        """The module rows of a configuration, each as the JSON object it came as.

        One ``configuration/getConfiguration`` request, which holds the rows
        only when *request* asks for its modules (``with_`` holds
        ``GetConfigurationWith.MODULES``); a configuration with none answers
        an empty list. No row is parsed, so a row that does not parse as its
        module is returned like the others: a write reads back the one row it
        wrote and parses only that (``write_module``).

        Raises ``ValidationError`` when what the VCO answers is not a
        configuration.
        """
        config = await self._module_rows.send(request)
        return config.modules if config.modules is not MISSING else []

    delete_enterprise_profile = Call(
        method="configuration/deleteConfiguration",
        request=DeleteConfiguration,
        result=RowsModifiedConfirmation,
        tags=frozenset({CONFIG}),
        attributes=OperationAttributes(
            entity="profile",
            kind="configuration",
            effect="delete",
            topics=frozenset({"platform"}),
            destructive=True,
        ),
    )
    """Delete a configuration/profile from the enterprise."""

    @helper(_INSERT_ATTRIBUTES, tags=frozenset({CONFIG}))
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
            match level:
                case None:
                    result = await self._insert_unleveled.send(request)
                case ConfigContext.EDGE:
                    result = await self._insert_edge.send(request)
                case ConfigContext.PROFILE:
                    result = await self._insert_profile.send(request)
        else:
            result = await self._insert_confirmation.send(request)
        if isinstance(result, InsertConfigurationModuleResult) and isinstance(
            result.error, str
        ):
            raise VcoOperationError("insert configuration module", result.error)
        return result

    @helper(
        OperationAttributes(
            anchor="profile",
            entity="module",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        )
    )
    async def check_module_version[M: ConfigurationModuleBase](
        self,
        module: M,
        plan: ModulePlan,
        *,
        enterprise_id: int | None = None,
        reads: ModuleReads | None = None,
    ) -> ModuleWrite[M] | None:
        """The version read of ``write_module``, made on its own.

        It is the read ``write_module`` makes before an update that sends refs.

        A save that changes the VCO's other objects before it writes *module*
        (the role calls of a hub list edit) calls this first: a module that
        changed under it then stops the save before anything is sent. The
        write that follows passes ``version_checked=True`` and does not read
        again.

        Answers ``None`` when the VCO's ``version`` of the module is the one
        read, after one request (``ModuleReads.version``: the version of
        every module of its configuration, or what *reads* holds of it, as
        ``write_module`` takes it). It answers ``None``
        without a request for a module with no ``version`` or no
        ``configuration_id``, and for a plan that is not an update or sends no
        refs (``plan.refs`` is None): ``write_module`` reads none for those
        either. When the version differs, the module is read with its refs
        and checked as after a refusal (``check_module_write`` with
        ``"stale"``): the answer is the write, a ``ModuleWrite``, when the
        module there already holds the plan's changes (a retry of a write
        whose first copy was stored), and otherwise ``ConfigConflictError`` is
        raised with ``sent`` False. Nothing is sent either way; an error of a
        read propagates. Raises ``ValueError`` when *plan* is for a module of
        another name.
        """
        _require_plan_for(plan, module)
        if enterprise_id is None:
            enterprise_id = self.enterprise_id
        if (
            plan.operation != "update"
            or plan.refs is None
            or not module.version
            or module.configuration_id is None
        ):
            return None
        reads = reads or ModuleReads()
        if (
            await reads.version(
                self.get_configuration_module_versions.send, module, enterprise_id
            )
            == module.version
        ):
            return None
        return await _check_stale(self, module, plan, enterprise_id, reads)

    @helper(
        OperationAttributes(
            anchor="profile",
            entity="module",
            kind="configuration",
            effect="update",
            topics=frozenset({"platform"}),
        )
    )
    async def write_module[M: ConfigurationModuleBase](  # noqa: PLR0913 (a public operation: each argument is an option of the write)
        self,
        module: M,
        plan: ModulePlan,
        *,
        enterprise_id: int | None = None,
        if_absent: bool = False,
        rebase: bool = False,
        version_checked: bool = False,
        resolvers: IdentityLookup | None = None,
        profile_device_settings: ConfigurationModuleBase | None = None,
        reads: ModuleReads | None = None,
    ) -> ModuleWrite[M]:
        """Send *plan* for *module* and check what the VCO stored.

        *plan* is made by ``plan_module`` for *module*.

        An update or an insert, as the plan says, at the config level of
        *module*, asking for the module row as stored. When the VCO answers
        without one (it refused the version, or it ignores ``returnData``), the
        module is read back from its configuration, and only that module's
        row is parsed; an error of that read request propagates. An insert is
        always read back, also when the VCO answered with its row, because an
        insert's row does not promise the module's refs: the module returned
        has them (``refs_loaded``), and the check runs on it. A QoS insert
        sends the plan's refs, when it has any, in its one request. An update
        with no change the check can find stored (``has_checkable_change``:
        every change is to a value the VCO stores its own way) is sent
        without ``returnData`` and read back. A VCO with its conditional
        check off answers a stale update that asked for the row with the row
        as it is, so it looks stored; asked for no row, it answers a refusal
        with a row count of zero.

        Sends nothing when the plan's operation is ``none``, and returns
        *module* itself. An update of a module with no ``version`` raises
        ``VersionRequiredError`` before anything is sent, unless the plan is
        ``unconditional``.

        An update whose plan carries refs (``plan.refs`` is not None; a
        module with a ``version`` and a ``configuration_id``) first reads the
        module's ``version`` (``ModuleReads.version``, one request). With the VCO's
        precheck off, a stale write is refused for the data but still replaces
        the refs, so a version that is not the one read is not sent over. The
        configuration is read with its modules, and the module there is
        checked as after a refusal (``check_module_write`` with
        ``"stale"``): it is returned as the write when it already holds the
        changes (a retry whose first copy was stored), and otherwise
        ``ConfigConflictError`` is raised with ``sent`` False. Neither read
        sends anything, and an error of either propagates. A write that sends
        no refs has no extra request. The read narrows the race and does not
        close it. With *version_checked*, the caller has made that read
        itself (:meth:`check_module_version`) and found the version the one
        read, so the write makes none; *rebase* still reads, because that
        read decides the rebase.

        With *rebase*, every update with a ``version`` reads that version
        first, refs or none, and a changed one does not end in the check
        above: the module is read in full and the plan is rebased onto it
        (``rebase_onto``). The caller's edits go onto the data as it is now,
        and the rebased plan is sent with the fresh version. What changed
        under the caller outside those edits is in the write's
        ``server_changes``, each marked ``merged``, and the write's plan is the
        rebased one. When the module holds every change already, nothing is
        sent and the write is that module (operation ``none``). It is for a
        module written after a profile's device settings, which can change
        other modules of the profile. ``ConfigConflictError`` is raised with
        ``sent`` False when a path the plan changes was also changed there,
        or when a list the plan edits had items added or removed;
        ``error.module`` is the module as it is now and ``error.version`` the
        version read. A plan that adds or removes a ref row is rebased too: its
        rows are derived again from the caller's edits against the refs read
        (a row already there is not added twice, a row already gone is no
        clash). *resolvers* and *profile_device_settings* are what the plan
        was made with (``plan_module``), passed to that derivation only: give
        the ones the plan needs for the rows its edits add (a QoS rule's
        backhaul hub needs its service in the profile's device settings). An
        insert is not rebased.

        With *if_absent*, an insert first reads the configuration: a module of
        the plan's name found there (of several, the one with the highest ID)
        is taken as the insert's answer and checked like one, and nothing is
        inserted. Use it to repeat an insert whose answer was not read. An
        error of that read request itself propagates, as it does for the
        read-back. That read holds the refs, so the module found is not read
        again.

        A row the VCO answers with that has no version is replaced by the
        module read from its configuration, so that the module returned
        makes the next write conditional. When the module read back has no
        version either, it is returned as it is: the VCO holds none for it.

        Each read takes every module of the configuration at once, and
        *reads* (``ModuleReads``) keeps what it gave: a write given the
        *reads* of an earlier write of the same run finds another module's
        version or row there and sends no read for it, while what a write
        can change is forgotten before it is sent (a device settings write
        or an insert forgets the whole configuration). Without *reads* the
        write keeps them for itself only. A save passes one to each of its
        writes; one kept from one save to the next would hide another
        writer's change.

        Returns a ``ModuleWrite`` with the module as stored, of the class of
        *module* and at its config level (at none when it has none), whichever
        way the VCO answered, when every planned change is stored. Otherwise
        raises one of:

        - ``ConfigConflictError`` when the VCO refused the write's version, or
          answered with the module as read, unchanged; or, with nothing sent,
          when the version read before a write that sends refs found the
          module changed and not holding the changes. Also with nothing sent,
          and with no module, when the module is gone from its configuration.
        - ``WriteNotAppliedError`` when the VCO stored the write otherwise than
          as planned. ``RefsDroppedError``, a subclass, when every change not
          stored is a ref row. An update the VCO answered with the module
          needs a change that is stored beside: a write of ref rows alone
          that stores none is a conflict.
        - ``WriteOutcomeUnknownError`` when the write was sent, or was about
          to be sent again, and the module as stored cannot be read: the
          answer or the row read back does not parse, the read-back does not
          find the module, or the module the VCO answered with is not this
          one (another ID, another configuration or another class of
          module). With *if_absent* it also says that the module found by
          name does not parse or is not this one.

        The first two carry the lost edits and the module as stored, except a
        conflict about a module gone from its configuration, which has no
        module; ``WriteOutcomeUnknownError`` carries neither.
        ``error.redo_patch()`` is the patch that redoes the lost edits on that
        module, and ``error.not_redone()`` the lost edits it leaves out.

        After a refusal, the refusal is the error's cause (its context, when
        the read-back fails). Raises ``ValueError``, before sending, when *plan*
        is for a module of another name.
        """
        _require_plan_for(plan, module)
        if enterprise_id is None:
            enterprise_id = self.enterprise_id
        if plan.operation == "none":
            return ModuleWrite(plan.name, "none", module, plan)
        sending = _Sending(
            self,
            module,
            plan,
            enterprise_id,
            module.config_context,
            ModuleReads() if reads is None else reads,
        )
        merged: tuple[ServerChange, ...] = ()
        refusal: ConfigConflictError | None = None
        if plan.operation == "insert":
            stored, answer = await _send_insert(sending, if_absent=if_absent)
        else:
            if await _version_changed(
                sending, rebase=rebase, version_checked=version_checked
            ):
                if not rebase:
                    return await _check_stale(
                        self, module, plan, enterprise_id, sending.reads
                    )
                fresh, sending, merged = await _rebase(
                    sending,
                    resolvers=resolvers,
                    profile_device_settings=profile_device_settings,
                )
                if sending.plan.operation == "none":
                    return ModuleWrite(
                        sending.plan.name,
                        "none",
                        fresh,
                        sending.plan,
                        server_changes=merged,
                    )
            stored, answer, refusal = await _send_update(sending)
        stored = await _read_back_version(sending, stored, answer=answer)
        write = _check_stored(
            sending, stored, answer=answer, merged=merged, refusal=refusal
        )
        sending.reads.stored(write.module, enterprise_id)
        return write

    @helper(
        OperationAttributes(
            anchor="profile",
            entity="module",
            kind="configuration",
            effect="update",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({CONFIG}),
    )
    async def update_module[M: ConfigurationModuleBase](  # noqa: PLR0913 (existing: split it when it next changes)
        self,
        module: M,
        data: DeviceSettingsData
        | WanData
        | QosData[Edge]
        | QosData[Profile]
        | FirewallData[Edge]
        | FirewallData[Profile],
        *,
        enterprise_id: int | None = None,
        profile: ConfigurationModuleBase | None = None,
        profile_device_settings: ConfigurationModuleBase | None = None,
        resolvers: IdentityLookup | None = None,
        repair_defaults: bool = True,
    ) -> M:
        """Write *data* to *module*: its raw data as read, plus the caller's changes.

        Returns the module as stored (``write_module``), of the class of
        *module*; that is *module* itself when *data* changes nothing, and
        nothing is sent. Give the *profile*'s module of the same name to
        reconcile the segments an edge module lacks.

        The refs are derived from *data*, not given (``plan_module``): an
        edit to an owner of a ref row adds or removes the row, and *resolvers*
        finds the ``enterpriseObjectId`` of an identity it adds. A device
        settings or QoS module with segments is always written with its
        refs. ``RefsNotLoadedError`` is raised for a module read without its
        refs when the edit needs them. A QoS rule's new backhaul hub adds a row
        that points at the hub's service for the profile and segment, which
        only the profile's device settings module knows: give it as
        *profile_device_settings* (the profile's own on a profile, the
        profile's on an edge), and ``HubServiceNotFoundError`` says what is
        missing when the hub has no service there.

        A profile's segments are the same in its device settings, QoS and
        firewall modules, so one module alone cannot change them: *data* that
        adds or removes a segment of a profile module raises
        ``SegmentSetError``, and nothing is sent. A segment is assigned to a
        profile through the pipeline (``pipeline.assign_segment``).

        Every QoS segment of a profile holds the template's four ``defaults``
        rules. A profile QoS module with a segment that lacks some gets them
        from the template when it is written, with a warning in the plan
        (``plan_module``); a module with nothing else to write is not
        written to repair. ``repair_defaults=False`` writes the module as it
        is, and the warning stays. This call has no device settings to read,
        so a repaired default keeps the template's action, without
        ``allowConditionalBh``, unlike a repair planned through a
        ``ConfigState``, which sets it from the segment's
        ``vpn.conditionalBackhaul``.

        The module passed in is not updated: it still holds the data and the
        ``version`` from before the write. It is marked as replaced (an
        assignment to it raises) when the write stored something, and when
        ``ConfigConflictError`` or ``WriteNotAppliedError`` read the module as
        stored. It is not marked when nothing changed (the call returns the
        module itself), after ``WriteOutcomeUnknownError``, or after an error
        before the VCO answered. Continue from the module returned
        (``module = await client.configuration.update_module(module, data)``); after
        ``ConfigConflictError`` or ``WriteNotAppliedError``, continue from
        ``error.module``. After ``WriteOutcomeUnknownError`` the module as
        stored could not be read and the write may be stored: read the
        configuration again and compare before writing this module again.
        ``write_module`` does not mark the module it is given.
        Only the module is returned: what the VCO stored its own way
        (``left_out``, ``server_changes``) is on the ``ModuleWrite`` that
        ``write_module`` returns.

        Raises ``DetachedObjectError`` if *module* was replaced by an earlier
        write. Raises ``ConfigConflictError`` if the module changed since it was
        read, and ``WriteNotAppliedError`` if the VCO stored the write
        otherwise than as sent. Each carries the module as stored and the lost
        edits to redo on it, except a ``ConfigConflictError`` for a module gone
        from its configuration, which has no module (``error.module`` is None,
        and nothing was sent). ``WriteOutcomeUnknownError`` says the write was
        sent and the module as stored could not be read. Raises
        ``VersionRequiredError``, with nothing sent, for an edit of a module
        that has no version: this call has no option to write it unchecked, so
        plan it with ``plan_module`` and send the plan marked ``unconditional``
        with ``write_module``. The rules that need more than this one module
        are not run here: they need a state (``ConfigState``, in
        ``pyvelo.config``).
        """
        if not isinstance(data, DeviceSettingsData | WanData | QosData | FirewallData):  # pyright: ignore[reportUnnecessaryIsInstance]  # callers may pass anything
            raise TypeError(f"Unsupported data type: {type(data).__name__}")  # pyright: ignore[reportUnreachable]  # see the guard above
        if module.is_new:
            raise ValueError(
                "module has not been inserted yet; insert it instead of updating"
            )
        if module.is_detached:
            raise DetachedObjectError(
                f"Configuration module {module.id_} was replaced by an earlier "
                "write: it holds the data and the version from before that write. "
                "Use the module that write returned (or error.module, after a "
                "write error)."
            )
        try:
            write = await self.write_module(
                module,
                plan_module(
                    module,
                    data,
                    profile=profile,
                    profile_device_settings=profile_device_settings,
                    resolvers=resolvers,
                    repair_defaults=repair_defaults,
                ),
                enterprise_id=enterprise_id,
            )
        except ModuleWriteError as error:
            # Only a write error that read the module as stored replaced this one.
            if error.module is not None:
                _ = module.mark_detached()
            raise
        if write.module is not module:
            _ = module.mark_detached()
        return write.module

    get_identifiable_applications = Call(
        method="configuration/getIdentifiableApplications",
        request=GetIdentifiableApplications,
        result=GetApplicationsResult,
        tags=frozenset({CONFIG}),
        attributes=OperationAttributes(
            entity="app",
            kind="catalog",
            effect="read",
            topics=frozenset({"applications"}),
        ),
    )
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
        Application map with application names, IDs, categories, and DPI signatures"""

    get_routable_applications = Call(
        method="configuration/getRoutableApplications",
        request=GetRoutableApplications,
        result=GetApplicationsResult,
        tags=frozenset({CONFIG}),
        attributes=OperationAttributes(
            entity="app",
            kind="catalog",
            effect="read",
            topics=frozenset({"applications"}),
        ),
    )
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
        ID, and routing classification data"""

    get_applications = Call(
        method="configuration/getApplications",
        request=GetRoutableApplications,
        result=GetAllApplicationsResult,
        tags=frozenset({CONFIG, PM_FLOW}),
        attributes=OperationAttributes(
            entity="app",
            kind="catalog",
            effect="read",
            topics=frozenset({"applications"}),
        ),
    )
    """Get all applications, both DPI and routable.

    Returns:
        Object with separate sections for routable and all application details"""
