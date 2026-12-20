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

from pyvelo.client.attributes import (
    APP_CATALOG_READ,
    MODULE_CONFIGURATION_READ,
    OperationAttributes,
    helper,
    read,
)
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
    group: ConfigurationGroup,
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
        group.get_configuration_rows, configuration_id, enterprise_id, module.id_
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
    group: ConfigurationGroup,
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
        await _read_held(group, module, plan, enterprise_id, reads),
        answer="stale",
    )


async def _read_stored(  # noqa: PLR0913 (existing: split it when it next changes)
    group: ConfigurationGroup,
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
            group.get_configuration_rows, configuration_id, enterprise_id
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
    group: ConfigurationGroup,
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
            group.get_configuration_rows, configuration_id, enterprise_id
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

    group: ConfigurationGroup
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
    group, module, plan = sending.group, sending.module, sending.plan
    enterprise_id = sending.enterprise_id
    answer: WriteAnswer = "row"
    insert = insert_request(module, plan, enterprise_id)
    found = (
        await find_named_module(
            group, module, plan, enterprise_id=enterprise_id, reads=sending.reads
        )
        if if_absent
        else None
    )
    if found is not None:
        return found, answer
    sending.reads.sending(module, enterprise_id, insert=True)
    try:
        inserted = await group.insert_configuration_module(insert, level=sending.level)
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
        group,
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
            sending.group.get_configuration_module_versions.send,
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
            sending.group, module, plan, sending.enterprise_id, sending.reads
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
    group, module, plan = sending.group, sending.module, sending.plan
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
        stored = await group.update_configuration_module(update, level=sending.level)
    except ConfigConflictError as error:
        # The VCO stated the refusal (its precondition error, or no rows
        # modified) and returned no row. Read in this block, so that an
        # error of the read has the refusal as its context.
        refusal = error
        answer = "refused"
        stored = await _read_stored(
            group, module, plan, enterprise_id, answer=answer, reads=sending.reads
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
            group, module, plan, enterprise_id, answer=answer, reads=sending.reads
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
            sending.group,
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


_PROFILE_MODULE_CONFIGURATION_READ = read(
    "module", "configuration", "platform", anchor="profile"
)
_PROFILE_MODULE_CONFIGURATION_UPDATE = OperationAttributes(
    anchor="profile",
    entity="module",
    kind="configuration",
    effect="update",
    topics=frozenset({"platform"}),
)

_MODULE_CONFIGURATION_UPDATE = OperationAttributes(
    entity="module",
    kind="configuration",
    effect="update",
    topics=frozenset({"platform"}),
)


@final
class ConfigurationGroup(Group):
    """The VCO's ``configuration/`` methods."""

    _configuration_record = Call(
        method="configuration/getConfiguration",
        request=GetConfiguration,
        result=_RawConfiguration,
        tags=frozenset({CONFIG}),
        attributes=read("configuration", "configuration", "platform", anchor="profile"),
    )
    _module_rows = Call(
        method="configuration/getConfiguration",
        request=GetConfiguration,
        result=_ConfigurationRows,
        tags=frozenset({CONFIG}),
        attributes=_PROFILE_MODULE_CONFIGURATION_READ,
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
        attributes=MODULE_CONFIGURATION_READ,
        method=_MODULES,
        request=GetConfigurationModules,
        result=ConfigurationModuleList[Edge],
        validation_context=_ROWS_NOT_LOADED,
        tags=frozenset({CONFIG}),
    )
    """An edge configuration's modules."""

    get_profile_configuration_modules = RootCall(
        attributes=MODULE_CONFIGURATION_READ,
        method=_MODULES,
        request=GetConfigurationModules,
        result=ConfigurationModuleList[Profile],
        validation_context=_ROWS_NOT_LOADED,
        tags=frozenset({CONFIG}),
    )
    """A profile configuration's modules."""

    get_configuration_module_versions = ListCall(
        attributes=MODULE_CONFIGURATION_READ,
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
        attributes=_MODULE_CONFIGURATION_UPDATE,
        method=_UPDATE,
        request=UpdateConfigurationModule,
        result=RowsModifiedConfirmation,
        adjust=_rows_back,
        refuse=_stale_version,
        tags=frozenset({CONFIG}),
    )
    """Update a module, answered with the count of rows written."""

    _update_edge_configuration_module = RootCall(
        attributes=_MODULE_CONFIGURATION_UPDATE,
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
        attributes=_MODULE_CONFIGURATION_UPDATE,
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
        attributes=_MODULE_CONFIGURATION_UPDATE,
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
        attributes=_PROFILE_MODULE_CONFIGURATION_READ,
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
        tags=frozenset({CONFIG}),
        attributes=_PROFILE_MODULE_CONFIGURATION_UPDATE,
    )
    async def update_configuration_module(
        self,
        request: UpdateConfigurationModule,
        *,
        level: ConfigContext | None = None,
    ) -> AnyStoredModule | None:
        """Update module data and optional refs.

        A stale version raises ConfigConflictError when the VCO reports a
        failed precondition or zero changed rows. Omitting the version skips
        this check.

        With return_data, the stored row is validated at the supplied level. A
        firewall row without a level raises LayerUnknownError after the write. A row
        count alone yields None. Some VCOs return an unchanged row on a stale write.
        Use write_module to verify the stored changes.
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
        """Read raw JSON module rows in one configuration request.

        Include GetConfigurationWith.MODULES in with_ to request them. A
        configuration without modules yields an empty list.

        The configuration must validate. Individual rows stay unparsed so an
        unrelated malformed module cannot block a write's read-back.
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

    @helper(_PROFILE_MODULE_CONFIGURATION_READ)
    async def check_module_version[M: ConfigurationModuleBase](
        self,
        module: M,
        plan: ModulePlan,
        *,
        enterprise_id: int | None = None,
        reads: ModuleReads | None = None,
    ) -> ModuleWrite[M] | None:
        """Check the stored version before other writes such as hub role calls.

        Pass version_checked=True to the subsequent write after a successful check.

        The check returns None on a match. It reads only for updates with refs
        when the module has both a version and a configuration ID. A
        mismatch triggers a full read. If all edits are already stored, the result
        is a ModuleWrite. Otherwise ConfigConflictError has sent=False. A plan for a
        different module name raises ValueError.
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

    @helper(_PROFILE_MODULE_CONFIGURATION_UPDATE)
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
        """Send a module plan and verify the stored data and refs.

        The resulting ModuleWrite includes the stored module, the applied
        plan and any server changes. A no-op keeps the original module. A
        plan for another module name raises ValueError.

        Updates need a version unless explicitly unconditional. A stale write can
        still replace refs, so updates carrying refs first check the version unless
        version_checked is set. This narrows the race. With rebase, every versioned
        update checks again, merges unrelated edits and derives refs using the
        supplied resolvers and profile_device_settings. Overlapping edits or changes
        to the membership of an edited list raise ConfigConflictError before
        sending. Already-applied changes need no write.

        Inserts always read back refs. To retry an uncertain insert, use if_absent
        to check the highest-ID matching module before inserting. Updates read back
        missing rows or versions. When no edit can be verified directly, the update
        requests a row count and reads back the module. Share ModuleReads within a
        save only.

        A missing module or stale version raises ConfigConflictError. Partial writes
        raise WriteNotAppliedError, including RefsDroppedError for missing refs. Use
        error.module and redo_patch() to recover lost edits when the stored module
        is available. If the answer cannot be verified, WriteOutcomeUnknownError
        requires a fresh read before retrying.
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
        _PROFILE_MODULE_CONFIGURATION_UPDATE,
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
        """Write edited module data and return the stored module.

        Continue with the returned object. Unchanged data keeps the original
        and sends nothing. A replaced object raises DetachedObjectError on
        reuse. Edits require a version. Use an explicit unconditional plan
        with write_module for a versionless update.

        Refs are derived from the edits. Load required refs and supply resolvers for
        new identities. New QoS backhaul hubs need profile_device_settings to find
        their services. Supply the matching profile module to reconcile missing Edge
        segments. Change profile segment membership through the pipeline, which
        checks all affected modules.

        Profile QoS writes restore missing template defaults unless
        repair_defaults=False. The plan warns either way. Repair alone does not
        trigger a write. Only ConfigState can derive conditional backhaul from
        device settings.

        On ConfigConflictError or WriteNotAppliedError, continue from error.module
        if present. A deleted module has no replacement. On
        WriteOutcomeUnknownError, reread and compare before retrying. Use
        write_module for the full change report.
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
        attributes=APP_CATALOG_READ,
    )
    """Look up application IDs, names and categories recognized by deep packet
    inspection, including custom applications.
    """

    get_routable_applications = Call(
        method="configuration/getRoutableApplications",
        request=GetRoutableApplications,
        result=GetApplicationsResult,
        tags=frozenset({CONFIG}),
        attributes=APP_CATALOG_READ,
    )
    """List applications the Edge can route from the first packet, before deep packet
    inspection identifies the flow.
    """

    get_applications = Call(
        method="configuration/getApplications",
        request=GetRoutableApplications,
        result=GetAllApplicationsResult,
        tags=frozenset({CONFIG, PM_FLOW}),
        attributes=APP_CATALOG_READ,
    )
    """Read routable applications and the full application catalog in separate
    sections.
    """
