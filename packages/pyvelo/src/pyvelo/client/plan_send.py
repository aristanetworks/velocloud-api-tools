"""Send a configuration's planned rounds, check each write, and report the save."""

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Literal, cast

import httpx
from pydantic import MISSING

from pyvelo.client.exceptions import ConfigConflictError, VersionRequiredError
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    AnyStoredModule,
    ConfigurationModuleUpdate,
    GetConfigurationModules,
    InsertFirewallConfigurationModule,
    InsertQosConfigurationModule,
    UpdateConfigurationModule,
)
from pyvelo.client.schemas.edge import (
    DisableEdgeBackHaul,
    DisableEdgeHub,
    DisableEdgeToEdgeBridge,
    EnableEdgeBackHaul,
    EnableEdgeHub,
    EnableEdgeToEdgeBridge,
)
from pyvelo.client.schemas.enterprise import (
    DisableClusterBackHaul,
    DisableClusterHub,
    DisableClusterToEdgeBridge,
    EnableClusterBackHaul,
    EnableClusterHub,
    EnableClusterToEdgeBridge,
)
from pyvelo.core import ConfigContext, VcoModel
from pyvelo.core.layers import Edge, Profile
from pyvelo.engine.check import Checked, check, redo
from pyvelo.engine.configuration import Unit
from pyvelo.engine.contracts import CallStep, ModuleStep
from pyvelo.engine.diff import Edit, diff
from pyvelo.engine.findings import Finding, refusals
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.paths import AtStep, FieldStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.requires import changes
from pyvelo.engine.roles import ROLE_UNIT
from pyvelo.engine.schedule import Plan
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of
from pyvelo.engine.secrets import (
    MASK,
    SecretProvider,
    filled,
    is_mask,
    masked,
    reference_key,
    restored,
)


@dataclass(frozen=True, slots=True)
class ModuleTarget:
    """The edge or the profile whose module is saved."""

    edge_id: int | None = None
    profile_id: int | None = None
    enterprise_id: int | None = None

    def __post_init__(self) -> None:
        """Refuse a target that is both an edge and a profile, or neither."""
        if (self.edge_id is None) == (self.profile_id is None):
            raise ValueError("a target is an edge_id or a profile_id, one of them")


@dataclass(frozen=True, slots=True)
class ConfigurationPlan:
    """A planned save of one configuration's documents."""

    plan: Plan
    units: Mapping[str, Unit]
    configuration_id: int


type Step = ModuleStep | CallStep
type ChangedSince = Callable[
    [VcoClientProtocol, ModuleTarget, ConfigurationPlan],
    Awaitable[frozenset[str] | None],
]

_ROLE_CALLS: Final[Mapping[str, tuple[str, type[VcoModel]]]] = {
    "edge/enableEdgeForEdgeHub": ("enable_edge_hub", EnableEdgeHub),
    "edge/enableEdgeForEdgeToEdgeBridge": (
        "enable_edge_to_edge_bridge",
        EnableEdgeToEdgeBridge,
    ),
    "edge/enableEdgeForBackHaul": ("enable_edge_backhaul", EnableEdgeBackHaul),
    "edge/disableEdgeForEdgeHub": ("disable_edge_hub", DisableEdgeHub),
    "edge/disableEdgeForEdgeToEdgeBridge": (
        "disable_edge_to_edge_bridge",
        DisableEdgeToEdgeBridge,
    ),
    "edge/disableEdgeForBackHaul": ("disable_edge_backhaul", DisableEdgeBackHaul),
    "enterprise/enableClusterForEdgeHub": ("enable_cluster_hub", EnableClusterHub),
    "enterprise/enableClusterForEdgeToEdgeBridge": (
        "enable_cluster_to_edge_bridge",
        EnableClusterToEdgeBridge,
    ),
    "enterprise/enableClusterForBackHaul": (
        "enable_cluster_backhaul",
        EnableClusterBackHaul,
    ),
    "enterprise/disableClusterForEdgeHub": ("disable_cluster_hub", DisableClusterHub),
    "enterprise/disableClusterForEdgeToEdgeBridge": (
        "disable_cluster_to_edge_bridge",
        DisableClusterToEdgeBridge,
    ),
    "enterprise/disableClusterForBackHaul": (
        "disable_cluster_backhaul",
        DisableClusterBackHaul,
    ),
}


@dataclass(frozen=True)
class Sent:
    """A step sent, its answer (or the row read back in its place) and its check."""

    step: ModuleStep | CallStep
    answer: Json = field(repr=False)
    checked: Checked | None


@dataclass(frozen=True)
class SaveResult:
    """What a save sent, the step that failed, what it did not send and why."""

    sent: tuple[Sent, ...]
    failed: tuple[ModuleStep | CallStep, BaseException] | None
    not_sent: tuple[ModuleStep | CallStep, ...]
    stale: tuple[str, ...]
    findings: tuple[Finding, ...]
    layer: Literal["edge", "profile"] = "profile"

    @property
    def ok(self) -> bool:
        """Whether every step was sent and every edit held or left to the VCO."""
        return (
            self.failed is None
            and not self.not_sent
            and not self.lost
            and not refusals(self.findings)
        )

    @property
    def lost(self) -> Mapping[str, tuple[Edit, ...]]:
        """The edits the VCO did not store, by module."""
        return self._by_module(lambda checked: checked.lost)

    @property
    def server_changes(self) -> Mapping[str, tuple[Edit, ...]]:
        """What the VCO stored that no edit explains, by module."""
        return self._by_module(lambda checked: checked.server)

    @property
    def redo(self) -> Mapping[str, Json]:
        """For each module with lost edits, the document that makes them again."""
        found: dict[str, Json] = {}
        for module, lost in self.lost.items():
            stored = next(
                s.answer
                for s in reversed(self.sent)
                if isinstance(s.step, ModuleStep) and s.step.module == module
            )
            data = stored.get("data") if is_dict(stored) else None
            scope = Scope(self.layer, module)
            found[module] = redo(_root(module), lost, data, scope)
        return found

    def _by_module(
        self, part: Callable[[Checked], tuple[Edit, ...]]
    ) -> Mapping[str, tuple[Edit, ...]]:
        found: dict[str, tuple[Edit, ...]] = {}
        for sent in self.sent:
            if isinstance(sent.step, ModuleStep) and sent.checked is not None:
                edits = part(sent.checked)
                if edits:
                    module = sent.step.module
                    found[module] = (*found.get(module, ()), *edits)
        return found


class PlanChanged(Exception):  # noqa: N818 (a plan that is no longer the one reviewed)
    """A unit changed since the plan's read, and its plan is not the one reviewed."""

    findings: tuple[Finding, ...]
    fresh: ConfigurationPlan | None

    def __init__(
        self, findings: Sequence[Finding], fresh: ConfigurationPlan | None
    ) -> None:
        """Hold the units whose plan changed and the plan made afresh, if any."""
        super().__init__("the plan changed since it was read; nothing was sent")
        self.findings = tuple(findings)
        self.fresh = fresh


class UnsentValues(Exception):  # noqa: N818 (a payload holding what is never sent)
    """A payload holds a placeholder, a mask or a secret token; it was not sent."""

    paths: tuple[Path, ...]

    def __init__(self, paths: Sequence[Path]) -> None:
        """Hold the places found."""
        super().__init__(f"{len(paths)} value(s) left that are never sent")
        self.paths = tuple(paths)


class _NotSendable(Exception):  # noqa: N818 (a step that waits on a step not sent)
    pass


def _root(module: str) -> Object:
    return schema_of(MODULE_ROOTS[module])


def _layer(target: ModuleTarget) -> Literal["edge", "profile"]:
    return "edge" if target.edge_id is not None else "profile"


def _steps(planned: ConfigurationPlan) -> tuple[Step, ...]:
    return tuple(step for each in planned.plan.rounds for step in each)


def _written(planned: ConfigurationPlan) -> frozenset[str]:
    return frozenset(s.module for s in _steps(planned) if isinstance(s, ModuleStep))


def _module_request(
    target: ModuleTarget, configuration_id: int
) -> GetConfigurationModules:
    request = GetConfigurationModules(configuration_id=configuration_id)
    if target.enterprise_id is not None:
        request.enterprise_id = target.enterprise_id
    return request


async def versions_changed(
    client: VcoClientProtocol, target: ModuleTarget, planned: ConfigurationPlan
) -> frozenset[str] | None:
    """The modules to write whose ID or version is not the one the plan read."""
    written = _written(planned)
    if not written:
        return frozenset()
    rows = await client.get_configuration_module_versions(
        _module_request(target, planned.configuration_id)
    )
    now = {row.name: (row.id_, row.version) for row in rows}
    changed: set[str] = set()
    for module in written:
        unit = planned.units.get(module)
        held = now.get(module)
        if unit is None or unit.id is None:
            if held is not None:
                changed.add(module)
        elif held != (unit.id, unit.version):
            changed.add(module)
    return frozenset(changed)


def _unsent(
    payload: Json,
    root: Object | None = None,
    scope: Scope | None = None,
    secrets: SecretProvider | None = None,
) -> list[Path]:
    """Where *payload* holds a placeholder, an unknown secret, or a mask at a secret."""
    marked = (
        masked(root, payload, scope) if root is not None and scope is not None else None
    )
    found: list[Path] = []
    _find(payload, marked, (Path(()), secrets), found)
    return found


def _find(
    value: Json,
    marked: Json,
    at: tuple[Path, SecretProvider | None],
    found: list[Path],
) -> None:
    path, secrets = at
    if is_dict(value):
        key = reference_key(value)
        if (
            key is not None
            and secrets is not None
            and key in secrets
            and is_mask(marked)
        ):
            return
        if "_placeholder" in value or "_secret" in value:
            found.append(path)
            return
        below = marked if is_dict(marked) else {}
        for name, item in value.items():
            _find(item, below.get(name), (path.child(FieldStep(name)), secrets), found)
    elif is_list(value):
        below = marked if is_list(marked) and len(marked) == len(value) else None
        for index, item in enumerate(value):
            _find(
                item,
                marked if is_mask(marked) else None if below is None else below[index],
                (path.child(AtStep(index)), secrets),
                found,
            )
    elif value == MASK and marked == MASK:
        found.append(path)


def _dumped(answer: object) -> Json:
    if isinstance(answer, VcoModel):
        return cast("Json", answer.model_dump(mode="json", by_alias=True))
    return cast("Json", answer)


def _row(module: AnyStoredModule) -> Json:
    row: dict[str, Json] = {"id": module.id_, "name": module.name}
    version = module.version
    row["version"] = version if isinstance(version, str) else None
    data = module.raw_data
    if data is not MISSING:
        row["data"] = cast("Json", data)
    refs = module.raw_refs
    if refs is not MISSING:
        row["refs"] = cast("Json", refs)
    return row


@dataclass
class _Sender:
    client: VcoClientProtocol
    target: ModuleTarget
    planned: ConfigurationPlan
    steps: tuple[Step, ...]
    data: dict[str, Json] = field(default_factory=dict[str, Json])
    ids: dict[str, Json] = field(default_factory=dict[str, Json])
    versions: dict[int, Json] = field(default_factory=dict[int, Json])
    sent: dict[int, Sent] = field(default_factory=dict[int, Sent])
    read: Mapping[str, Json] | None = None
    was_read: bool = False
    secrets: SecretProvider | None = None

    @property
    def layer(self) -> Literal["edge", "profile"]:
        return _layer(self.target)

    @property
    def level(self) -> ConfigContext:
        return ConfigContext.EDGE if self.layer == "edge" else ConfigContext.PROFILE

    @property
    def enterprise_id(self) -> int | MISSING:
        found = self.target.enterprise_id
        return MISSING if found is None else found

    async def versions_now(self) -> Mapping[str, Json]:
        if self.read is None:
            rows = await self.client.get_configuration_module_versions(
                _module_request(self.target, self.planned.configuration_id)
            )
            self.read = {row.name: row.version for row in rows}
        return self.read

    def answered(self, number: Json, rest: Sequence[Json]) -> Json:
        if not isinstance(number, int) or number not in self.sent:
            raise _NotSendable
        done = self.sent[number]
        if isinstance(done.step, CallStep):
            held = done.answer
            return held.get("id") if is_dict(held) else None
        value = done.answer
        for key in rest:
            if not isinstance(key, str) or not is_dict(value) or key not in value:
                return {"_placeholder": ["answer", number, *rest]}
            value = value[key]
        return value

    async def version(self, module: str, numbers: Sequence[Json]) -> Json:
        if any(not isinstance(n, int) or n not in self.sent for n in numbers):
            raise _NotSendable
        if len(numbers) == 1:
            only = self.sent[cast("int", numbers[0])].step
            if isinstance(only, ModuleStep) and only.module == module:
                return self.versions[cast("int", numbers[0])]
        return (await self.versions_now()).get(module)

    def filled(self, value: Json) -> Json:
        if is_dict(value):
            held = value.get("_placeholder")
            if is_list(held) and len(held) >= 2 and held[0] == "answer":  # noqa: PLR2004 (a kind and a step number)
                return self.answered(held[1], held[2:])
            return {key: self.filled(item) for key, item in value.items()}
        if is_list(value):
            return [self.filled(item) for item in value]
        return value

    async def filled_version(self, step: ModuleStep) -> Json:
        held = step.version.get("_placeholder") if is_dict(step.version) else None
        if is_list(held) and held[:1] == ["version"]:
            return await self.version(step.module, held[1:])
        return step.version

    async def send(self, number: int, step: Step) -> Sent:
        if isinstance(step, CallStep):
            return await self.call(step)
        module_id = self.filled(step.id)
        version = await self.filled_version(step)
        refs = None if step.refs is None else self.filled(cast("Json", step.refs))
        root, scope = _root(step.module), Scope(self.layer, step.module)
        found = [
            *_unsent(step.data, root, scope, self.secrets),
            *(_unsent(refs) if refs is not None else []),
            *_unsent(module_id),
            *_unsent(version),
        ]
        if found:
            raise UnsentValues(found)
        if not step.insert and (not isinstance(version, str) or not version):
            raise VersionRequiredError(step.module)
        self.was_read = False
        data = (
            step.data
            if self.secrets is None
            else filled(step.data, masked(root, step.data, scope), self.secrets)
        )
        if step.insert:
            row = await self.insert(step, data, cast("dict[str, Any] | None", refs))
        else:
            row = await self.update(step, data, (module_id, version), refs)
        sent_version = version
        version = row.get("version") if is_dict(row) else None
        if self.read is not None and changes(step.module) == frozenset({step.module}):
            self.read = {**self.read, step.module: version}
        else:
            self.read = None
        stored = row.get("data") if is_dict(row) else None
        if is_dict(row) and "data" in row:
            stored = restored(root, stored, step.data, scope)
            row = {**row, "data": stored}
        before = self.data.get(step.module, self.planned.units[step.module].raw)
        edits = diff(root, before, step.data, scope)
        checked = check(root, edits, step.data, stored, scope)
        if not self.was_read and checked.lost and not checked.held:
            raise ConfigConflictError(
                cast("int", module_id),
                sent_version if isinstance(sent_version, str) else "",
                "the VCO answered with the module unchanged",
            )
        self.data[step.module] = stored
        self.versions[number] = version
        return Sent(step, row, checked)

    async def call(self, step: CallStep) -> Sent:
        params = self.filled(step.params)
        found = _unsent(params)
        if found:
            raise UnsentValues(found)
        name, request_type = _ROLE_CALLS[step.method]
        request = request_type.model_validate(params)
        send = cast(
            "Callable[[VcoModel], Awaitable[object]]", getattr(self.client, name)
        )
        answer = await send(request)
        self.read = None
        return Sent(step, _dumped(answer), None)

    async def update(
        self, step: ModuleStep, data: Json, held: tuple[Json, Json], refs: Json
    ) -> Json:
        module_id, version = held
        request = UpdateConfigurationModule(
            configuration_module_id=cast("int", module_id),
            enterprise_id=self.enterprise_id,
            version=cast("str", version),
            update=ConfigurationModuleUpdate(
                data=cast("dict[str, Any]", data),
                refs=MISSING if refs is None else cast("dict[str, Any]", refs),
            ),
            return_data=True,
        )
        try:
            answer = await self.client.update_configuration_module(
                request, level=self.level
            )
        except httpx.TimeoutException:
            answer = None
        row = None if answer is None else _row(answer)
        if (
            not is_dict(row)
            or "data" not in row
            or not isinstance(row.get("version"), str)
            or row.get("version") == version
        ):
            return await self.read_back(step.module, module_id)
        return row

    async def insert(
        self, step: ModuleStep, sent: Json, refs: dict[str, Any] | None
    ) -> Json:
        configuration_id = self.planned.configuration_id
        data = cast("dict[str, Any]", sent)
        if step.module == "firewall":
            request: VcoModel = InsertFirewallConfigurationModule(
                configuration_id=configuration_id,
                data=data,
                enterprise_id=self.enterprise_id,
                return_data=True,
            )
        elif step.module == "QOS":
            request = InsertQosConfigurationModule(
                configuration_id=configuration_id,
                data=data,
                refs=MISSING if refs is None else refs,
                enterprise_id=self.enterprise_id,
                return_data=True,
            )
        else:
            raise TypeError(f"no insert request for module {step.module!r}")
        answer = await self.client.insert_configuration_module(
            cast("Any", request), level=self.level
        )
        return await self.read_back(step.module, answer.id_)

    async def read_back(self, module: str, module_id: Json) -> Json:
        self.was_read = True
        rows = await self.client.get_configuration_modules(
            _module_request(self.target, self.planned.configuration_id),
            layer=Edge if self.layer == "edge" else Profile,
        )
        for row in rows:
            if row.id_ == module_id and row.name == module:
                return _row(row)
        raise LookupError(f"the {module} module {module_id} was not read back")


def _summary(
    planned: ConfigurationPlan, layer: Literal["edge", "profile"]
) -> list[tuple[str, object]]:
    data = {name: unit.raw for name, unit in planned.units.items()}
    found: list[tuple[str, object]] = []
    for step in _steps(planned):
        if isinstance(step, CallStep):
            found.append((ROLE_UNIT, (step.method, step.params, step.key, step.enable)))
            continue
        scope = Scope(layer, step.module)
        edits = diff(_root(step.module), data.get(step.module, {}), step.data, scope)
        data[step.module] = step.data
        found.append((step.module, (step.insert, edits, step.refs)))
    return found


def _differences(
    fresh: ConfigurationPlan, held: ConfigurationPlan, layer: Literal["edge", "profile"]
) -> tuple[Finding, ...]:
    now, then = _summary(fresh, layer), _summary(held, layer)
    units = dict.fromkeys(unit for unit, _ in (*then, *now))
    return tuple(
        _changed(unit)
        for unit in units
        if [s for u, s in now if u == unit] != [s for u, s in then if u == unit]
    )


def _changed(unit: str) -> Finding:
    data: dict[str, Json] = {"unit": unit}
    return Finding(Path((FieldStep(unit),)), Path(()), "plan_changed", "refusal", data)


async def _guarded(  # noqa: PLR0913 (the plan and how it is checked)
    client: VcoClientProtocol,
    target: ModuleTarget,
    planned: ConfigurationPlan,
    *,
    expect: ConfigurationPlan | None,
    changed_since: ChangedSince,
    replan: Callable[[], Awaitable[ConfigurationPlan]] | None,
) -> ConfigurationPlan:
    layer = _layer(target)
    changed = await changed_since(client, target, planned)
    chosen = planned
    if changed is None or changed:
        if replan is None:
            units = sorted(_written(planned) if changed is None else changed)
            raise PlanChanged(tuple(_changed(unit) for unit in units), None)
        chosen = await replan()
    if chosen is not planned or expect is not None:
        found = _differences(chosen, expect or planned, layer)
        if found:
            raise PlanChanged(found, chosen)
    return chosen


async def send_plan(  # noqa: PLR0913 (a public operation: each argument is an option of the save)
    client: VcoClientProtocol,
    target: ModuleTarget,
    planned: ConfigurationPlan,
    *,
    expect: ConfigurationPlan | None = None,
    changed_since: ChangedSince = versions_changed,
    replan: Callable[[], Awaitable[ConfigurationPlan]] | None = None,
    secrets: SecretProvider | None = None,
) -> SaveResult:
    """Send the plan's rounds in order, check each write, stop at a failed step."""
    layer = _layer(target)
    if refusals(planned.plan.findings):
        return SaveResult((), None, (), (), planned.plan.findings, layer)
    chosen = await _guarded(
        client,
        target,
        planned,
        expect=expect,
        changed_since=changed_since,
        replan=replan,
    )
    if refusals(chosen.plan.findings):
        return SaveResult((), None, (), (), chosen.plan.findings, layer)
    steps = _steps(chosen)
    rounds = [n for n, each in enumerate(chosen.plan.rounds) for _ in each]
    sender = _Sender(client, target, chosen, steps, secrets=secrets)
    failed: tuple[Step, BaseException] | None = None
    not_sent: list[Step] = []
    stale: list[str] = []
    held_back: set[str] = set()
    waiting: set[str] = set()
    unsent_rounds: set[int] = set()
    for number, step in enumerate(steps):
        module = step.module if isinstance(step, ModuleStep) else None
        if module in held_back and module not in stale:
            stale.append(module)
        if (
            failed is not None
            or module in held_back
            or module in waiting
            or (module is None and any(r < rounds[number] for r in unsent_rounds))
        ):
            not_sent.append(step)
            unsent_rounds.add(rounds[number])
            continue
        try:
            done = await sender.send(number, step)
        except _NotSendable:
            not_sent.append(step)
            unsent_rounds.add(rounds[number])
            if module is not None:
                waiting.add(module)
            continue
        except Exception as error:  # noqa: BLE001 (any failure stops the save, and is reported)
            failed = (step, error)
            continue
        sender.sent[number] = done
        checked = done.checked
        if (
            module is not None
            and checked is not None
            and (checked.lost or checked.server)
        ):
            held_back.add(module)
            unsent_rounds.add(rounds[number])
    return SaveResult(
        tuple(sender.sent[n] for n in sorted(sender.sent)),
        failed,
        tuple(not_sent),
        tuple(stale),
        chosen.plan.findings,
        layer,
    )
