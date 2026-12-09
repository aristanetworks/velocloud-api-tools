"""Send a configuration's planned rounds, check each write, and report the save."""

from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Final, Literal, cast

import httpx2
from pydantic import MISSING, ValidationError

from pyvelo.client.edge_direct_sites import (
    AssignedSite,
    SiteWrite,
    carry_site_ids,
    is_site_edit,
    module_without_sites,
    retained_assignments,
    verification_unavailable,
)
from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.exceptions import (
    ConfigConflictError,
    VcoOperationError,
    VersionRequiredError,
)
from pyvelo.client.object_reads import (
    edge_hub_users,
    object_usage,
    read_create_records,
    read_object_category,
    read_objects,
)
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    AnyStoredModule,
    ConfigurationModuleUpdate,
    DeleteConfiguration,
    GetConfiguration,
    GetConfigurationModules,
    InsertFirewallConfigurationModule,
    InsertQosConfigurationModule,
    UpdateConfigurationModule,
)
from pyvelo.client.schemas.edge import (
    CreateEdge,
    DeleteEdge,
    DisableEdgeBackHaul,
    DisableEdgeHub,
    DisableEdgeToEdgeBridge,
    EnableEdgeBackHaul,
    EnableEdgeHub,
    EnableEdgeToEdgeBridge,
    GetEdge,
    GetEdgeConfigurationStack,
)
from pyvelo.client.schemas.enterprise import (
    DeleteEnterpriseNetworkSegment,
    DeleteEnterpriseService,
    DeleteObjectGroup,
    DisableClusterBackHaul,
    DisableClusterHub,
    DisableClusterToEdgeBridge,
    EnableClusterBackHaul,
    EnableClusterHub,
    EnableClusterToEdgeBridge,
    EnterpriseServiceFields,
    GetEnterpriseEdgeList,
    GetEnterpriseService,
    InsertEnterpriseNetworkSegment,
    InsertEnterpriseService,
    InsertObjectGroup,
    NetworkSegmentFields,
    UpdateEnterpriseNetworkSegment,
    UpdateEnterpriseService,
    UpdateObjectGroup,
)
from pyvelo.client.schemas.profiles import CreateProfile, GetEnterpriseConfigurations
from pyvelo.core import ConfigContext, RowsModifiedConfirmation, VcoModel
from pyvelo.core.enums import NetworkSegmentType
from pyvelo.core.layers import Edge, Profile
from pyvelo.engine.check import Checked, ReferenceLoss, check, redo
from pyvelo.engine.configuration import Unit
from pyvelo.engine.contracts import (
    APPEND_ONLY_REF_NAMES,
    CallStep,
    CreateStep,
    ModuleStep,
    ObjectStep,
    placeholder,
)
from pyvelo.engine.creates import COLLECTIONS, CreatePlan
from pyvelo.engine.derive import WriteRefKey, write_ref_keys
from pyvelo.engine.diff import Add, Edit, Locator, Set, apply, diff
from pyvelo.engine.emit import SaveStep
from pyvelo.engine.findings import Finding, refusals
from pyvelo.engine.json import Json, is_dict, is_list, same_json
from pyvelo.engine.minted import REFERENT_KEYS, Minted, is_minted
from pyvelo.engine.new_ids import new_id_tokens, tokened
from pyvelo.engine.objects import (
    OBJECT_KINDS,
    ObjectPlan,
    ObjectUnit,
    break_name_cycles,
    row_schema,
    stored_objects,
    stored_rows,
)
from pyvelo.engine.objects import ROOT as OBJECTS
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.repairs import Repair
from pyvelo.engine.requires import changes
from pyvelo.engine.roles import ROLE_UNIT
from pyvelo.engine.save import ConfigurationPart
from pyvelo.engine.schedule import Plan
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of
from pyvelo.engine.secrets import (
    MASK,
    ChainProvider,
    DecryptRefused,
    SecretCounts,
    SecretProvider,
    SecretRun,
    confirmed_held,
    filled,
    is_encrypted,
    is_mask,
    is_secret,
    masked,
    reference_key,
    reference_keys,
)
from pyvelo.engine.segment_ids import entry_segment, segment_of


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


def secret_run(
    client: VcoClientProtocol,
    enterprise_id: int | MISSING | None,
    provider: SecretProvider,
) -> SecretRun:
    """A run that asks *provider* and decrypts through the enterprise's VCO."""
    held = MISSING if enterprise_id is None else enterprise_id

    async def decrypt(ciphertext: str) -> str:
        try:
            return await client.decode_enterprise_key(held, ciphertext)
        except VcoOperationError:
            raise DecryptRefused from None

    return SecretRun(provider, decrypt)


@dataclass(frozen=True, slots=True)
class ConfigurationPlan:
    """A planned save of one configuration's documents."""

    plan: Plan
    units: Mapping[str, Unit]
    configuration_id: int
    secrets: SecretRun | None = field(default=None, compare=False, repr=False)
    repairs: Mapping[str, tuple[Repair, ...]] = field(
        default_factory=dict[str, tuple[Repair, ...]]
    )
    drift: Mapping[str, tuple[Edit, ...]] = field(
        default_factory=dict[str, tuple[Edit, ...]]
    )
    target: ModuleTarget | None = field(default=None, kw_only=True)


@dataclass(frozen=True)
class SavePlan:
    """A planned enterprise save: its rounds and everything they were planned from."""

    plan: Plan[SaveStep]
    parts: tuple[ConfigurationPart, ...]
    objects: ObjectPlan
    creates: CreatePlan | None
    minted: Minted
    enterprise_id: int | None
    targets: tuple[ModuleTarget, ...]
    secrets: SecretRun | None = field(default=None, compare=False, repr=False)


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

    step: SaveStep
    answer: Json = field(repr=False)
    checked: Checked | None
    verification: tuple[Finding, ...] = field(default=(), kw_only=True)


def _unit_key(step: SaveStep, *, qualified: bool) -> str | None:
    match step:
        case ModuleStep(configuration_id=int() as config) if qualified:
            return f"configurations[{config}].{step.module}"
        case ModuleStep():
            return step.module
        case ObjectStep(id=int() as object_id):
            return f"{step.kind}#{object_id}"
        case ObjectStep() | CreateStep():
            return step.unit
        case CallStep():
            return None


NO_SECRETS: Final = SecretCounts(0, 0)


@dataclass(frozen=True)
class SaveResult:
    """What a save sent, the step that failed, what it did not send and why."""

    sent: tuple[Sent, ...]
    failed: tuple[SaveStep, BaseException] | None
    not_sent: tuple[SaveStep, ...]
    stale: tuple[str, ...]
    findings: tuple[Finding, ...]
    layer: Literal["edge", "profile"] = "profile"
    qualified: bool = False
    layers: Mapping[int, Literal["edge", "profile"]] = field(
        default_factory=dict[int, Literal["edge", "profile"]]
    )
    secrets: SecretCounts = NO_SECRETS

    @property
    def ok(self) -> bool:
        """Whether every step was sent and every edit held or left to the VCO."""
        return (
            self.failed is None
            and not self.not_sent
            and not self.lost
            and not self.reference_losses
            and not refusals(self.findings)
            and not any(step.verification for step in self.sent)
        )

    @property
    def lost(self) -> Mapping[str, tuple[Edit, ...]]:
        """Data edits the VCO did not store, at paths it holds, by ``stale`` unit."""
        return self._by_unit(lambda checked: checked.lost)

    @property
    def reference_losses(self) -> Mapping[str, tuple[ReferenceLoss, ...]]:
        """Unconfirmed reference changes by unit. Retry using the original document."""
        return self._by_unit(lambda checked: checked.reference_losses)

    @property
    def server_changes(self) -> Mapping[str, tuple[Edit, ...]]:
        """What the VCO stored that no edit explains, by unit as ``stale`` names it."""
        return self._by_unit(lambda checked: checked.server)

    @property
    def redo(self) -> Mapping[str, Json]:
        """For each module with lost data edits, the document that makes them again."""
        found: dict[str, Json] = {}
        for unit, lost in self.lost.items():
            done = next(
                (
                    s
                    for s in reversed(self.sent)
                    if isinstance(s.step, ModuleStep)
                    and _unit_key(s.step, qualified=self.qualified) == unit
                ),
                None,
            )
            if done is None:
                continue
            step = cast("ModuleStep", done.step)
            held = step.configuration_id
            layer = (
                self.layers.get(held, self.layer)
                if isinstance(held, int)
                else self.layer
            )
            data = done.answer.get("data") if is_dict(done.answer) else None
            scope = Scope(layer, step.module)
            found[unit] = redo(_root(step.module), lost, data, scope)
        return found

    def _by_unit[T](
        self, part: Callable[[Checked], tuple[T, ...]]
    ) -> Mapping[str, tuple[T, ...]]:
        found: dict[str, tuple[T, ...]] = {}
        for sent in self.sent:
            unit = _unit_key(sent.step, qualified=self.qualified)
            if unit is not None and sent.checked is not None:
                edits = part(sent.checked)
                if edits:
                    found[unit] = (*found.get(unit, ()), *edits)
        return found


class PlanChanged(Exception):  # noqa: N818 (a plan that is no longer the one reviewed)
    """A unit changed since the plan's read, and its plan is not the one reviewed."""

    findings: tuple[Finding, ...]
    fresh: ConfigurationPlan | SavePlan | None

    def __init__(
        self, findings: Sequence[Finding], fresh: ConfigurationPlan | SavePlan | None
    ) -> None:
        """Hold the units whose plan changed and the plan made afresh, if any."""
        super().__init__("the plan changed since it was read; nothing was sent")
        self.findings = tuple(findings)
        self.fresh = fresh


class UnsentValues(Exception):  # noqa: N818 (a payload holding what is never sent)
    """A payload holds a value that is never sent; it was not sent."""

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


def _site_edge(part: "_Part", step: ModuleStep) -> int | None:
    return part.target.edge_id if step.module == "deviceSettings" else None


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
    secrets: SecretRun | None = None,
) -> list[Path]:
    """Where *payload* holds a placeholder, unknown secret, mask or minted value."""
    marked = (
        masked(root, payload, scope) if root is not None and scope is not None else None
    )
    found: list[Path] = []
    _find(payload, marked, (Path(()), secrets), found)
    return found


def _minted_at(value: Json, key: str | None) -> bool:
    if isinstance(value, str):
        return is_minted(value)
    return key in REFERENT_KEYS and isinstance(value, int) and is_minted(value)


def _find(
    value: Json,
    marked: Json,
    at: tuple[Path, SecretRun | None],
    found: list[Path],
    key: str | None = None,
) -> None:
    path, secrets = at
    if is_dict(value):
        reference = reference_key(value)
        if (
            reference is not None
            and secrets is not None
            and secrets.has_value(reference)
            and is_mask(marked)
        ):
            return
        if "_placeholder" in value or "_secret" in value:
            found.append(path)
            return
        below = marked if is_dict(marked) else {}
        for name, item in value.items():
            _find(
                item,
                below.get(name),
                (path.child(FieldStep(name)), secrets),
                found,
                name,
            )
    elif is_list(value):
        below = marked if is_list(marked) and len(marked) == len(value) else None
        for index, item in enumerate(value):
            _find(
                item,
                marked if is_mask(marked) else None if below is None else below[index],
                (path.child(AtStep(index)), secrets),
                found,
                key,
            )
    elif (value == MASK and marked == MASK) or _minted_at(value, key):
        found.append(path)


def _dumped(answer: object) -> Json:
    if isinstance(answer, VcoModel):
        return cast("Json", answer.model_dump(mode="json", by_alias=True))
    return cast("Json", answer)


def _delete_confirmed(answer: RowsModifiedConfirmation, operation: str) -> bool:
    if answer.error:
        raise VcoOperationError(operation, answer.error)
    return answer.rows is not None and answer.rows > 0


def _same_key(key: str, held: Json, value: Json) -> bool:
    """Whether *held* is *value*; object names are compared without regard to case."""
    if key == "name" and isinstance(held, str) and isinstance(value, str):
        return held.casefold() == value.casefold()
    return held == value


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


@dataclass(frozen=True, slots=True)
class _RefChange:
    added: frozenset[WriteRefKey]
    removed: frozenset[WriteRefKey]
    held: frozenset[WriteRefKey]

    @property
    def ambiguous(self) -> bool:
        return any(
            _possible_ref(wanted, actual)
            for wanted in (self.added | self.removed) - self.held
            for actual in self.held
        )


def _possible_ref(a: WriteRefKey, b: WriteRefKey) -> bool:
    return all(left.could_match(right) for left, right in zip(a, b, strict=True))


def _ref_changes(
    before: Mapping[str, Json],
    sent: Json,
    stored: Mapping[str, Json],
    layer: str,
) -> dict[str, _RefChange]:
    if not is_dict(sent):
        return {}
    found: dict[str, _RefChange] = {}
    for name in sorted(before.keys() | sent.keys()):
        old, new, held = write_ref_keys(
            name, layer, before.get(name), sent.get(name), stored.get(name)
        )
        added = new - old
        removed = frozenset() if name in APPEND_ONLY_REF_NAMES else old - new
        if added or removed:
            found[name] = _RefChange(added, removed, held)
    return found


def _refs_in(row: Json) -> dict[str, Json] | None:
    # A scoped row can omit an empty refs map. A present non-object is unknown.
    refs = row.get("refs", {}) if is_dict(row) else None
    return refs if is_dict(refs) else None


def _same_ordinary_refs(sent: Json, stored: Json) -> bool:
    if not is_dict(sent) or not is_dict(stored):
        return False
    # The stage also resends the Edge's stored rows for profile-declared bindings.
    for name in (sent.keys() | stored.keys()) - APPEND_ONLY_REF_NAMES:
        actual = stored.get(name)
        expected, _, held = write_ref_keys(name, None, sent.get(name), actual, actual)
        if expected != held or any(referent.key is None for referent, _ in expected):
            return False
    return True


def _ref_losses(
    changes: Mapping[str, _RefChange], *, confirmed: bool
) -> tuple[ReferenceLoss, ...]:
    found: list[ReferenceLoss] = []
    for name, change in changes.items():
        path = Path((FieldStep("refs"), FieldStep(name)))
        if change.added - change.held:
            found.append(ReferenceLoss(path, "add"))
        if (change.removed and not confirmed) or any(
            _possible_ref(old, held) for old in change.removed for held in change.held
        ):
            found.append(ReferenceLoss(path, "remove"))
    return tuple(found)


@dataclass(frozen=True, slots=True)
class _Part:
    target: ModuleTarget
    configuration_id: int
    units: Mapping[str, Unit]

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

    def modules(self) -> GetConfigurationModules:
        return _module_request(self.target, self.configuration_id)


def _description(row: Mapping[str, Json]) -> str | None | MISSING:
    held = row.get("description", MISSING)
    return held if held is MISSING or held is None or isinstance(held, str) else MISSING


def _over_stored(stored: dict[str, Json], row: Json) -> Json:
    """*row* over the *stored* row, and its data over the stored data key by key."""
    if not is_dict(row):
        return row
    out: dict[str, Json] = {**stored, **row}
    held, sent = stored.get("data"), row.get("data")
    if is_dict(held) and is_dict(sent):
        out["data"] = {**held, **sent}
    return out


def _on_one_row(edit: Edit, depth: int) -> Edit:
    steps = edit.path.steps
    if len(steps) <= depth or not isinstance(steps[depth], AtStep):
        return edit
    return replace(edit, path=Path((*steps[:depth], AtStep(0), *steps[depth + 1 :])))


def _edge_direct_psk(path: Path) -> bool:
    match path.steps:
        case (
            FieldStep("segments"),
            ItemStep(),
            FieldStep("edgeDirect"),
            FieldStep("providers"),
            ItemStep(),
            FieldStep("sites"),
            ItemStep(),
            FieldStep("data"),
            FieldStep("primaryTunnel" | "backupTunnel"),
            FieldStep("ikeAuth"),
            FieldStep("psk"),
        ):
            return True
        case _:
            return False


def _staged_psks(
    root: Object, scope: Scope, changes: tuple[Edit, ...], data: tuple[Json, Json, Json]
) -> tuple[Set, ...] | None:
    sent, stored, pending = (Locator(root, item, scope) for item in data)
    found: list[Set] = []
    for change in changes:
        path = change.path
        if not isinstance(change, Set) or not _edge_direct_psk(path):
            return None
        place = sent.place_at(path)
        previous, current = sent.value_at(path), stored.value_at(path)
        if (
            place is None
            or not is_secret(place.field)
            or not isinstance(previous, str)
            or not isinstance(current, str)
            or not is_encrypted(previous)
            or not same_json(pending.value_at(path), previous)
        ):
            return None
        found.append(Set(path, previous, current))
    return tuple(found)


@dataclass
class _Sender:
    client: VcoClientProtocol
    parts: Mapping[int, _Part]
    first: int
    qualified: bool = False
    enterprise: int | None = None
    objects: Mapping[str, ObjectUnit] = field(default_factory=dict[str, ObjectUnit])
    rows: dict[int, Json] = field(default_factory=dict[int, Json])
    data: dict[tuple[int, str], Json] = field(
        default_factory=dict[tuple[int, str], Json]
    )
    site_data: dict[int, Json] = field(default_factory=dict[int, Json], repr=False)
    assigned_sites: dict[int, tuple[AssignedSite, ...]] = field(
        default_factory=dict[int, tuple[AssignedSite, ...]], repr=False
    )
    unsent_findings: list[Finding] = field(default_factory=list[Finding])
    refs: dict[tuple[int, str], Mapping[str, Json]] = field(
        default_factory=dict[tuple[int, str], Mapping[str, Json]]
    )
    versions: dict[int, Json] = field(default_factory=dict[int, Json])
    sent: dict[int, Sent] = field(default_factory=dict[int, Sent])
    read: dict[int, Mapping[str, Json]] = field(
        default_factory=dict[int, Mapping[str, Json]]
    )
    was_read: bool = False
    secrets: SecretRun | None = None
    ha_runs: dict[int, SecretRun] = field(default_factory=dict, repr=False)
    carried_psks: dict[int, tuple[Set, ...]] = field(default_factory=dict, repr=False)

    def secret_counts(self) -> SecretCounts:
        counts = _counts(self.secrets)
        return SecretCounts(
            counts.asks,
            counts.decrypts + sum(run.counts.decrypts for run in self.ha_runs.values()),
        )

    @property
    def enterprise_id(self) -> int | MISSING:
        return MISSING if self.enterprise is None else self.enterprise

    def with_enterprise(self, params: dict[str, Json]) -> dict[str, Json]:
        if self.enterprise is None:
            return params
        return {**params, "enterpriseId": self.enterprise}

    def part(self, step: ModuleStep) -> _Part:
        held = step.configuration_id
        if not isinstance(held, int):
            return self.parts[self.first]
        if held not in self.parts:
            raise LookupError(f"configuration {held} is not a part of this save")
        return self.parts[held]

    def unit_of(self, step: SaveStep) -> str | None:
        return _unit_key(step, qualified=self.qualified)

    async def versions_now(self, part: _Part) -> Mapping[str, Json]:
        held = self.read.get(part.configuration_id)
        if held is None:
            rows = await self.client.get_configuration_module_versions(part.modules())
            held = {row.name: row.version for row in rows}
            self.read[part.configuration_id] = held
        return held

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

    async def version(self, part: _Part, module: str, numbers: Sequence[Json]) -> Json:
        if any(not isinstance(n, int) or n not in self.sent for n in numbers):
            raise _NotSendable
        if len(numbers) == 1:
            only = self.sent[cast("int", numbers[0])].step
            if (
                isinstance(only, ModuleStep)
                and only.module == module
                and self.part(only) is part
            ):
                return self.versions[cast("int", numbers[0])]
        return (await self.versions_now(part)).get(module)

    def filled(self, value: Json) -> Json:
        if is_dict(value):
            held = value.get("_placeholder")
            if is_list(held) and len(held) >= 2 and held[0] == "answer":  # noqa: PLR2004 (a kind and a step number)
                return self.answered(held[1], held[2:])
            return {key: self.filled(item) for key, item in value.items()}
        if is_list(value):
            return [self.filled(item) for item in value]
        return value

    async def filled_version(self, part: _Part, step: ModuleStep) -> Json:
        held = step.version.get("_placeholder") if is_dict(step.version) else None
        if is_list(held) and held[:1] == ["version"]:
            return await self.version(part, step.module, held[1:])
        return step.version

    async def ha_stack_row(
        self, part: _Part, step: ModuleStep, answer: Mapping[str, Json]
    ) -> dict[str, Json] | None:
        edge_id = part.target.edge_id
        module_id, version = self.filled(step.id), answer.get("version")
        if (
            edge_id is None
            or not isinstance(module_id, int)
            or module_id <= 0
            or module_id != answer.get("id")
            or step.module != answer.get("name")
            or not isinstance(version, str)
            or not version
        ):
            return None
        edge, _ = await self.client.get_edge_configuration_stack(
            GetEdgeConfigurationStack(edge_id=edge_id, enterprise_id=part.enterprise_id)
        )
        if edge.id_ != part.configuration_id or not isinstance(edge.modules, list):
            return None
        matching = [
            module
            for module in edge.modules
            if module.id_ == module_id and module.name == step.module
        ]
        if (
            len(matching) != 1
            or matching[0].version != version
            or matching[0].configuration_id not in (None, part.configuration_id)
        ):
            return None
        row = _row(matching[0])
        if not is_dict(row) or not is_dict(row.get("data")):
            return None
        if not _same_ordinary_refs(self.filled(step.refs), row.get("refs")):
            return None
        return row

    async def ha_readback(
        self,
        part: _Part,
        step: ModuleStep,
        pending: ModuleStep,
        answer: dict[str, Json],
        changes: tuple[Edit, ...],
    ) -> tuple[dict[str, Json], tuple[Set, ...]] | None:
        root, scope = _root(step.module), Scope(part.layer, step.module)
        edits = _staged_psks(
            root, scope, changes, (step.data, answer.get("data"), pending.data)
        )
        if not edits:
            return None
        if all(is_encrypted(edit.after) for edit in edits):
            return answer, edits
        row = await self.ha_stack_row(part, step, answer)
        if row is None:
            return None
        stored = row["data"]
        edits = _staged_psks(
            root,
            scope,
            diff(root, step.data, stored, scope, rules="exact"),
            (step.data, stored, pending.data),
        )
        if edits is None or not all(is_encrypted(edit.after) for edit in edits):
            return None
        return row, edits

    async def ha_psks_equivalent(self, part: _Part, edits: tuple[Set, ...]) -> bool:
        if not edits:
            return True
        run = self.ha_runs.get(part.configuration_id)
        if run is None:
            run = secret_run(self.client, part.enterprise_id, ChainProvider())
            self.ha_runs[part.configuration_id] = run
        for edit in edits:
            if not await run.equivalent_ciphertexts(
                cast("str", edit.before), cast("str", edit.after)
            ):
                return False
        return True

    async def checked_ha_stage(
        self, done: Sent, number: int, remaining: Sequence[SaveStep]
    ) -> Sent:
        step, checked = done.step, done.checked
        if (
            not isinstance(step, ModuleStep)
            or not step.ha_disable
            or step.module != "deviceSettings"
            or checked is None
            or not checked.ok
            or not checked.server
            or not is_dict(done.answer)
            or self.part(step).layer != "edge"
        ):
            return done
        part = self.part(step)
        pending = next(
            (
                (index, later)
                for index, later in enumerate(remaining, number + 1)
                if isinstance(later, ModuleStep)
                and self.part(later) is part
                and later.module == step.module
            ),
            None,
        )
        if pending is None or pending[1].version != placeholder("version", number):
            return done
        successor, later = pending
        try:
            readback = await self.ha_readback(
                part, step, later, done.answer, checked.server
            )
            if readback is None or not await self.ha_psks_equivalent(part, readback[1]):
                return done
        except Exception:  # noqa: BLE001 (unproven equivalence retains the guard)
            return done
        answer, edits = readback
        self.site_data[part.configuration_id] = answer["data"]
        if answer is not done.answer:
            key = (part.configuration_id, step.module)
            self.data[key] = answer["data"]
            if (stored_refs := _refs_in(answer)) is not None:
                self.refs[key] = stored_refs
        # Only the version-linked successor may reuse the VCO's opaque values.
        self.carried_psks[successor] = edits
        return replace(done, answer=answer, checked=replace(checked, server=()))

    def with_carried_psks(
        self, number: int, root: Object, scope: Scope, wanted: Json
    ) -> Json:
        held = self.carried_psks.pop(number, ())
        if not held:
            return wanted
        path = Locator(root, wanted, scope)
        keep = tuple(
            edit for edit in held if same_json(path.value_at(edit.path), edit.before)
        )
        return apply(root, keep, wanted, scope)

    async def send(self, number: int, step: SaveStep) -> Sent:
        match step:
            case CallStep():
                return await self.call(step)
            case ObjectStep():
                return await self.write_object(step)
            case CreateStep():
                return await self.create(step)
            case ModuleStep():
                return await self.write(number, step)

    async def write(self, number: int, step: ModuleStep) -> Sent:
        part = self.part(step)
        key = part.configuration_id, step.module
        module_id = self.filled(step.id)
        version = await self.filled_version(part, step)
        refs = None if step.refs is None else self.filled(cast("Json", step.refs))
        root, scope = _root(step.module), Scope(part.layer, step.module)
        wanted = self.with_carried_psks(
            number, root, scope, self.module_data(part, step)
        )
        found = [
            *_unsent(wanted, root, scope, self.secrets),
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
            wanted
            if self.secrets is None
            else filled(wanted, masked(root, wanted, scope), self.secrets)
        )
        if step.insert:
            row = await self.insert(
                part, step, data, cast("dict[str, Any] | None", refs)
            )
            scoped_refs = False
        else:
            row, scoped_refs = await self.update(
                part, step, data, (module_id, version), refs
            )
        before_refs = self.refs.get(key, part.units[step.module].refs)
        stored_refs = _refs_in(row)
        ref_changes = _ref_changes(before_refs, refs, stored_refs or {}, part.layer)
        if not scoped_refs and (
            ref_changes.keys() - (stored_refs or {}).keys()
            or any(change.ambiguous for change in ref_changes.values())
        ):
            stored_id = row.get("id") if step.insert and is_dict(row) else module_id
            row = await self.read_back_refs(part, step.module, stored_id)
            scoped_refs = True
            stored_refs = _refs_in(row)
            ref_changes = _ref_changes(before_refs, refs, stored_refs or {}, part.layer)
        sent_version = version
        version = row.get("version") if is_dict(row) else None
        held = self.read.get(part.configuration_id)
        if held is not None and changes(step.module) == frozenset({step.module}):
            self.read[part.configuration_id] = {**held, step.module: version}
        else:
            _ = self.read.pop(part.configuration_id, None)
        stored = row.get("data") if is_dict(row) else None
        if is_dict(row) and "data" in row and self.secrets is not None:
            ordinary = (
                module_without_sites(wanted)
                if _site_edge(part, step) is not None
                else wanted
            )
            stored = await confirmed_held(root, stored, ordinary, scope, self.secrets)
            row = {**row, "data": stored}
        checked, sites_changed, verification = await self.check_module_data(
            part, step, wanted, stored, row
        )
        if (
            not self.was_read
            and checked.lost
            and not checked.held
            and not checked.added_item_returned
            and not sites_changed
        ):
            raise ConfigConflictError(
                cast("int", module_id),
                sent_version if isinstance(sent_version, str) else "",
                "the VCO answered with the module unchanged",
            )
        checked = replace(
            checked,
            reference_losses=_ref_losses(
                ref_changes, confirmed=stored_refs is not None
            ),
        )
        if stored_refs is not None:
            self.refs[key] = (
                stored_refs if scoped_refs else {**before_refs, **stored_refs}
            )
        self.data[key] = stored
        self.versions[number] = version
        return Sent(step, row, checked, verification=verification)

    def module_data(self, part: _Part, step: ModuleStep) -> Json:
        wanted = self.filled(step.data)
        if _site_edge(part, step) is None:
            return wanted
        wanted, ambiguous = carry_site_ids(
            wanted, self.assigned_sites.get(part.configuration_id, ())
        )
        if ambiguous:
            unit = Path((FieldStep(self.unit_of(step) or step.module),))
            self.unsent_findings.extend(
                Finding(
                    unit,
                    path,
                    "edge_direct_site_assignment_ambiguous",
                    "warning",
                    {
                        "why": (
                            "sending this site without its ID could delete and "
                            "recreate it. Read the configuration again and edit the "
                            "site using its logical ID"
                        )
                    },
                )
                for path in ambiguous
            )
            raise _NotSendable
        return wanted

    async def check_module_data(
        self, part: _Part, step: ModuleStep, wanted: Json, stored: Json, row: Json
    ) -> tuple[Checked, bool, tuple[Finding, ...]]:
        config = part.configuration_id
        before = self.data.get((config, step.module), part.units[step.module].raw)
        root, scope = _root(step.module), Scope(part.layer, step.module)
        edits = diff(root, before, wanted, scope)
        edge = _site_edge(part, step)
        if edge is None or step.ha_disable:
            # The HA handoff verifies site ciphertexts from the unmodified answer.
            return check(root, edits, wanted, stored, scope), False, ()
        sites = SiteWrite.of(self.site_data.get(config, before), wanted)
        site_edits = sites.changes_sites()
        verification = (
            await self.verify_sites(part, step, row, sites, edge) if site_edits else ()
        )
        assigned = self.assigned_sites.get(config, ())
        bound, _ = carry_site_ids(wanted, assigned)
        self.site_data[config] = bound
        if site_edits and not verification and assigned:
            self.assigned_sites[config] = retained_assignments(bound, assigned)
        ordinary = tuple(edit for edit in edits if not is_site_edit(edit))
        return (
            check(root, ordinary, wanted, sites.module_answer(stored), scope),
            site_edits,
            verification,
        )

    async def verify_sites(
        self,
        part: _Part,
        step: ModuleStep,
        row: Json,
        sites: SiteWrite,
        edge_id: int,
    ) -> tuple[Finding, ...]:
        unit = Path((FieldStep(self.unit_of(step) or step.module),))
        request = GetEdgeConfigurationStack(
            edge_id=edge_id, enterprise_id=part.enterprise_id
        )
        try:
            edge, _ = await self.client.get_edge_configuration_stack(request)
        except Exception:  # noqa: BLE001 (the write was sent; report failure to verify it)
            return (verification_unavailable(unit, "edge_stack_read_failed"),)
        if edge.id_ != part.configuration_id or edge.modules is MISSING:
            return (verification_unavailable(unit, "edge_module_not_returned"),)
        module_id = row.get("id") if is_dict(row) else None
        module = next(
            (m for m in edge.modules if m.id_ == module_id and m.name == step.module),
            None,
        )
        if module is None or not is_dict(data := module.raw_data):
            return (verification_unavailable(unit, "edge_module_not_returned"),)
        version = row.get("version") if is_dict(row) else None
        if not isinstance(version, str) or module.version != version:
            return (verification_unavailable(unit, "edge_module_version_changed"),)
        try:
            findings, assigned = await sites.verify(
                unit, cast("Json", data), self.secrets
            )
        except (httpx2.HTTPError, ValidationError, VcoOperationError):
            return (verification_unavailable(unit, "site_data_comparison_failed"),)
        if assigned:
            config = part.configuration_id
            self.assigned_sites[config] = (
                *self.assigned_sites.get(config, ()),
                *assigned,
            )
        return findings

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
        self.read.clear()
        return Sent(step, _dumped(answer), None)

    async def update(
        self,
        part: _Part,
        step: ModuleStep,
        data: Json,
        held: tuple[Json, Json],
        refs: Json,
    ) -> tuple[Json, bool]:
        module_id, version = held
        request = UpdateConfigurationModule(
            configuration_module_id=cast("int", module_id),
            enterprise_id=part.enterprise_id,
            version=cast("str", version),
            update=ConfigurationModuleUpdate(
                data=cast("dict[str, Any]", data),
                refs=MISSING if refs is None else cast("dict[str, Any]", refs),
            ),
            return_data=True,
        )
        try:
            answer = await self.client.update_configuration_module(
                request, level=part.level
            )
        except httpx2.TimeoutException:
            answer = None
        except ValidationError as error:
            if not all(
                detail["loc"][-3:] == ("module", step.module, "refs")
                and detail["type"] in ("dict_type", "model_type")
                for detail in error.errors(include_url=False, include_context=False)
            ):
                raise
            return await self.read_back_refs(part, step.module, module_id), True
        row = None if answer is None else _row(answer)
        if is_dict(row) and (
            row.get("id") != module_id or row.get("name") != step.module
        ):
            return await self.read_back_refs(part, step.module, module_id), True
        if (
            not is_dict(row)
            or "data" not in row
            or not isinstance(row.get("version"), str)
            or row.get("version") == version
        ):
            return await self.read_back(part, step.module, module_id), False
        return row, False

    async def insert(
        self, part: _Part, step: ModuleStep, sent: Json, refs: dict[str, Any] | None
    ) -> Json:
        configuration_id = part.configuration_id
        data = cast("dict[str, Any]", sent)
        if step.module == "firewall":
            request: VcoModel = InsertFirewallConfigurationModule(
                configuration_id=configuration_id,
                data=data,
                enterprise_id=part.enterprise_id,
                return_data=True,
            )
        elif step.module == "QOS":
            request = InsertQosConfigurationModule(
                configuration_id=configuration_id,
                data=data,
                refs=MISSING if refs is None else refs,
                enterprise_id=part.enterprise_id,
                return_data=True,
            )
        else:
            raise TypeError(f"no insert request for module {step.module!r}")
        answer = await self.client.insert_configuration_module(
            cast("Any", request), level=part.level
        )
        return await self.read_back(part, step.module, answer.id_)

    async def read_back(self, part: _Part, module: str, module_id: Json) -> Json:
        self.was_read = True
        rows = await self.client.get_configuration_modules(
            part.modules(), layer=Edge if part.layer == "edge" else Profile
        )
        for row in rows:
            if row.id_ == module_id and row.name == module:
                return _row(row)
        raise LookupError(f"the {module} module {module_id} was not read back")

    async def read_back_refs(self, part: _Part, module: str, module_id: Json) -> Json:
        self.was_read = True
        request = GetConfiguration(
            id_=part.configuration_id,
            enterprise_id=part.enterprise_id,
            with_=[GetConfigurationWith.MODULES],
        )
        rows = await self.client.get_configuration_rows(request)
        for row in rows:
            if row.get("id") == module_id and row.get("name") == module:
                return cast("Json", row)
        raise LookupError(f"the {module} module {module_id} was not read back")

    async def write_object(self, step: ObjectStep) -> Sent:
        row = self.filled(step.row)
        found = [*self.unsent_row(step.kind, row), *_unsent(step.id)]
        if found:
            raise UnsentValues(found)
        if step.op == "delete":
            answer = await self.delete_object(step.kind, cast("int", step.id))
            _ = self.rows.pop(cast("int", step.id), None)
            return Sent(step, answer, None)
        fields = cast("dict[str, Json]", row)
        sending = cast("dict[str, Json]", self.filled_row(step.kind, row))
        if step.op == "insert":
            stored = await self.insert_object(step.kind, sending)
        else:
            stored = await self.update_object(step.kind, cast("int", step.id), sending)
        return Sent(step, stored, await self.check_object(step, fields, stored))

    def unsent_row(self, kind: str, row: Json) -> list[Path]:
        if OBJECT_KINDS[kind].family != "service":
            return _unsent(row)
        return _unsent(row, row_schema(kind), Scope(), self.secrets)

    def filled_row(self, kind: str, row: Json) -> Json:
        if self.secrets is None or OBJECT_KINDS[kind].family != "service":
            return row
        row_root = row_schema(kind)
        return filled(row, masked(row_root, row, Scope()), self.secrets)

    async def inserted_id(self, kind: str, row: dict[str, Json]) -> int:
        held = OBJECT_KINDS[kind]
        name, data = cast("str", row.get("name")), row.get("data")
        if held.family == "service":
            service = InsertEnterpriseService(
                type_=cast("str", held.type_text),
                name=name,
                data=cast("dict[str, Any]", data),
                description=_description(row),
                enterprise_id=self.enterprise_id,
            )
            return (await self.client.insert_enterprise_service(service)).id_
        if held.family == "object_group":
            group = InsertObjectGroup(
                name=name,
                type_=ObjectGroupType(cast("str", held.type_text)),
                data=cast("list[dict[str, Any]]", data),
                description=_description(row),
                enterprise_id=self.enterprise_id,
            )
            return (await self.client.insert_object_group(group)).id_
        segment = InsertEnterpriseNetworkSegment(
            name=name,
            type_=NetworkSegmentType(cast("str", row.get("type"))),
            data=cast("dict[str, Any]", data),
            description=_description(row),
            enterprise_id=self.enterprise_id,
        )
        return (await self.client.insert_enterprise_network_segment(segment)).id_

    async def insert_object(self, kind: str, row: dict[str, Json]) -> Json:
        try:
            object_id = await self.inserted_id(kind, row)
        except httpx2.TimeoutException:
            found = await self.listed(kind, "name", row.get("name"))
            if found is None:
                raise
            if is_dict(found) and found.get("name") != row.get("name"):
                raise LookupError(
                    f"the {kind} insert's answer was lost and another row holds "
                    "its name in other case"
                ) from None
            return found
        found = await self.object_row(kind, object_id)
        if found is None:
            raise LookupError(f"the {kind} object {object_id} was not read back")
        return found

    async def update_object(
        self, kind: str, object_id: int, row: dict[str, Json]
    ) -> Json:
        held = OBJECT_KINDS[kind]
        name, data = cast("str", row.get("name")), row.get("data")
        try:
            if held.family == "service":
                _ = await self.client.update_enterprise_service(
                    UpdateEnterpriseService(
                        id_=object_id,
                        update=EnterpriseServiceFields(
                            name=name,
                            description=_description(row),
                            data=cast("dict[str, Any]", data),
                        ),
                        enterprise_id=self.enterprise_id,
                    )
                )
            elif held.family == "object_group":
                _ = await self.client.update_object_group(
                    UpdateObjectGroup(
                        id_=object_id,
                        name=name,
                        description=_description(row),
                        data=cast("list[dict[str, Any]]", data),
                        enterprise_id=self.enterprise_id,
                    )
                )
            else:
                _ = await self.client.update_enterprise_network_segment(
                    UpdateEnterpriseNetworkSegment(
                        id_=object_id,
                        update=NetworkSegmentFields(
                            name=name,
                            description=_description(row),
                            type_=NetworkSegmentType(cast("str", row.get("type"))),
                            data=cast("dict[str, Any]", data),
                        ),
                        enterprise_id=self.enterprise_id,
                    )
                )
        except httpx2.TimeoutException:
            pass
        found = await self.object_row(kind, object_id)
        if found is None:
            raise LookupError(f"the {kind} object {object_id} was not read back")
        return found

    async def delete_object(self, kind: str, object_id: int) -> Json:
        family = OBJECT_KINDS[kind].family
        try:
            if family == "service":
                answer = await self.client.delete_enterprise_service(
                    DeleteEnterpriseService(
                        id_=object_id, enterprise_id=self.enterprise_id
                    )
                )
            elif family == "object_group":
                answer = await self.client.delete_object_group(
                    DeleteObjectGroup(id_=object_id, enterprise_id=self.enterprise_id)
                )
            else:
                answer = await self.client.delete_enterprise_network_segment(
                    DeleteEnterpriseNetworkSegment(
                        id_=object_id, enterprise_id=self.enterprise_id
                    )
                )
        except httpx2.TimeoutException:
            if not await self.object_absent(kind, object_id):
                raise
            return None
        operation = f"delete {kind} object {object_id}"
        if not _delete_confirmed(answer, operation) and not await self.object_absent(
            kind, object_id
        ):
            raise LookupError(f"could not confirm {operation}")
        return _dumped(answer)

    async def object_absent(self, kind: str, object_id: int) -> bool:
        # A service can still have this ID after its data subtype changes.
        rows = await read_object_category(self.client, self.enterprise, kind)
        ids = (row.get("id") if is_dict(row) else None for row in rows)
        return all(
            type(candidate) is int and candidate != object_id for candidate in ids
        )

    async def object_row(self, kind: str, object_id: int) -> Json:
        if OBJECT_KINDS[kind].family == "service":
            return cast(
                "Json",
                await self.client.get_enterprise_service(
                    GetEnterpriseService(
                        id_=object_id, enterprise_id=self.enterprise_id
                    )
                ),
            )
        return await self.listed(kind, "id", object_id)

    async def listed(self, kind: str, key: str, value: Json) -> Json:
        rows = await read_objects(self.client, self.enterprise, (kind,))
        return next(
            (
                row
                for row in rows[kind]
                if is_dict(row) and _same_key(key, row.get(key), value)
            ),
            None,
        )

    async def check_object(
        self, step: ObjectStep, row: dict[str, Json], stored: Json
    ) -> Checked | None:
        unit = self.objects.get(step.unit)
        if unit is None or not is_dict(stored):
            return None
        object_id = stored.get("id")
        if not isinstance(object_id, int):
            return None
        prior = self.rows.get(object_id)
        listing = Path(tuple(FieldStep(s) for s in step.kind.split(".")))
        edits = tuple(_on_one_row(e, len(listing.steps)) for e in unit.edits)
        if is_dict(prior):
            made: Json = {**prior, **row}
        else:
            made = _over_stored(stored, row)
            edits = tuple(
                Add(e.path, _over_stored(stored, e.item), e.after)
                if isinstance(e, Add) and e.path == listing
                else e
                for e in edits
            )
        self.rows[object_id] = stored
        sent = stored_objects({step.kind: [made]})
        now = stored_objects({step.kind: [stored]})
        if self.secrets is not None:
            now = await confirmed_held(OBJECTS, now, sent, Scope(), self.secrets)
        return check(OBJECTS, edits, sent, now, Scope())

    async def delete_profile(self, request: DeleteConfiguration) -> Json:
        answer = await self.client.delete_enterprise_profile(request)
        operation = f"delete profile {request.id_}"
        if not _delete_confirmed(answer, operation):
            rows = await self.client.get_enterprise_configurations(
                GetEnterpriseConfigurations(enterprise_id=request.enterprise_id)
            )
            if any(
                not isinstance(row.id_, int) or row.id_ == request.id_ for row in rows
            ):
                raise LookupError(f"could not confirm {operation}")
        return _dumped(answer)

    async def delete_edge(self, request: DeleteEdge) -> None:
        await self.client.delete_edge(request)
        # The direct operation has no return value with which to confirm deletion.
        rows = await self.client.get_enterprise_edge_list(
            GetEnterpriseEdgeList(
                enterprise_id=request.enterprise_id, edge_ids=[request.id_]
            )
        )
        if any(not isinstance(row.id_, int) or row.id_ == request.id_ for row in rows):
            raise LookupError(f"could not confirm deletion of edge {request.id_}")

    async def create(self, step: CreateStep) -> Sent:
        params = self.filled(step.params)
        found = _unsent(params)
        if found:
            raise UnsentValues(found)
        held = cast("dict[str, Json]", params)
        if step.op == "delete":
            deletion = self.with_enterprise(held)
            if step.kind == "profile":
                answer = await self.delete_profile(
                    DeleteConfiguration.model_validate(deletion)
                )
                return Sent(step, answer, None)
            await self.delete_edge(DeleteEdge.model_validate(deletion))
            return Sent(step, None, None)
        if step.kind == "profile":
            profile = CreateProfile.model_validate(self.with_enterprise(held))
            made = await self.client.create_enterprise_profile(profile)
            read = await self.client.get_configuration(
                GetConfiguration(id_=made.id_, enterprise_id=self.enterprise_id)
            )
            return Sent(step, _dumped(read), None)
        edge = CreateEdge.model_validate(held)
        edge.enterprise_id = self.enterprise_id
        provisioned = await self.client.create_edge(edge)
        read_edge = await self.client.get_edge(
            GetEdge(id_=provisioned.id_, enterprise_id=self.enterprise_id)
        )
        answer = _dumped(read_edge)
        if is_dict(answer):
            answer = {**answer, "activationKey": provisioned.activation_key}
        return Sent(step, answer, None)


async def _send_rounds(
    sender: _Sender, rounds: Sequence[Sequence[SaveStep]]
) -> tuple[
    tuple[Sent, ...],
    tuple[SaveStep, BaseException] | None,
    tuple[SaveStep, ...],
    tuple[str, ...],
]:
    steps = [step for each in rounds for step in each]
    round_of = [n for n, each in enumerate(rounds) for _ in each]
    failed: tuple[SaveStep, BaseException] | None = None
    not_sent: list[SaveStep] = []
    stale: list[str] = []
    held_back: set[str] = set()
    waiting: set[str] = set()
    unsent_rounds: set[int] = set()
    ref_loss_round: int | None = None
    for number, step in enumerate(steps):
        unit = sender.unit_of(step)
        if unit is not None and unit in held_back and unit not in stale:
            stale.append(unit)
        if (
            failed is not None
            or unit in held_back
            or unit in waiting
            or (ref_loss_round is not None and ref_loss_round < round_of[number])
            or (
                not isinstance(step, ModuleStep)
                and any(r < round_of[number] for r in unsent_rounds)
            )
        ):
            not_sent.append(step)
            unsent_rounds.add(round_of[number])
            continue
        try:
            done = await sender.send(number, step)
        except _NotSendable:
            not_sent.append(step)
            unsent_rounds.add(round_of[number])
            if unit is not None:
                waiting.add(unit)
            continue
        except Exception as error:  # noqa: BLE001 (any failure stops the save, and is reported)
            failed = (step, error)
            continue
        if isinstance(step, ModuleStep) and step.ha_disable:
            done = await sender.checked_ha_stage(done, number, steps[number + 1 :])
        sender.sent[number] = done
        checked = done.checked
        if checked is not None and checked.reference_losses:
            # Later rounds may rely on this reference change being stored.
            ref_loss_round = round_of[number]
        if unit is not None and (
            done.verification
            or (checked is not None and (not checked.ok or checked.server))
        ):
            held_back.add(unit)
            unsent_rounds.add(round_of[number])
    return (
        tuple(sender.sent[n] for n in sorted(sender.sent)),
        failed,
        tuple(not_sent),
        tuple(stale),
    )


def _module_summary(
    module: str, stored: Json, data: Json, scope: Scope
) -> tuple[tuple[Edit, ...], tuple[str, ...]]:
    """The edits from *stored* to *data* with secrets masked, and the keys written."""
    root = _root(module)
    edits = diff(root, masked(root, stored, scope), masked(root, data, scope), scope)
    return edits, reference_keys(data)


def _row_summary(kind: str, row: Json) -> tuple[Json, tuple[str, ...]]:
    """*row* with its secrets masked, and the keys of the secrets it writes."""
    return masked(row_schema(kind), row, Scope()), reference_keys(row)


def _writable_object_fields(kind: str, row: dict[str, Json]) -> dict[str, Json]:
    """Project the fields copied by the object updater, masking secret data."""
    shown = masked(row_schema(kind), row, Scope())
    fields = {
        "name": row.get("name"),
        "data": shown.get("data") if is_dict(shown) else None,
    }
    description = _description(row)
    if description is not MISSING:
        fields["description"] = description
    if OBJECT_KINDS[kind].family == "segment":
        fields["type"] = row.get("type")
    return fields


def _made_tokens(
    written: Iterable[tuple[str, ModuleStep, Json, Scope]],
) -> dict[str, str]:
    tokens: dict[str, str] = {}
    for at, step, stored, scope in written:
        root = _root(step.module)
        tokens.update(new_id_tokens(root, at, stored, step.data, scope))
    return tokens


def plan_summary(
    planned: ConfigurationPlan, layer: Literal["edge", "profile"]
) -> list[tuple[str, object]]:
    """Each step as it is reviewed and compared, new item IDs shown as tokens."""
    data = {name: unit.raw for name, unit in planned.units.items()}
    tokens = _made_tokens(
        (step.module, step, data.get(step.module, {}), Scope(layer, step.module))
        for step in _steps(planned)
        if isinstance(step, ModuleStep)
    )
    found: list[tuple[str, object]] = []
    for step in _steps(planned):
        if isinstance(step, CallStep):
            found.append((ROLE_UNIT, (step.method, step.params, step.key, step.enable)))
            continue
        scope = Scope(layer, step.module)
        now = tokened(step.data, tokens)
        edits = _module_summary(step.module, data.get(step.module, {}), now, scope)
        data[step.module] = now
        refs = tokened(step.refs, tokens)
        found.append((step.module, (step.insert, edits, refs)))
    return found


def _differences(
    fresh: ConfigurationPlan, held: ConfigurationPlan, layer: Literal["edge", "profile"]
) -> tuple[Finding, ...]:
    now, then = plan_summary(fresh, layer), plan_summary(held, layer)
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
    if planned.target != target and (planned.target is not None or expect is not None):
        raise PlanChanged((_changed("destination"),), None)
    if expect is not None and (
        expect.target != target or expect.configuration_id != planned.configuration_id
    ):
        raise PlanChanged((_changed("destination"),), None)

    layer = _layer(target)
    changed = await changed_since(client, target, planned)
    chosen = planned
    if changed is None or changed:
        if replan is None:
            units = sorted(_written(planned) if changed is None else changed)
            raise PlanChanged(tuple(_changed(unit) for unit in units), None)
        chosen = await replan()
        if chosen.configuration_id != planned.configuration_id or (
            chosen.target != target
            and (planned.target is not None or chosen.target is not None)
        ):
            raise PlanChanged((_changed("destination"),), None)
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
    secrets: SecretRun | None = None,
) -> SaveResult:
    """Send the plan's rounds in order, check each write, stop at a failed step."""
    layer = _layer(target)
    if refusals(planned.plan.findings):
        counts = _counts(secrets if secrets is not None else planned.secrets)
        return SaveResult(
            (), None, (), (), planned.plan.findings, layer, secrets=counts
        )
    chosen = await _guarded(
        client,
        target,
        planned,
        expect=expect,
        changed_since=changed_since,
        replan=replan,
    )
    run = secrets if secrets is not None else chosen.secrets
    if refusals(chosen.plan.findings):
        return SaveResult(
            (), None, (), (), chosen.plan.findings, layer, secrets=_counts(run)
        )
    part = _Part(target, chosen.configuration_id, chosen.units)
    sender = _Sender(
        client, {part.configuration_id: part}, part.configuration_id, secrets=run
    )
    sent, failed, not_sent, stale = await _send_rounds(sender, chosen.plan.rounds)
    findings = (
        *chosen.plan.findings,
        *(finding for step in sent for finding in step.verification),
        *sender.unsent_findings,
    )
    return SaveResult(
        sent, failed, not_sent, stale, findings, layer, secrets=sender.secret_counts()
    )


def _counts(run: SecretRun | None) -> SecretCounts:
    return NO_SECRETS if run is None else run.counts


def _save_parts(planned: SavePlan) -> dict[int, _Part]:
    found: dict[int, _Part] = {}
    for target, part in zip(planned.targets, planned.parts, strict=True):
        found[part.configuration_id] = _Part(target, part.configuration_id, part.units)
    return found


def _save_steps(planned: SavePlan) -> tuple[SaveStep, ...]:
    return tuple(step for each in planned.plan.rounds for step in each)


def _configuration_of(step: ModuleStep, first: int) -> int:
    held = step.configuration_id
    return held if isinstance(held, int) else first


def _unit_name(step: ModuleStep) -> str:
    held = step.configuration_id
    return step.module if held is None else f"configurations[{held}].{step.module}"


def _deletion_candidate(records: Json, step: CreateStep) -> Json:
    candidate_id = step.params.get("id") if is_dict(step.params) else None
    rows = records.get(COLLECTIONS[step.kind]) if is_dict(records) else None
    if not isinstance(candidate_id, int) or not is_list(rows):
        return None
    candidates = [row for row in rows if is_dict(row) and row.get("id") == candidate_id]
    return candidates[0] if len(candidates) == 1 else None


def _stored_create_records(planned: SavePlan) -> Json:
    return planned.creates.stored if planned.creates is not None else None


def _part_scope(
    parts: Mapping[int, _Part], step: ModuleStep, first: int
) -> tuple[int, Scope]:
    config = _configuration_of(step, first)
    part = parts.get(config)
    return config, Scope("profile" if part is None else part.layer, step.module)


def save_plan_summary(planned: SavePlan) -> list[tuple[str, object]]:
    """Each step as it is reviewed and compared, new item IDs shown as tokens."""
    parts = _save_parts(planned)
    first = next(iter(parts), 0)
    data = {
        (config, name): unit.raw
        for config, part in parts.items()
        for name, unit in part.units.items()
    }
    written = [s for s in _save_steps(planned) if isinstance(s, ModuleStep)]
    scoped = [(step, *_part_scope(parts, step, first)) for step in written]
    tokens = _made_tokens(
        (_unit_name(step), step, data.get((config, step.module), {}), scope)
        for step, config, scope in scoped
    )
    found: list[tuple[str, object]] = []
    for step in _save_steps(planned):
        match step:
            case CallStep():
                about = (step.method, step.params, step.key, step.enable)
                found.append((ROLE_UNIT, about))
            case ObjectStep():
                row = _row_summary(step.kind, step.row)
                found.append((step.unit, (step.op, step.id, row)))
            case CreateStep():
                candidate = (
                    (
                        planned.enterprise_id,
                        _deletion_candidate(_stored_create_records(planned), step),
                    )
                    if step.op == "delete"
                    else None
                )
                found.append((step.unit, (step.op, step.params, candidate)))
            case ModuleStep():
                config, scope = _part_scope(parts, step, first)
                key = (config, step.module)
                now = tokened(step.data, tokens)
                edits = _module_summary(step.module, data.get(key, {}), now, scope)
                data[key] = now
                refs = tokened(step.refs, tokens)
                found.append((_unit_name(step), (step.insert, edits, refs)))
    return found


def _save_differences(fresh: SavePlan, held: SavePlan) -> tuple[Finding, ...]:
    now, then = save_plan_summary(fresh), save_plan_summary(held)
    units = dict.fromkeys(unit for unit, _ in (*then, *now))
    return tuple(
        _changed(unit)
        for unit in units
        if [s for u, s in now if u == unit] != [s for u, s in then if u == unit]
    )


def _object_steps(planned: SavePlan) -> list[ObjectStep]:
    return [s for s in _save_steps(planned) if isinstance(s, ObjectStep)]


async def _objects_changed(client: VcoClientProtocol, planned: SavePlan) -> list[str]:
    steps = _object_steps(planned)
    if not steps:
        return []
    kinds = {step.kind for step in steps}
    now = await read_objects(client, planned.enterprise_id, kinds)
    then = stored_rows(planned.objects) or {}
    changed: list[str] = []
    for step in steps:
        rows_now = [r for r in now.get(step.kind, ()) if is_dict(r)]
        rows_then = [r for r in then.get(step.kind, []) if is_dict(r)]
        if isinstance(step.id, int):
            held = next((r for r in rows_then if r.get("id") == step.id), None)
            found = next((r for r in rows_now if r.get("id") == step.id), None)
            if (
                held is None
                or found is None
                or found.get("version") != held.get("version")
                or not same_json(
                    _writable_object_fields(step.kind, found),
                    _writable_object_fields(step.kind, held),
                )
            ):
                changed.append(step.unit)
        elif step.op == "insert" and is_dict(step.row):
            known = [r.get("id") for r in rows_then]
            name = step.row.get("name")
            if any(
                _same_key("name", r.get("name"), name) and r.get("id") not in known
                for r in rows_now
            ):
                changed.append(step.unit)
    return changed


async def _deletion_candidates_changed(
    client: VcoClientProtocol, planned: SavePlan
) -> list[str]:
    steps = [
        step
        for step in _save_steps(planned)
        if isinstance(step, CreateStep) and step.op == "delete"
    ]
    if not steps:
        return []
    now = await read_create_records(
        client, planned.enterprise_id, {step.kind for step in steps}
    )
    then = _stored_create_records(planned)
    changed: list[str] = []
    for step in steps:
        held = _deletion_candidate(then, step)
        if held is None or not same_json(_deletion_candidate(now, step), held):
            changed.append(step.unit)
    return changed


async def _save_guarded(
    client: VcoClientProtocol,
    planned: SavePlan,
    *,
    expect: SavePlan | None,
    changed_since: ChangedSince,
    replan: Callable[[], Awaitable[SavePlan]] | None,
) -> SavePlan:
    parts = _save_parts(planned)
    first = next(iter(parts), 0)
    steps = _save_steps(planned)
    changed: list[str] = []
    for config, part in parts.items():
        mine = tuple(
            s
            for s in steps
            if isinstance(s, ModuleStep) and _configuration_of(s, first) == config
        )
        plan = ConfigurationPlan(
            Plan((mine,), ()), part.units, config, target=part.target
        )
        found = await changed_since(client, part.target, plan)
        written = _written(plan) if found is None else found & _written(plan)
        changed.extend(
            _unit_name(next(s for s in mine if s.module == module))
            for module in sorted(written)
        )
    changed.extend(await _objects_changed(client, planned))
    changed.extend(await _deletion_candidates_changed(client, planned))
    chosen = planned
    if changed:
        if replan is None:
            raise PlanChanged(tuple(_changed(unit) for unit in changed), None)
        chosen = await replan()
    if chosen is not planned or expect is not None:
        found_differences = _save_differences(chosen, expect or planned)
        if found_differences:
            raise PlanChanged(found_differences, chosen)
    if changed:
        stale = await _objects_changed(client, chosen)
        stale.extend(await _deletion_candidates_changed(client, chosen))
        if stale:
            raise PlanChanged(tuple(_changed(unit) for unit in stale), None)
    return chosen


def _released(planned: SavePlan) -> tuple[frozenset[int], frozenset[int]]:
    first = next(iter(_save_parts(planned)), 0)
    configurations = {
        _configuration_of(s, first)
        for s in _save_steps(planned)
        if isinstance(s, ModuleStep)
    }
    edges: set[int] = set()
    for step in _save_steps(planned):
        if (
            isinstance(step, CreateStep)
            and step.op == "delete"
            and is_dict(step.params)
        ):
            held = step.params.get("id")
            if isinstance(held, int):
                (configurations if step.kind == "profile" else edges).add(held)
    return frozenset(configurations), frozenset(edges)


def _holds_segment(part: _Part, number: int | None) -> bool:
    for unit in part.units.values():
        entries = unit.raw.get("segments") if is_dict(unit.raw) else None
        for entry in entries if is_list(entries) else []:
            if number is not None and entry_segment(entry) == number:
                return True
    return False


def _released_user(user: Json, configurations: frozenset[int]) -> bool:
    if not is_dict(user):
        return False
    held = user.get("edgeSpecificId") if "edgeSpecificId" in user else user.get("id")
    return held in configurations


async def _edge_configurations(
    client: VcoClientProtocol, planned: SavePlan, edges: frozenset[int]
) -> frozenset[int]:
    known = {
        target.edge_id: part.configuration_id
        for target, part in zip(planned.targets, planned.parts, strict=True)
        if target.edge_id is not None
    }
    found: set[int] = set()
    for edge in sorted(edges):
        if edge in known:
            found.add(known[edge])
            continue
        held = planned.enterprise_id
        stack = await client.get_edge_configuration_stack(
            GetEdgeConfigurationStack(
                edge_id=edge, enterprise_id=MISSING if held is None else held
            )
        )
        if stack and isinstance(stack[0].id_, int):
            found.add(stack[0].id_)
    return frozenset(found)


async def _in_use(client: VcoClientProtocol, planned: SavePlan) -> tuple[Finding, ...]:
    configurations, edges = _released(planned)
    parts = _save_parts(planned)
    stored = stored_rows(planned.objects) or {}
    found: list[Finding] = []
    own: frozenset[int] | None = None
    for step in _object_steps(planned):
        if step.op != "delete" or not isinstance(step.id, int):
            continue
        if not OBJECT_KINDS[step.kind].usage:
            continue
        users = await object_usage(client, planned.enterprise_id, step.kind, step.id)
        if OBJECT_KINDS[step.kind].family == "segment":
            row = next(
                (
                    r
                    for r in stored.get(step.kind, [])
                    if is_dict(r) and r.get("id") == step.id
                ),
                None,
            )
            number = segment_of(row.get("data") if is_dict(row) else None)
            number = number if isinstance(number, int) else None
            freed = sum(
                1
                for config, part in parts.items()
                if config in configurations
                and part.layer == "profile"
                and _holds_segment(part, number)
            )
            left = [
                u
                for u in users
                if not (
                    is_dict(u)
                    and isinstance(count := u.get("profileCount"), int)
                    and count <= freed
                )
            ]
        else:
            left = [u for u in users if not _released_user(u, configurations)]
            if left and edges and own is None:
                own = await _edge_configurations(client, planned, edges)
            if left and own:
                left = [u for u in left if not _released_user(u, own)]
        if left:
            about: dict[str, Json] = {"users": list(left)}
            unit = Path((FieldStep(step.unit),))
            found.append(Finding(unit, Path(()), "object_in_use", "refusal", about))
    return tuple(found)


def _deleted_edges(planned: SavePlan) -> dict[str, str]:
    stored = _stored_create_records(planned)
    rows = stored.get("edges") if is_dict(stored) else None
    logical = {
        row.get("id"): row.get("logicalId")
        for row in (rows if is_list(rows) else [])
        if is_dict(row)
    }
    found: dict[str, str] = {}
    for step in _save_steps(planned):
        if (
            isinstance(step, CreateStep)
            and step.kind == "edge"
            and step.op == "delete"
            and is_dict(step.params)
            and isinstance(held := logical.get(step.params.get("id")), str)
        ):
            found[step.unit] = held.lower()
    return found


async def _edges_in_use(
    client: VcoClientProtocol, planned: SavePlan
) -> tuple[Finding, ...]:
    deleted = _deleted_edges(planned)
    if not deleted:
        return ()
    users = await edge_hub_users(client, planned.enterprise_id, deleted.values())
    configurations, edges = _released(planned)
    found: list[Finding] = []
    own: frozenset[int] | None = None
    for unit, logical_id in deleted.items():
        left = [
            u
            for u in users.get(logical_id, ())
            if not _released_user(u, configurations)
        ]
        if left and own is None:
            own = await _edge_configurations(client, planned, edges)
        if left and own:
            left = [u for u in left if not _released_user(u, own)]
        if left:
            about: dict[str, Json] = {"users": list(left)}
            path = Path((FieldStep(unit),))
            found.append(Finding(path, Path(()), "edge_used_as_hub", "refusal", about))
    return tuple(found)


async def send_save(
    client: VcoClientProtocol,
    planned: SavePlan,
    *,
    expect: SavePlan | None = None,
    changed_since: ChangedSince = versions_changed,
    replan: Callable[[], Awaitable[SavePlan]] | None = None,
) -> SaveResult:
    """Send a save's rounds in order, check each write, stop at a failed step."""
    layer = planned.parts[0].kind if planned.parts else "profile"
    if refusals(planned.plan.findings):
        counts = _counts(planned.secrets)
        return SaveResult(
            (), None, (), (), planned.plan.findings, layer, secrets=counts
        )
    chosen = await _save_guarded(
        client, planned, expect=expect, changed_since=changed_since, replan=replan
    )
    run = chosen.secrets
    findings = (
        *chosen.plan.findings,
        *await _in_use(client, chosen),
        *await _edges_in_use(client, chosen),
    )
    if refusals(findings):
        return SaveResult((), None, (), (), findings, layer, secrets=_counts(run))
    parts = _save_parts(chosen)
    sender = _Sender(
        client,
        parts,
        next(iter(parts), 0),
        qualified=True,
        enterprise=chosen.enterprise_id,
        objects=break_name_cycles(chosen.objects).units,
        rows={
            cast("int", row.get("id")): row
            for held in (stored_rows(chosen.objects) or {}).values()
            for row in held
            if is_dict(row) and isinstance(row.get("id"), int)
        },
        secrets=run,
    )
    sent, failed, not_sent, stale = await _send_rounds(sender, chosen.plan.rounds)
    layers: dict[int, Literal["edge", "profile"]] = {
        config: part.layer for config, part in parts.items()
    }
    return SaveResult(
        sent,
        failed,
        not_sent,
        stale,
        (
            *findings,
            *(finding for step in sent for finding in step.verification),
            *sender.unsent_findings,
        ),
        layer,
        qualified=True,
        layers=layers,
        secrets=sender.secret_counts(),
    )
