"""Compare verified effects on independent test transports and disposable state."""

import shutil
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from compiler_execution import Port, approve
from compiler_publication import CAPS, WINDOW, Scenario
from compiler_readings import TENANT, RecordedReader, consistent_reader
from execute_helpers import converged, others, run, writes
from fake_vco import FakeVco, snapshot_of
from fake_vco_groups import INSERT_GROUP
from lab_vco import ENTERPRISE
from pydantic import TypeAdapter
from pyvelo.config.bindings.helpers import as_object, rows_at
from pyvelo.config.compiler.actions import Bind, Blocked, Limits
from pyvelo.config.compiler.baseline import Baseline
from pyvelo.config.compiler.claims import ExactMembers
from pyvelo.config.compiler.compose import Intent, compose
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import GroupWitness, association_ids, same_entries
from pyvelo.config.compiler.execute import execute, fresh
from pyvelo.config.compiler.keys import External, Field, Subject
from pyvelo.config.compiler.ledger import Ledger, open_ledger
from pyvelo.config.compiler.observe import observe
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.recover import resume
from pyvelo.config.compiler.registry import parse_part
from pyvelo.config.compiler.review import (
    EvidenceSet,
    PublicationPolicy,
    Review,
    plan_review,
)
from pyvelo.config.compiler.source import Manifest
from pyvelo.config.flatten import FieldPath, Flat
from pyvelo.config.load import Documents
from pyvelo.config.markers import references
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.common import Name
from pyvelo.config.operations.create import CreateAddressGroup
from pyvelo.config.read import observed_flats, read_snapshot
from pyvelo.config.run_report import RunReport
from pyvelo.config.state_folder import FolderStore
from pyvelo.config.state_rename import JOURNAL
from pyvelo.config.steps import Call, Write
from pyvelo.core.identity import AddressGroupId, AddressGroupIdentity
from pyvelo.core.json import Json, copy_json, dig, same_json
from pyvelo.wire.fills import completed, fill_for
from wire_approx import comparable

type _Status = Literal[
    "equivalent",
    "unsupported",
    "missing_evidence",
    "unexplained",
    "expected",
    "unsafe_source",
    "unresolved_rename",
]
type _Reason = Literal["group_before_firewall"]
type _Difference = Literal[
    "target_values",
    "rule_family",
    "preservation",
    "dependencies",
    "holds",
    "verification",
    "completion",
    "ownership",
    "omission_releases",
    "uncertain_create",
]


@dataclass(frozen=True, slots=True, repr=False)
class Revision:
    documents: Documents
    manifest: Manifest

    intent: Intent = field(init=False)

    def __post_init__(self) -> None:
        parts = tuple(parse_part(d) for d in self.manifest.documents)
        object.__setattr__(self, "intent", compose(parts, self.manifest))


@dataclass(frozen=True, slots=True, repr=False)
class ComparisonCase:
    initial: Revision
    followup: Revision | None = None
    existing: bool = False
    lose_create: bool = False


@dataclass(frozen=True, slots=True)
class Effects:
    sends: tuple[str, ...]
    completed: int
    verified: int
    preserved: bool
    dependencies: tuple[_Reason, ...]
    held: bool
    residue: bool
    ownership_matches: bool = True
    releases: int = 0
    uncertain_create: bool = False
    fills: int = 0


@dataclass(frozen=True, slots=True)
class Differences:
    status: _Status
    legacy: Effects | None = None
    compiler: Effects | None = None
    expected: tuple[_Difference, ...] = ()
    unexplained: tuple[_Difference, ...] = ()


def _unreadable(error: OSError) -> None:
    raise error


def _preflight(root: Path) -> _Status | None:
    if not root.is_dir() or any(p.is_symlink() for p in (root, *root.parents)):
        return "unsafe_source"
    for directory, _, files in root.walk(on_error=_unreadable):
        for name in files:
            path = directory / name
            if path.is_symlink() or not path.is_file():
                return "unsafe_source"
            if name == JOURNAL:
                return "unresolved_rename"
    return None


def _legacy_dependencies(report: RunReport, docs: Documents) -> tuple[_Reason, ...]:
    created: set[ResourceKey] = set()
    if report.schedule:
        for step in report.schedule.steps:
            if isinstance(step, Call) and isinstance(
                step.operation, CreateAddressGroup
            ):
                created.add(step.resource)
            if isinstance(step, Write) and step.source == "firewall":
                resource = docs.get(step.resource)
                if resource and created.intersection(references(resource)):
                    return ("group_before_firewall",)
    return ()


def _dependencies(plan: Review) -> tuple[_Reason, ...]:
    for node in plan.dag.nodes.values():
        if node.candidate.operation.variant == "publish_firewall" and any(
            isinstance(req, Bind) and req in plan.dag.nodes[dep].candidate.produces
            for dep in node.deps
            for req in node.candidate.requires
        ):
            return ("group_before_firewall",)
    return ()


def _scope(docs: Documents, previous: Documents) -> Documents:
    return replace(
        docs, address_groups={**previous.address_groups, **docs.address_groups}
    )


def _survives(before: dict[str, Json], after: dict[str, Json], *, fills: bool) -> bool:
    """Compare existing rows within one replay, allowing firewall insertions."""
    if before.get("name") != "firewall":
        return same_json(comparable(before), comparable(after))
    old = as_object(before.get("data"))
    new = copy_json(as_object(after.get("data")))
    for initial, final in zip(
        rows_at(old, "segments"), rows_at(new, "segments"), strict=False
    ):
        if "outbound" in initial:
            names = [row.get("name") for row in rows_at(initial, "outbound")]
            final["outbound"] = [
                row for row in rows_at(final, "outbound") if row.get("name") in names
            ]
    if fills and not same_json(old, new) and (fill := fill_for(CAPS.release)):
        old = completed("firewall", old, fill)
    return same_json(old, new) and association_ids(
        as_object(before.get("refs")), churn=True
    ) <= association_ids(as_object(after.get("refs")), churn=True)


def _group_preserved(fake: FakeVco, before: GroupWitness) -> bool:
    row = fake.store.objects.get(before.key.value)
    if row is None:
        return False
    after = GroupWitness.capture(before.key, row)
    if (
        before.protected != after.protected
        or before.entries is None
        or after.entries is None
    ):
        return False
    retained = {e.key for e in before.entries} & {e.key for e in after.entries}
    return same_entries(
        tuple(e for e in before.entries if e.key in retained),
        tuple(e for e in after.entries if e.key in retained),
        network="network" in CAPS.transforms,
    )


def _preservation(
    fake: FakeVco, scope: Documents, *, managed: Documents
) -> Callable[[int], bool]:
    outside = others(fake, scope)
    groups = tuple(
        GroupWitness.capture(AddressGroupId(number), row)
        for number, row in fake.store.objects.items()
        if row.get("type") == "address_group"
        and row.get("name") in managed.address_groups
    )
    modules = {number: copy_json(row) for number, row in fake.store.rows.items()}

    def preserved(fills: int) -> bool:
        return (
            outside == others(fake, scope)
            and all(_group_preserved(fake, group) for group in groups)
            and all(
                _survives(row, fake.store.rows.get(number, {}), fills=bool(fills))
                for number, row in modules.items()
            )
        )

    return preserved


async def _legacy(
    fake: FakeVco,
    docs: Documents,
    state: Path,
    *,
    recover: bool,
    previous: Documents | None = None,
) -> Effects:
    scope = docs if previous is None else _scope(docs, previous)
    preserved = _preservation(fake, scope, managed=docs)
    since = len(fake.calls)
    report = await run(fake, docs, state)
    if recover and not report.ok:
        report = await run(fake, docs, state)
    count = report.executed.done if report.executed else 0
    steps = report.schedule.steps[:count] if report.schedule else ()
    unread = sum(
        isinstance(step, Call) and step.operation.verified_by == "unread"
        for step in steps
    )
    fills = sum(isinstance(step, Write) and step.completes != () for step in steps)
    stable = report.ok and await converged(fake, docs, state)
    stored = FolderStore(state, docs.target.name).load()
    return Effects(
        tuple(writes(fake, since)),
        count,
        count - unread,
        preserved(fills),
        _legacy_dependencies(report, docs),
        not report.ok or bool(report.schedule and report.schedule.held),
        not stable or bool(stored.pending or stored.building),
        fills=fills,
    )


async def _port(
    reader: RecordedReader, ledger: Ledger, intent: Intent
) -> Port | Blocked:
    reading = await observe(reader, inventory_needs(TENANT))
    view = reading.identities
    if not view or not reading.coverage_complete:
        return Blocked("need_observation", (), issues=reading.issues)
    edges: frozenset[Subject] = frozenset(
        External(TENANT, e) for e in view.edges.identities()
    )
    graph = decode(replace(reading, group_limits=tuple((e, 3) for e in edges)), view)
    evidence = EvidenceSet.capture(
        graph,
        CAPS,
        Limits(),
        permissions="writer",
        policy=PublicationPolicy("restricted", WINDOW),
    )
    base = ledger.snapshot(TENANT)
    plan = plan_review(intent, base, graph, evidence)
    if isinstance(plan, Blocked):
        return plan
    return Port(ledger, Scenario(reader, base, plan.dag, plan, edges))


def _ownership_matches(base: Baseline, docs: Documents) -> bool:
    """A managed legacy group covers both collections, including empty ones."""
    remaining = set(docs.address_groups)
    for pin in base.bindings:
        identity = pin.external.resolver_identity
        if not isinstance(identity, AddressGroupIdentity):
            continue
        owned = [p for p in base.previous if p.slot.owner == pin.entity]
        if identity.name not in remaining:
            if owned:
                return False
            continue
        remaining.remove(identity.name)
        if {p.slot.path for p in owned if isinstance(p.predicate, ExactMembers)} != {
            (Field("addresses"),),
            (Field("domains"),),
        }:
            return False
    return not remaining


@dataclass(slots=True)
class _Replay:
    port: Port
    ledger: Ledger

    async def plan(self, intent: Intent) -> Review | Blocked:
        _, graph = await fresh(self.port, TENANT, verification=True)
        return plan_review(
            intent, self.ledger.snapshot(TENANT), graph, self.port.contract(graph)
        )

    async def apply(self, plan: Review, docs: Documents) -> Effects:
        fake = self.port.fake
        preserved = _preservation(fake, docs, managed=docs)
        since = len(fake.calls)
        previous = self.ledger.snapshot(TENANT).previous
        receipt = await execute(plan, approve(plan), self.ledger, self.port)
        repeat = (
            await self.plan(plan.intent)
            if receipt.stored
            else await resume(receipt.run, self.ledger, self.port, plan.intent)
        )
        unsettled = (
            isinstance(repeat, Blocked)
            or bool(repeat.dag.nodes)
            or bool(repeat.changes.ledger_edits.owners)
            or bool(receipt.obligations)
            or bool(self.ledger.pending(TENANT))
        )
        committed = self.ledger.snapshot(TENANT)
        retained = {p.slot for p in committed.previous}
        return Effects(
            tuple(writes(fake, since)),
            len(receipt.recorded),
            len(receipt.recorded),
            preserved(0),
            _dependencies(plan),
            not receipt.stored or isinstance(repeat, Blocked),
            unsettled,
            _ownership_matches(committed, docs),
            sum(p.slot not in retained for p in previous),
            isinstance(repeat, Blocked)
            and any(i.code == "uncertain_create" for i in repeat.issues),
        )


@dataclass(frozen=True, slots=True, repr=False)
class _Observed:
    values: dict[ResourceKey, Flat]
    held: frozenset[tuple[ResourceKey, FieldPath]]
    families: dict[str, tuple[bool, ...]]


async def _values(fake: FakeVco, docs: Documents) -> _Observed:
    snapshot = await snapshot_of(fake, docs)
    seen = read_snapshot(snapshot)
    return _Observed(
        observed_flats(seen),
        frozenset((key, path) for key, obs in seen.items() for path in obs.held),
        {
            name: tuple(
                dig(rule, "match", "ipVersion") == "IPv4"
                for segment in rows_at(module, "data", "segments")
                for rule in rows_at(segment, "outbound")
            )
            for name, profile in snapshot.profiles.items()
            if (module := profile.modules.get("firewall")) is not None
        },
    )


def _effects(
    legacy: Effects, compiler: Effects, left: _Observed, right: _Observed
) -> list[_Difference]:
    unexplained: list[_Difference] = []
    if left.families != right.families:
        unexplained.append("rule_family")
    if left.values != right.values:
        unexplained.append("target_values")
    if not legacy.preserved or not compiler.preserved:
        unexplained.append("preservation")
    if legacy.fills != compiler.fills:
        unexplained.append("completion")
    if legacy.dependencies != compiler.dependencies:
        unexplained.append("dependencies")
    return unexplained


async def _compare(
    case: ComparisonCase,
    legacy: Effects,
    compiler: Effects,
    old: FakeVco,
    new: FakeVco,
) -> Differences:
    expected: list[_Difference] = []
    docs = (case.followup or case.initial).documents
    original = case.initial.documents
    observed = _scope(docs, original)
    left = await _values(old, observed)
    right = await _values(new, observed)
    omitted = {key for key, _ in original.resources() if docs.get(key) is None}
    if (
        omitted
        and compiler.ownership_matches
        and compiler.releases
        and not compiler.residue
        and not compiler.sends
        and set(right.values) - set(left.values) == omitted
    ):
        expected.append("omission_releases")
        right = replace(
            right, values={k: v for k, v in right.values.items() if k not in omitted}
        )
    unexplained = _effects(legacy, compiler, left, right)
    if (
        case.lose_create
        and not legacy.held
        and compiler.held
        and compiler.residue
        and compiler.uncertain_create
        and not legacy.residue
        and legacy.sends == (INSERT_GROUP,)
        and compiler.sends == (INSERT_GROUP,)
    ):
        expected.append("uncertain_create")
    else:
        if not compiler.ownership_matches:
            unexplained.append("ownership")
        if legacy.held != compiler.held or left.held != right.held:
            unexplained.append("holds")
        if (
            legacy.residue
            or compiler.residue
            or any(run.verified != run.completed for run in (legacy, compiler))
        ):
            unexplained.append("verification")
    status: _Status = (
        "unexplained" if unexplained else "expected" if expected else "equivalent"
    )
    return Differences(status, legacy, compiler, tuple(expected), tuple(unexplained))


async def _replay(case: ComparisonCase, state: Path, ledger: Ledger) -> Differences:
    old = consistent_reader().fake if case.existing else FakeVco(release=CAPS.release)
    docs = case.initial.documents
    if case.lose_create:
        old.lose_next(INSERT_GROUP)
    legacy = await _legacy(old, docs, state, recover=case.lose_create)
    if docs.service_groups or (not case.existing and (docs.profiles or docs.edges)):
        return Differences("unsupported", legacy)
    reader = consistent_reader() if case.existing else RecordedReader(stage=None)
    reader.capabilities = CAPS
    port = await _port(reader, ledger, case.initial.intent)
    if isinstance(port, Blocked):
        return Differences(
            "unsupported"
            if port.reason == "unsupported_transition"
            else "missing_evidence",
            legacy,
        )
    if case.lose_create:
        port.fake.lose_next(INSERT_GROUP)
    replay = _Replay(port, ledger)
    compiler = await replay.apply(port.case.plan, docs)
    result = await _compare(
        case if not case.followup else replace(case, followup=None),
        legacy,
        compiler,
        old,
        port.fake,
    )
    if not case.followup or result.status != "equivalent":
        return result
    docs = case.followup.documents
    legacy = await _legacy(
        old, docs, state, recover=False, previous=case.initial.documents
    )
    plan = await replay.plan(case.followup.intent)
    if isinstance(plan, Blocked):
        return Differences(
            "unsupported"
            if plan.reason == "unsupported_transition"
            else "missing_evidence",
            legacy,
        )
    compiler = await replay.apply(plan, docs)
    return await _compare(case, legacy, compiler, old, port.fake)


def _valid_pair(case: ComparisonCase, state: Path, expected: str) -> bool:
    name = TypeAdapter(Name)
    for revision in (case.initial, case.followup):
        if revision is None:
            continue
        workspace = revision.intent.target
        docs = revision.documents
        if (
            workspace is None
            or workspace.key != expected
            or workspace.connection != TENANT.connection_key
            or workspace.enterprise != ENTERPRISE
            or docs.target.enterprise != ENTERPRISE
            or docs.target.name != case.initial.documents.target.name
        ):
            return False
        name.validate_python(docs.target.name)
        for key, _ in docs.resources():
            name.validate_python(key.name)
    stored = FolderStore(state, case.initial.documents.target.name).load()
    for key in (
        *stored.ids,
        *stored.pending,
        *stored.previous,
        *stored.building,
        *(m.resource for m in stored.completed),
    ):
        name.validate_python(key.name)
    return not (stored.pending or stored.building or stored.created_not_applied)


async def compare_runs(case: ComparisonCase, root: Path) -> Differences:
    target = case.initial.intent.target
    with TemporaryDirectory() as scratch:
        if Path(scratch).resolve().is_relative_to(root.resolve()):
            return Differences("unsafe_source")
        state = Path(scratch) / "state"
        try:
            if refusal := _preflight(root):
                return Differences(refusal)
            shutil.copytree(root, state, symlinks=True)
            if refusal := _preflight(state):
                return Differences(refusal)
            if target is None or not _valid_pair(case, state, target.key):
                return Differences("missing_evidence")
        except (OSError, ValueError):
            return Differences("unsafe_source")
        with open_ledger(Path(scratch) / "ledger", workspace=target.key) as ledger:
            return await _replay(case, state, ledger)
