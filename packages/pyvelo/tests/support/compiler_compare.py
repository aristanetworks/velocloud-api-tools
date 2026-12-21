"""Compare verified effects on independent test transports and disposable state."""

import shutil
from dataclasses import dataclass, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from compiler_execution import Port, approve
from compiler_publication import CAPS, WINDOW, Scenario
from compiler_readings import TENANT, RecordedReader, consistent_reader
from execute_helpers import converged, others, run, writes
from fake_vco import FakeVco, snapshot_of
from fake_vco_groups import INSERT_GROUP
from pyvelo.config.bindings.helpers import rows_at
from pyvelo.config.compiler.actions import Bind, Blocked, Limits
from pyvelo.config.compiler.compose import Intent, compose
from pyvelo.config.compiler.coverage import ReadScope
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.execute import execute, fresh
from pyvelo.config.compiler.keys import External, Subject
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
from pyvelo.config.operations.create import CreateAddressGroup
from pyvelo.config.read import observed_flat, read_snapshot
from pyvelo.config.run_report import RunReport
from pyvelo.config.state_folder import FolderStore
from pyvelo.config.state_rename import JOURNAL
from pyvelo.config.steps import Call, Write
from pyvelo.core.json import dig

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
    "omission_releases",
    "uncertain_create",
]


@dataclass(frozen=True, slots=True, repr=False)
class Revision:
    documents: Documents
    manifest: Manifest

    def intent(self) -> Intent:
        return compose(
            tuple(parse_part(d) for d in self.manifest.documents), self.manifest
        )


@dataclass(frozen=True, slots=True, repr=False)
class ComparisonCase:
    initial: Revision
    followup: Revision | None = None
    existing: bool = False
    lose_create: bool = False


@dataclass(frozen=True, slots=True)
class Effects:
    sends: tuple[str, ...]
    verified: int
    preserved: bool
    dependencies: tuple[_Reason, ...]
    held: bool
    residue: bool
    releases: int = 0
    uncertain_create: bool = False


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


async def _legacy(
    fake: FakeVco,
    docs: Documents,
    state: Path,
    *,
    recover: bool,
    previous: Documents | None = None,
) -> Effects:
    scope = docs if previous is None else _scope(docs, previous)
    before = others(fake, scope)
    since = len(fake.calls)
    report = await run(fake, docs, state)
    if recover and not report.ok:
        report = await run(fake, docs, state)
    count = report.executed.done if report.executed else 0
    stable = report.ok and await converged(fake, docs, state)
    stored = FolderStore(state, docs.target.name).load()
    return Effects(
        tuple(writes(fake, since)),
        count,
        before == others(fake, scope),
        _legacy_dependencies(report, docs),
        not report.ok or bool(report.schedule and report.schedule.held),
        not stable or bool(stored.pending or stored.building),
    )


async def _port(
    reader: RecordedReader, ledger: Ledger, intent: Intent, scope: ReadScope | None
) -> Port | Blocked:
    reading = await observe(reader, inventory_needs(TENANT, scope), scope=scope)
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


@dataclass(slots=True)
class _Replay:
    port: Port
    ledger: Ledger
    scope: ReadScope | None

    async def plan(self, intent: Intent) -> Review | Blocked:
        _, graph = await fresh(self.port, TENANT, verification=True, scope=self.scope)
        return plan_review(
            intent, self.ledger.snapshot(TENANT), graph, self.port.contract(graph)
        )

    async def apply(self, plan: Review, docs: Documents) -> Effects:
        fake = self.port.fake
        before = others(fake, docs)
        since = len(fake.calls)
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
        return Effects(
            tuple(writes(fake, since)),
            len(receipt.recorded),
            before == others(fake, docs),
            _dependencies(plan),
            not receipt.stored or isinstance(repeat, Blocked),
            unsettled,
            sum(not edit.after for edit in plan.changes.ledger_edits.owners),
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
        {key: observed_flat(obs) for key, obs in seen.items()},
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


async def _compare(
    case: ComparisonCase,
    legacy: Effects,
    compiler: Effects,
    old: FakeVco,
    new: FakeVco,
) -> Differences:
    expected: list[_Difference] = []
    unexplained: list[_Difference] = []
    docs = (case.followup or case.initial).documents
    original = case.initial.documents
    observed = _scope(docs, original)
    left = await _values(old, observed)
    right = await _values(new, observed)
    omitted = {key for key, _ in original.resources() if docs.get(key) is None}
    if (
        omitted
        and compiler.releases
        and not compiler.sends
        and set(right.values) - set(left.values) == omitted
    ):
        expected.append("omission_releases")
        right = replace(
            right, values={k: v for k, v in right.values.items() if k not in omitted}
        )
    if left.families != right.families:
        unexplained.append("rule_family")
    if left.values != right.values:
        unexplained.append("target_values")
    if not legacy.preserved or not compiler.preserved:
        unexplained.append("preservation")
    if legacy.dependencies != compiler.dependencies:
        unexplained.append("dependencies")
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
        if legacy.held != compiler.held or left.held != right.held:
            unexplained.append("holds")
        if (
            legacy.residue
            or compiler.residue
            or any(run.verified != len(run.sends) for run in (legacy, compiler))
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
    reader = consistent_reader() if case.existing else RecordedReader()
    reader.capabilities = CAPS
    if not case.existing:
        reader.fake = FakeVco(release=CAPS.release)
    scope = None if case.existing else ReadScope()
    port = await _port(reader, ledger, case.initial.intent(), scope)
    if isinstance(port, Blocked):
        return Differences(
            "unsupported"
            if port.reason == "unsupported_transition"
            else "missing_evidence",
            legacy,
        )
    if case.lose_create:
        port.fake.lose_next(INSERT_GROUP)
    replay = _Replay(port, ledger, scope)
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
    plan = await replay.plan(case.followup.intent())
    if isinstance(plan, Blocked):
        return Differences("missing_evidence", legacy)
    compiler = await replay.apply(plan, docs)
    return await _compare(case, legacy, compiler, old, port.fake)


async def compare_runs(case: ComparisonCase, root: Path) -> Differences:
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
        except OSError:
            return Differences("unsafe_source")
        with open_ledger(Path(scratch) / "ledger", workspace="test") as ledger:
            return await _replay(case, state, ledger)
