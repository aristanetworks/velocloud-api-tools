"""Approval of symbolic effects and their input evidence."""

from collections.abc import Mapping
from dataclasses import dataclass, field, fields, is_dataclass, replace
from datetime import UTC, datetime
from enum import Enum
from hashlib import sha256
from ipaddress import IPv4Interface, IPv4Network
from json import dumps
from pathlib import PurePath
from types import MappingProxyType
from uuid import UUID

from pyvelo.config.compiler import registry
from pyvelo.config.compiler.actions import Bind, Blocked, Limits, Occurrence, Operation
from pyvelo.config.compiler.baseline import Baseline, Binding, ChildBinding
from pyvelo.config.compiler.binding import align
from pyvelo.config.compiler.changes import ChangeSet
from pyvelo.config.compiler.compose import Intent
from pyvelo.config.compiler.coverage import Need, ReadScope, Unit, covers
from pyvelo.config.compiler.dag import Dag, check_dag, to_dag
from pyvelo.config.compiler.envelopes import Capabilities, GroupWitness, limitation
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.issues import EvidenceId, Issue, ProofId
from pyvelo.config.compiler.journal import OutsideEdit
from pyvelo.config.compiler.keys import External, Field, Slot, Tenant
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.registry import Selector
from pyvelo.config.compiler.solve import solve
from pyvelo.core.identity import (
    AddressGroupId,
    EdgeId,
    EdgeIdentity,
    ProfileId,
    ProfileIdentity,
)
from pyvelo.core.json import Json


def _json(value: Json) -> str:
    return dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def digest_of(value: object) -> str:
    """Fingerprint semantic values using the canonical review encoding."""
    return sha256(_json(_canonical(value)).encode()).hexdigest()


def _canonical(value: object) -> Json:
    tag = type(value).__qualname__
    if isinstance(value, Selector):
        return [tag, value.name]
    if isinstance(value, Enum):
        return [tag, value.name]
    if value is None or isinstance(value, (str, bool, int, float)):
        return [tag, value]
    if isinstance(value, (UUID, PurePath, IPv4Interface, IPv4Network)):
        return [tag, str(value)]
    return _structure(value)


def _structure(value: object) -> Json:
    tag = type(value).__qualname__
    if isinstance(value, Mapping):
        return [
            "map",
            sorted(
                [[_canonical(k), _canonical(v)] for k, v in value.items()], key=_json
            ),
        ]
    if isinstance(value, tuple):
        return ["sequence", [_canonical(v) for v in value]]
    if isinstance(value, frozenset):
        return ["set", sorted((_canonical(v) for v in value), key=_json)]
    if isinstance(value, (EvidenceId, ProofId)):
        return tag
    if isinstance(value, Graph):
        return _canonical(
            (
                value.tenant,
                value.facts,
                tuple(sorted(digest_of(r) for r in value.relations)),
                value.collections,
                value.issues,
            )
        )
    if is_dataclass(value) and not isinstance(value, type):
        return [
            tag,
            {
                f.name: _canonical(getattr(value, f.name))
                for f in fields(value)
                if f.init and f.name != "clock"
            },
        ]
    raise TypeError("Unsupported review input")


@dataclass(frozen=True, slots=True, repr=False)
class _Region:
    """The positive and negative assignment evidence belonging to one profile."""

    members: frozenset[External]
    inputs: frozenset[Need | Unit | Slot]


def _regions(graph: Graph) -> Mapping[ProfileId, _Region]:
    parents: dict[ProfileId | EdgeId, ProfileId] = {}
    members: dict[ProfileId, set[External]] = {}
    for slot in graph.facts:
        owner = slot.owner
        if isinstance(owner, External) and isinstance(
            owner.resolver_identity, ProfileIdentity
        ):
            profile = ProfileId(owner.resolver_identity.id)
            parents[profile] = profile
            members[profile] = {owner}
    for r in graph.relations:
        edge = r.source.owner
        if (
            r.role == "assignment"
            and isinstance(r.target, External)
            and isinstance(r.target.resolver_identity, ProfileIdentity)
            and isinstance(edge, External)
            and isinstance(edge.resolver_identity, EdgeIdentity)
        ):
            profile = ProfileId(r.target.resolver_identity.id)
            parents[EdgeId(edge.resolver_identity.id)] = profile
            members.setdefault(profile, set()).add(edge)
    keys: dict[ProfileId, set[Need | Unit | Slot]] = {p: set() for p in members}
    for read in graph.coverage:
        parent = read.need.parent
        if isinstance(parent, (ProfileId, EdgeId)) and parent in parents:
            inputs = keys[parents[parent]]
            inputs.add(read.need)
            inputs.update(k for k in read.invalidators if isinstance(k, Unit))
    for slot in graph.facts:
        if (
            slot.path == (Field("group_limit"),)
            and isinstance(slot.owner, External)
            and isinstance(slot.owner.resolver_identity, EdgeIdentity)
            and (parent_id := parents.get(EdgeId(slot.owner.resolver_identity.id)))
        ):
            keys[parent_id].add(slot)
    return {
        p: _Region(frozenset(owners), frozenset(keys[p]))
        for p, owners in members.items()
    }


@dataclass(frozen=True, slots=True)
class ExclusiveWindow:
    """Trusted coordination covering outside writers for the whole tenant."""

    proof: UUID
    starts_at: int
    expires_at: int

    def __post_init__(self) -> None:
        """Require an independently identified, bounded interval in UTC seconds."""
        if (
            not self.proof.int
            or type(self.starts_at) is not int
            or type(self.expires_at) is not int
            or not 0 <= self.starts_at < self.expires_at
        ):
            raise ValueError("Invalid exclusive window")


@dataclass(frozen=True, slots=True, repr=False)
class PublicationPolicy:
    """A policy revision and any coordination the trusted caller has verified."""

    revision: str
    exclusive_window: ExclusiveWindow | None = None


@dataclass(frozen=True, slots=True, repr=False)
class EvidenceSet:
    """Immutable certificates and caller-verified admission context."""

    tenant: Tenant
    contracts: Capabilities
    witnesses: Mapping[Need | Unit | Slot, str]
    permissions: str
    limits: Limits
    policy: PublicationPolicy
    regions: Mapping[ProfileId, _Region]
    groups: frozenset[GroupWitness]
    complete: bool

    def permits_group(
        self, after: "EvidenceSet", key: AddressGroupId, *, create: bool
    ) -> bool:
        """Limit a change in the group listing to one approved object."""
        old = self.witnesses
        new = after.witnesses
        if old.keys() != new.keys() or any(
            old[k] != new[k]
            and not (isinstance(k, Need) and k.population == "address_groups")
            for k in old
        ):
            return False
        before = [w.protected for w in self.groups if w.key == key]
        current = [w.protected for w in after.groups if w.key == key]
        return (
            len(current) == 1
            and (not before if create else before == current)
            and {w for w in self.groups if w.key != key}
            == {w for w in after.groups if w.key != key}
        )

    def __post_init__(self) -> None:
        """Detach caller-owned indexes."""
        object.__setattr__(self, "witnesses", MappingProxyType(dict(self.witnesses)))
        object.__setattr__(self, "regions", MappingProxyType(dict(self.regions)))

    def select(self, scope: ReadScope | None) -> "EvidenceSet":
        """Compare complete shared listings and just the required assignment closure."""
        if scope is None:
            return self
        keys: set[Need | Unit | Slot] = {
            n
            for n in inventory_needs(self.tenant, scope)
            if n.population not in ("profiles", "edges")
        }
        regions: dict[ProfileId, _Region] = {}
        for profile in scope.profiles:
            if region := self.regions.get(profile):
                regions[profile] = region
                keys.update(region.inputs)
        return replace(
            self,
            witnesses={k: self.witnesses[k] for k in keys if k in self.witnesses},
            regions=regions,
        )

    def advance(self, new: "EvidenceSet", scope: ReadScope | None) -> "EvidenceSet":
        """Only a verified write advances the witnesses that its readback covered."""
        if scope is None:
            return new
        return replace(
            self,
            witnesses={**self.witnesses, **new.witnesses},
            groups=new.groups,
            regions={**self.regions, **new.regions},
        )

    def refresh(self, graph: Graph) -> "EvidenceSet":
        """Recapture the input witnesses under the same admission policy."""
        return self.capture(
            graph,
            self.contracts,
            self.limits,
            permissions=self.permissions,
            policy=self.policy,
        )

    @classmethod
    def capture(
        cls,
        graph: Graph,
        contracts: Capabilities,
        limits: Limits,
        *,
        permissions: str,
        policy: PublicationPolicy,
    ) -> "EvidenceSet":
        """Pin complete populations and content witnesses without timestamps."""
        witnesses: dict[Need | Unit | Slot, str] = {
            r.need: r.revision for r in graph.coverage if covers(r, r.need)
        }
        witnesses.update((w.unit, w.revision) for w in graph.witnesses)
        witnesses.update(
            (slot, digest_of(value))
            for slot, value in graph.facts.items()
            if slot.path == (Field("group_limit"),)
        )
        return cls(
            graph.tenant,
            contracts,
            witnesses,
            permissions,
            limits,
            policy,
            _regions(graph),
            graph.group_witnesses,
            bool(graph.sources)
            and all(graph.covers(n) for n in graph.sources)
            and not any(i.blocking for i in graph.issues),
        )


@dataclass(frozen=True, slots=True, repr=False)
class Progress:
    """A verified transition between two input witness sets."""

    step: Occurrence
    before: EvidenceSet
    after: EvidenceSet
    output: Binding | None
    children: tuple[ChildBinding, ...] = ()
    _review: "Review | None" = field(init=False, default=None, compare=False)

    def checked(self, plan: "Review") -> bool:
        """Only the verifier may attest a transition for this particular plan."""
        produced = {
            e.entity for e in self.step.candidate.effects if isinstance(e, Bind)
        }
        if self._review is not plan:
            return False
        if not self.output:
            return not produced
        return (
            produced == {self.output.entity} == {self.step.candidate.operation.entity}
            and self.output.external.tenant == self.before.tenant
            and self.output.custody
        )


@dataclass(frozen=True, slots=True, repr=False)
class Grant:
    """A reviewer identity and authorization authenticated by the trusted caller."""

    reviewer: str
    tenant: Tenant
    digest: str
    effects: frozenset[Operation]
    expires: datetime


@dataclass(frozen=True, slots=True, repr=False)
class Review:
    """A preview with symbolic outputs, independent of authorization."""

    intent: Intent
    baseline: Baseline
    changes: ChangeSet
    dag: Dag
    evidence: EvidenceSet
    outside_edits: tuple[OutsideEdit, ...] = ()
    digest: str = field(init=False)
    admission: tuple[Issue, ...] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        """Bind all semantic inputs to this approval."""
        object.__setattr__(self, "digest", digest_of(self))
        object.__setattr__(self, "admission", _validate_plan(self))

    @property
    def approvals_required(self) -> frozenset[Operation]:
        """Scope the grant to the operations bound by this digest."""
        return frozenset(n.candidate.operation for n in self.dag.nodes.values())

    @property
    def requires_exclusive(self) -> bool:
        """Whether any publication can overwrite an unguarded outside edit."""
        return any(
            registry.FEATURES.publisher(node.candidate.operation).requires_exclusive
            for node in self.dag.nodes.values()
        )

    def _target(self, step: Occurrence) -> str:
        unit = step.unit
        if isinstance(unit, Unit):
            return f"module {unit.module_id} of configuration {unit.configuration_id}"
        entity = step.candidate.operation.entity
        kind = entity.key.kind
        for pin in (*self.baseline.bindings, *self.changes.ledger_edits.bindings):
            if pin.entity == entity:
                return f"{kind} {pin.external.native_id}"
        for item in self.intent.lifecycle:
            if item.key == entity.key and item.origins:
                origin = item.origins[0]
                return (
                    f"new {kind} from source {digest_of(origin.file)[:12]} "
                    f"document {origin.document} line {origin.line}"
                )
        return kind

    def render(self) -> str:
        """Identify targets and coordination without disclosing contents."""
        lines = [self.digest, f"{len(self.changes.impact.consumers)} consumers"]
        edits = self.changes.ledger_edits
        lines.append(
            f"{len(edits.owners)} ownership changes, "
            f"{len(edits.allocations)} new resources"
        )
        lines.extend(
            f"Bind {pin.entity.key.kind} {pin.external.native_id} for field management"
            for pin in edits.bindings
        )
        lines.extend(
            f"Outside edit in {edit.module or 'module'} "
            f"{edit.unit.module_id} of configuration {edit.unit.configuration_id}"
            for edit in self.outside_edits
        )
        for index, step in sorted(self.dag.nodes.items()):
            variant = step.candidate.operation.variant
            name = (
                variant
                if variant in self.evidence.contracts.variants
                else "unsupported"
            )
            lines.append(f"{index} {name} {self._target(step)} after {step.deps}")
        if self.requires_exclusive:
            lines.append(
                "An outside edit after the last read can be overwritten. "
                "Keep exclusive access through verification or recovery."
            )
            if window := self.evidence.policy.exclusive_window:
                lines.append(
                    f"Exclusive window {window.starts_at} to "
                    f"{window.expires_at} UTC seconds"
                )
        return "\n".join(lines)


def plan_review(
    intent: Intent,
    base: Baseline,
    graph: Graph,
    current: EvidenceSet,
    *,
    outside_edits: tuple[OutsideEdit, ...] = (),
) -> Review | Blocked:
    """Compile a review against one observed revision of the workspace."""
    if intent.target and intent.target.inventory:
        base = replace(base, reviewed=align(intent, graph, base).proposals)
    changes = reconcile(intent, graph, base)
    solution = solve(ground(changes, graph, current.contracts), current.limits)
    if isinstance(solution, Blocked):
        return solution
    return Review(intent, base, changes, to_dag(solution), current, outside_edits)


def review(
    intent: Intent,
    baseline: Baseline,
    changes: ChangeSet,
    dag: Dag,
    evidence: EvidenceSet,
) -> Review:
    """Construct an immutable preview even when execution is held."""
    return Review(intent, baseline, changes, dag, evidence)


def check_grant(plan: Review, grant: Grant) -> tuple[Issue, ...]:
    """Recheck authorization without decoding any remote evidence."""
    now = datetime.now(UTC)
    if (
        not grant.reviewer.strip()
        or grant.tenant != plan.baseline.tenant
        or grant.digest != plan.digest
        or not plan.approvals_required <= grant.effects
        or grant.expires.utcoffset() is None
        or grant.expires <= now
    ):
        return (limitation("review_required"),)
    if not plan.admission and plan.requires_exclusive:
        window = plan.evidence.policy.exclusive_window
        if (
            not window
            or now.timestamp() < window.starts_at
            or grant.expires.timestamp() > window.expires_at
        ):
            return (limitation("blocked_by_policy"),)
    return ()


def check_review(
    plan: Review,
    current: EvidenceSet,
    grant: Grant,
    *,
    verified: tuple[Progress, ...] = (),
    step: Occurrence | None = None,
) -> tuple[Issue, ...]:
    """Validate authorization and reject changed evidence before dispatch."""
    if failure := check_grant(plan, grant):
        return failure
    return check_inputs(plan, current, verified, pending=step)


def check_inputs(
    plan: Review,
    current: EvidenceSet,
    verified: tuple[Progress, ...],
    *,
    pending: Occurrence | None = None,
) -> tuple[Issue, ...]:
    """Match fresh witnesses to a continuous chain of verified predecessors."""
    expected = plan.evidence
    seen: set[int] = set()
    for receipt in verified:
        step = receipt.step
        if (
            not receipt.checked(plan)
            or receipt.before != expected
            or step.ordinal in seen
            or plan.dag.nodes.get(step.ordinal) != step
            or not seen.issuperset(step.deps)
        ):
            return (limitation("stale"),)
        seen.add(step.ordinal)
        expected = receipt.after
    if pending is not None:
        if (
            plan.dag.nodes.get(pending.ordinal) != pending
            or pending.ordinal in seen
            or not seen.issuperset(pending.deps)
        ):
            return (limitation("stale"),)
        scope = registry.FEATURES.publisher(pending.candidate.operation).scope(
            pending.candidate
        )
        expected = expected.select(scope)
        current = current.select(scope)
    if (
        not current.complete
        or current != expected
        or current.contracts != plan.evidence.contracts
        or current.permissions != plan.evidence.permissions
        or current.policy != plan.evidence.policy
        or plan.baseline.tenant != current.tenant
        or plan.changes.observed.tenant != current.tenant
        or plan.dag.admission_limits != current.limits
    ):
        return (limitation("stale"),)
    return plan.admission


def _validate_plan(plan: Review) -> tuple[Issue, ...]:
    current = plan.evidence
    if plan.changes.blocked or any(i.blocking for i in plan.intent.issues):
        return (limitation("blocked_by_policy"),)
    graph = plan.changes.observed
    if plan.evidence != current.refresh(graph):
        return (limitation("stale"),)
    if reconcile(plan.intent, graph, plan.baseline) != plan.changes:
        return (limitation("invalid_claim"),)
    issues = check_dag(ground(plan.changes, graph, current.contracts), plan.dag)
    if not issues and plan.requires_exclusive and not current.policy.exclusive_window:
        return (limitation("blocked_by_policy"),)
    return issues
