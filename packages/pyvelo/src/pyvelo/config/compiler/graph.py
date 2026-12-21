"""Semantic facts, their derivations and both directions of each observed use."""

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Literal
from uuid import UUID

from pyvelo.config.compiler.coverage import (
    Coverage,
    Membership,
    Need,
    ReadScope,
    Unit,
    covers,
)
from pyvelo.config.compiler.envelopes import GroupWitness, Witness
from pyvelo.config.compiler.issues import EvidenceId, Issue, IssueCode, ProofId
from pyvelo.config.compiler.keys import External, Facet, Layer, Slot, Subject, Tenant
from pyvelo.config.compiler.resolver_view import Identity
from pyvelo.config.compiler.values import Fact, Known

type Locator = tuple[str | int, ...]
type Selection = Literal[
    "observed",
    "edge_first",
    "profile_cap",
    "presence",
    "selector",
    "local",
    "unknown",
]

type Domain = Literal["address_groups", "service_groups"]


@dataclass(frozen=True, slots=True)
class Evidence:
    """A locator in the retained reading without its wire value."""

    population: Membership
    record: int
    path: Locator
    observed: datetime
    release: str
    unit: Unit | None = None


@dataclass(frozen=True, slots=True)
class Unresolved:
    """A token that could still designate a member of this population."""

    domain: Domain
    token: int | UUID | None


@dataclass(frozen=True, slots=True)
class Relation:
    """One source occurrence, independent of the position in its list."""

    source: Slot
    role: Literal["rule", "association", "assignment", "effective"]
    target: Subject | Unresolved
    evidence: tuple[EvidenceId, ...]
    activity: Literal["active", "dormant", "unknown"] = "unknown"


@dataclass(frozen=True, slots=True)
class Derivation:
    """Selectors, membership and stored values used to derive a fact."""

    rule: Selection
    inputs: tuple[Slot, ...]
    evidence: tuple[EvidenceId, ...]


type _Index = Mapping[Subject, tuple[Relation, ...]]


@dataclass(frozen=True, slots=True)
class Graph:
    """One immutable interpretation with indexes derived from the same occurrences."""

    tenant: Tenant
    revision: int
    facts: Mapping[Slot, Fact]
    relations: tuple[Relation, ...]
    collections: Mapping[Slot, tuple[Slot, ...]]
    coverage: tuple[Coverage, ...]
    derivations: Mapping[Slot, Derivation]
    issues: tuple[Issue, ...]
    evidence: Mapping[EvidenceId, Evidence]
    sources: tuple[Need, ...]
    witnesses: tuple[Witness, ...]
    scope: ReadScope | None = field(default=None, kw_only=True)
    listed_only: frozenset[External] = field(
        default=frozenset(), kw_only=True, repr=False
    )
    group_witnesses: frozenset[GroupWitness] = field(default=frozenset(), kw_only=True)
    proof_identities: tuple[type[Identity], ...] = field(default=(), kw_only=True)
    _coverage: Mapping[Membership, tuple[Coverage, ...]] = field(init=False, repr=False)
    _slots: Mapping[Subject, tuple[Slot, ...]] = field(
        init=False, repr=False, compare=False
    )
    _incoming: _Index = field(init=False, repr=False)
    _outgoing: _Index = field(init=False, repr=False)
    unresolved: tuple[Relation, ...] = field(init=False)
    dependents: Mapping[Subject, frozenset[Subject]] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        """Freeze caller-owned maps and index the actual relations."""
        object.__setattr__(self, "facts", MappingProxyType(dict(self.facts)))
        object.__setattr__(
            self, "collections", MappingProxyType(dict(self.collections))
        )
        object.__setattr__(
            self, "derivations", MappingProxyType(dict(self.derivations))
        )
        object.__setattr__(self, "evidence", MappingProxyType(dict(self.evidence)))
        populations: dict[Membership, list[Coverage]] = defaultdict(list)
        for read in self.coverage:
            populations[read.need.membership].append(read)
        object.__setattr__(
            self,
            "_coverage",
            MappingProxyType({key: tuple(value) for key, value in populations.items()}),
        )
        slots: dict[Subject, list[Slot]] = defaultdict(list)
        for slot in self.facts:
            slots[slot.owner].append(slot)
        object.__setattr__(
            self,
            "_slots",
            MappingProxyType({owner: tuple(items) for owner, items in slots.items()}),
        )
        incoming: dict[Subject, list[Relation]] = defaultdict(list)
        outgoing: dict[Subject, list[Relation]] = defaultdict(list)
        unresolved: list[Relation] = []
        dependents: dict[Subject, set[Subject]] = defaultdict(set)
        for relation in self.relations:
            owner = relation.source.owner
            outgoing[owner].append(relation)
            if isinstance(relation.target, Unresolved):
                unresolved.append(relation)
            else:
                incoming[relation.target].append(relation)
                dependents[relation.target].add(owner)
        for slot, derivation in self.derivations.items():
            for source in derivation.inputs:
                dependents[source.owner].add(slot.owner)
        object.__setattr__(
            self,
            "_incoming",
            MappingProxyType({k: tuple(v) for k, v in incoming.items()}),
        )
        object.__setattr__(
            self,
            "_outgoing",
            MappingProxyType({k: tuple(v) for k, v in outgoing.items()}),
        )
        object.__setattr__(self, "unresolved", tuple(unresolved))
        object.__setattr__(
            self,
            "dependents",
            MappingProxyType({k: frozenset(v) for k, v in dependents.items()}),
        )

    def slots(self, owner: Subject) -> tuple[Slot, ...]:
        """Return the settings of one subject in observation order."""
        return self._slots.get(owner, ())

    def incoming(self, target: Subject) -> tuple[Relation, ...]:
        """All occurrences that resolve to this subject."""
        return self._incoming.get(target, ())

    def outgoing(self, owner: Subject) -> tuple[Relation, ...]:
        """All uses from a subject, including dangling references."""
        return self._outgoing.get(owner, ())

    def covers(self, need: Need) -> bool:
        """Whether a population was exhaustively read."""
        return any(
            covers(item, need) for item in self._coverage.get(need.membership, ())
        )


@dataclass(frozen=True, slots=True)
class Proof:
    """A negative use certificate bound to a target and a specific reading."""

    id: ProofId
    target: Subject
    coverage: tuple[Coverage, ...]
    witnesses: tuple[Witness, ...]


@dataclass(frozen=True, slots=True)
class Blockers:
    """Positive or possible users and missing evidence."""

    users: tuple[Relation, ...]
    missing: tuple[Need, ...]
    issues: tuple[Issue, ...]


def prove_unused(
    graph: Graph, target: Subject, sources: tuple[Need, ...]
) -> Proof | Blockers:
    """Caller-supplied requirements can only strengthen an absence proof."""
    supported = isinstance(target, External) and isinstance(
        target.resolver_identity, graph.proof_identities
    )
    needs = tuple(dict.fromkeys((*graph.sources, *sources)))
    missing = tuple(n for n in needs if not graph.covers(n))
    users = graph.incoming(target) + graph.unresolved
    existence = Slot(target, Layer.ENTERPRISE, (), Facet.EXISTS)
    if (
        not supported
        or graph.scope is not None
        or not graph.sources
        or target.tenant != graph.tenant
        or graph.facts.get(existence) != Known(value=True)
        or users
        or missing
        or any(i.blocking for i in graph.issues)
    ):
        return Blockers(users, missing, graph.issues)
    ordinal = graph.derivations[existence].evidence[0].ordinal
    return Proof(
        ProofId(graph.revision, ordinal), target, graph.coverage, graph.witnesses
    )


@dataclass(slots=True)
class Observations:
    """Collect typed facts while decoding a single revision."""

    revision: int
    release: str
    evidence: dict[EvidenceId, Evidence] = field(default_factory=dict)
    facts: dict[Slot, Fact] = field(default_factory=dict)
    derivations: dict[Slot, Derivation] = field(default_factory=dict)
    collections: dict[Slot, tuple[Slot, ...]] = field(default_factory=dict)
    relations: list[Relation] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)

    def witness(
        self, read: Coverage, record: int, path: Locator, unit: Unit | None = None
    ) -> EvidenceId:
        """Allocate a reading-scoped ordinal for the exact source location."""
        key = EvidenceId(self.revision, len(self.evidence))
        self.evidence[key] = Evidence(
            read.need.membership, record, path, read.end, self.release, unit
        )
        return key

    def record(self, slot: Slot, value: Fact, evidence: EvidenceId) -> None:
        """Record a stored fact and its origin."""
        self.facts[slot] = value
        self.derivations[slot] = Derivation("observed", (), (evidence,))

    def hold(self, code: IssueCode, *evidence: EvidenceId) -> None:
        """Preserve the identities of all conflicting witnesses."""
        self.issues.append(Issue(code, (), evidence, ()))


@dataclass(slots=True)
class Composition:
    """Effective outputs and their stored inputs on one consuming edge."""

    graph: Graph
    edge: Subject
    profile: Subject
    assignment: Slot
    local: frozenset[Slot]
    inherited: frozenset[Slot]
    outputs: Observations

    def derive(
        self, slot: Slot, value: Fact, rule: Selection, inputs: tuple[Slot, ...]
    ) -> None:
        """Every selection also depends on current profile membership."""
        self.outputs.facts[slot] = value
        self.outputs.derivations[slot] = Derivation(
            rule, (self.assignment, *inputs), ()
        )
