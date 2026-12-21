"""Finite semantic transitions and their conditional publication records."""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import InitVar, dataclass, field, replace
from enum import Enum, StrEnum, auto
from math import isfinite
from time import monotonic
from types import MappingProxyType
from typing import Literal, override

from pyvelo.config.compiler.claims import Equals, Missing
from pyvelo.config.compiler.coverage import Membership, Need, Range, Scope, Unit
from pyvelo.config.compiler.issues import Issue, Origin
from pyvelo.config.compiler.keys import Entity, Key, Slot, Subject
from pyvelo.config.compiler.operations import Publication
from pyvelo.config.compiler.values import Known


class AuxiliaryOperation(StrEnum):
    """A typed extension for operations outside release capabilities."""


type Variant = Publication | Literal["wait"] | AuxiliaryOperation
type Physical = Unit | Subject


class Truth(Enum):
    """Absence of evidence is distinct from a failed guard."""

    TRUE = auto()
    FALSE = auto()
    UNKNOWN = auto()


@dataclass(frozen=True, slots=True)
class Operation:
    """A release variant applied to one generation."""

    variant: Variant
    entity: Entity

    @property
    def key(self) -> tuple[Key, int, Variant]:
        """Stable order independent of proposal traversal."""
        return self.entity.key, self.entity.generation, self.variant


@dataclass(frozen=True, slots=True)
class Condition:
    """A required semantic value or a certified absence."""

    slot: Scope
    predicate: Equals | Missing
    evidence_need: Need | None = None

    @property
    def certificates(self) -> frozenset[Membership | Range]:
        """Populations and ranges whose evidence supports this predicate."""
        need = self.evidence_need
        if need is None:
            return frozenset()
        return frozenset(
            (need.membership, *(Range(need.membership, f) for f in need.families))
        )


@dataclass(frozen=True, slots=True)
class Bind:
    """A symbolic output, usable only after its producer verifies the binding."""

    entity: Entity
    output_kind: Literal["numeric_id", "logical_id"]


type Requirement = Condition | Bind


def effect_key(goal: Requirement) -> Requirement:
    """Index producers independently of the query needed to verify each use."""
    return (
        replace(goal, evidence_need=None)
        if isinstance(goal, Condition) and goal.evidence_need
        else goal
    )


@dataclass(frozen=True, slots=True)
class Invariant:
    """At least one conjunction must hold after a complete publication."""

    alternatives: tuple[tuple[Condition, ...], ...]

    @property
    def inputs(self) -> frozenset[Scope]:
        """Return every possible read, including short-circuited checks."""
        return frozenset(
            s
            for branch in self.alternatives
            for c in branch
            for s in (c.slot, *c.certificates)
        )


@dataclass(frozen=True, slots=True)
class Set:
    """Publish one typed value, possibly an entire membership set."""

    slot: Scope
    value: Known


@dataclass(frozen=True, slots=True)
class Remove:
    """Establish absence as a checked effect."""

    slot: Scope


@dataclass(frozen=True, slots=True)
class Invalidate:
    """Forget a proof without inferring its replacement."""

    scope: Scope


@dataclass(frozen=True, slots=True)
class RequireRefresh:
    """Suspend admission until a bounded read succeeds."""

    need: Need
    seconds: float

    def __post_init__(self) -> None:
        """Reject unbounded waits."""
        if not isfinite(self.seconds) or self.seconds <= 0:
            raise ValueError("A wait requires a positive finite deadline")


type Effect = Set | Remove | Bind | Invalidate | RequireRefresh


@dataclass(frozen=True, slots=True)
class Footprint:
    """Additional physical and semantic dependencies beyond explicit predicates."""

    read_scopes: frozenset[Scope] = frozenset()
    write_scopes: frozenset[Scope] = frozenset()
    invalidated_scopes: frozenset[Scope] = frozenset()
    verify_scopes: frozenset[Scope] = frozenset()
    units: frozenset[Physical] = frozenset()
    derived_inputs: frozenset[Scope] = frozenset()
    capacity_claims: frozenset[Scope] = frozenset()
    opaque: bool = False


@dataclass(frozen=True, slots=True, order=True)
class Cost:
    """Lexicographic disruption, temporary work, irreversible work and calls."""

    disruption: int = 0
    temporary: int = 0
    irreversible: int = 0
    calls: int = 0

    def __post_init__(self) -> None:
        """Every cost component is monotone."""
        if min(self.disruption, self.temporary, self.irreversible, self.calls) < 0:
            raise ValueError("Negative planning cost")

    def __add__(self, other: "Cost") -> "Cost":
        """Accumulate the cost of a path."""
        return Cost(
            self.disruption + other.disruption,
            self.temporary + other.temporary,
            self.irreversible + other.irreversible,
            self.calls + other.calls,
        )


@dataclass(frozen=True, slots=True)
class Candidate:
    """One authorized publication or observation with a whole-result contract."""

    operation: Operation
    requires: tuple[Requirement, ...]
    effects: tuple[Effect, ...]
    footprint: Footprint = Footprint()
    invariants: tuple[Invariant, ...] = ()
    verification: tuple[Condition, ...] = ()
    cost: Cost = Cost(calls=1)
    origins: tuple[Origin, ...] = ()
    cleanup: frozenset[Condition] = frozenset()
    unit: Physical = field(init=False)
    reads: frozenset[Scope] = field(init=False, repr=False)
    writes: frozenset[Scope] = field(init=False, repr=False)
    invalidations: frozenset[Scope] = field(init=False, repr=False)
    produces: tuple[Requirement, ...] = field(init=False)

    def __post_init__(self) -> None:
        """Derive verification and hazards from the same effects used in simulation."""
        if self.cost.calls <= 0:
            raise ValueError("Each transition requires positive call cost")
        if self.operation.variant == "wait" and (
            not self.effects
            or self.cleanup
            or self.footprint.write_scopes
            or self.footprint.invalidated_scopes
            or not self.requires
            or any(not isinstance(e, RequireRefresh) for e in self.effects)
        ):
            raise ValueError("A wait can only require a refresh")
        fp = self.footprint
        if len(fp.units) > 1:
            raise ValueError("A publication must have one physical owner")
        object.__setattr__(self, "unit", next(iter(fp.units), self.operation.entity))
        produces = postconditions(self.effects)
        object.__setattr__(self, "produces", produces)
        invalidated = fp.invalidated_scopes.union(
            e.scope for e in self.effects if isinstance(e, Invalidate)
        )
        object.__setattr__(self, "invalidations", invalidated)
        writes = fp.write_scopes.union(
            invalidated,
            (p.slot if isinstance(p, Condition) else p.entity for p in produces),
        )
        object.__setattr__(self, "writes", writes)
        reads = fp.read_scopes.union(
            fp.derived_inputs,
            fp.verify_scopes,
            (
                s
                for r in (*self.requires, *self.verification, *self.cleanup)
                if isinstance(r, Condition)
                for s in (r.slot, *r.certificates)
            ),
            (r.entity for r in self.requires if isinstance(r, Bind)),
            (e.need.membership for e in self.effects if isinstance(e, RequireRefresh)),
            *(i.inputs for i in self.invariants),
        )
        object.__setattr__(self, "reads", reads)

    def gates(self, consumer: "Candidate") -> bool:
        """Check readiness before a publication that relies on the same guard."""
        return (
            self.operation.variant == "wait"
            and consumer.operation.variant != "wait"
            and any(g in consumer.requires for g in self.requires)
        )


def postconditions(effects: tuple[Effect, ...]) -> tuple[Requirement, ...]:
    """Derive checked results without making invalidation an assertion."""
    changes: dict[Scope, Condition] = {}
    outputs: list[Bind] = []
    for effect in effects:
        if isinstance(effect, Bind):
            outputs.append(effect)
        elif isinstance(effect, (Set, Remove)):
            result = Condition(
                effect.slot,
                Equals(effect.value.value) if isinstance(effect, Set) else Missing(),
            )
            if changes.setdefault(effect.slot, result) != result:
                raise ValueError("A publication has conflicting effects")
    return (*changes.values(), *outputs)


@dataclass(frozen=True, slots=True)
class World:
    """Canonical guard inputs, outstanding repairs and available symbolic bindings."""

    facts: Mapping[Scope, Known | Missing] = field(repr=False)
    outputs: frozenset[Bind] = frozenset()
    obligations: frozenset[Condition] = frozenset()
    waits: frozenset[Candidate] = frozenset()
    stale: frozenset[Membership | Range] = frozenset()
    renewed: frozenset[tuple[Scope, Membership | Range]] = frozenset()

    updates: InitVar[Mapping[Scope, Known | Missing] | None] = None
    _hash: int | None = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self, updates: Mapping[Scope, Known | Missing] | None) -> None:
        """Apply a delta to a single private copy of the working facts."""
        facts = dict(self.facts)
        if updates:
            facts.update(updates)
        object.__setattr__(self, "facts", MappingProxyType(facts))

    def capture(self, scopes: Iterable[Scope]) -> tuple[Condition, ...]:
        """Pin the requested facts without traversing unrelated units."""
        return tuple(
            Condition(s, Equals(value.value) if isinstance(value, Known) else value)
            for s in scopes
            if (value := self.facts.get(s)) is not None
        )

    @override
    def __hash__(self) -> int:
        """Compare states independently of edit order."""
        if self._hash is not None:
            return self._hash
        value = hash(
            (
                frozenset(self.facts.items()),
                self.outputs,
                self.obligations,
                self.waits,
                self.stale,
                self.renewed,
            )
        )
        object.__setattr__(self, "_hash", value)
        return value


def with_waits(initial: World, candidates: tuple[Candidate, ...]) -> World:
    """Track mandatory observations independently of their unknown results."""
    waits = initial.waits.union(c for c in candidates if c.operation.variant == "wait")
    return replace(initial, waits=waits) if waits != initial.waits else initial


@dataclass(frozen=True, slots=True)
class Problem:
    """A finite action domain with final claims and protected preimages."""

    initial: World
    goals: tuple[Requirement, ...]
    protected: frozenset[Slot]
    candidates: tuple[Candidate, ...]
    invariants: tuple[Invariant, ...] = ()
    issues: tuple[Issue, ...] = ()
    missing: tuple[Need, ...] = ()
    authorized: frozenset[Operation] = frozenset()

    def working_scopes(self) -> set[Scope]:
        """Include every predicate, even for alternatives and protected siblings."""
        scopes: set[Scope] = set()
        for action in (*self.candidates, *self.initial.waits):
            scopes.update(action.reads)
            scopes.update(action.writes)
            scopes.update(action.footprint.capacity_claims)
            if action.footprint.opaque:
                scopes.update(self.protected)
        for goal in (*self.goals, *self.initial.obligations):
            if isinstance(goal, Condition):
                scopes.add(goal.slot)
                scopes.update(goal.certificates)
            else:
                scopes.add(goal.entity)
        for check in self.invariants:
            scopes.update(check.inputs)
        scopes.update(slot for slot in self.protected if slot.owner in scopes)
        return scopes

    def restricted(self) -> "Problem":
        """Unreachable protected values are preserved by construction."""
        active = self.working_scopes()
        protected = self.protected.intersection(active)
        facts = {s: v for s in active if (v := self.initial.facts.get(s)) is not None}
        initial = (
            self.initial
            if len(facts) == len(self.initial.facts)
            else replace(self.initial, facts=facts)
        )
        return replace(self, initial=initial, protected=protected)


@dataclass(frozen=True, slots=True)
class Limits:
    """Independent resource limits per coupled region."""

    expansions: int = 5000
    frontier: int = 5000
    region_size: int = 64
    seconds: float = 2
    clock: Callable[[], float] = field(default=monotonic, compare=False, repr=False)

    def __post_init__(self) -> None:
        """Keep every search bounded."""
        if min(
            self.expansions, self.frontier, self.region_size, self.seconds
        ) < 0 or not isfinite(self.seconds):
            raise ValueError("Invalid search limits")


type LimitCause = Literal["expansions", "frontier", "region_size", "time"]

type Reason = Literal[
    "invalid_final",
    "need_observation",
    "unsupported_transition",
    "blocked_by_policy",
    "no_modeled_path",
    "search_limit",
]


@dataclass(frozen=True, slots=True)
class Rejection:
    """The unmet guards of one proposed action."""

    reason: Literal["need_observation", "guard", "invalid_postimage"]
    requirements: tuple[Requirement, ...]


@dataclass(frozen=True, slots=True)
class Counts:
    """Planning work independent of observation traffic."""

    candidates: int = 0
    regions: int = 0
    searched_regions: int = 0
    expansions: int = 0


@dataclass(frozen=True, slots=True)
class Blocked:
    """An explanation of a refused or undecided plan."""

    reason: Reason
    witnesses: tuple[Requirement, ...]
    operations: tuple[Operation, ...] = ()
    cause: LimitCause | None = None
    counts: Counts = Counts()
    limits: Limits = Limits()
    missing: tuple[Need, ...] = ()
    issues: tuple[Issue, ...] = ()


@dataclass(frozen=True, slots=True)
class Occurrence:
    """One visit to a physical unit in the verified serial path."""

    ordinal: int
    candidate: Candidate
    expected_before: frozenset[Condition]
    projected_after: frozenset[Condition]
    conditional_inputs: tuple[Bind, ...] = ()
    deps: tuple[int, ...] = ()

    @property
    def unit(self) -> Physical:
        """Return the publication owner even across repeated visits."""
        return self.candidate.unit


@dataclass(frozen=True, slots=True)
class Witness:
    """A replayable path with outstanding admission conditions."""

    occurrences: tuple[Occurrence, ...]
    total_cost: Cost
    terminal_goals: tuple[Requirement, ...]
    counts: Counts = Counts()
    limits: Limits = Limits()

    @property
    def operations(self) -> tuple[Operation, ...]:
        """Retain repetitions and exact serial order."""
        return tuple(o.candidate.operation for o in self.occurrences)

    @property
    def conditional_barriers(self) -> tuple[int, ...]:
        """Visits requiring an external observation before continuing."""
        return tuple(
            o.ordinal
            for o in self.occurrences
            if any(isinstance(e, RequireRefresh) for e in o.candidate.effects)
        )

    @property
    def publications(self) -> int:
        """Count mutating occurrences."""
        return sum(op.variant != "wait" for op in self.operations)

    @property
    def searched_regions(self) -> int:
        """Count regions that needed bounded exploration."""
        return self.counts.searched_regions


@dataclass(frozen=True, slots=True, kw_only=True)
class RegionWitness(Witness):
    """A region proof carries its checked exit until the next region starts."""

    exit_state: World
