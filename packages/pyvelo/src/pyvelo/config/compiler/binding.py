"""Resolve existing bindings before considering inventory matches or new allocations."""

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from types import MappingProxyType

from pyvelo.config.compiler.baseline import Baseline, Binding, BoundClaim
from pyvelo.config.compiler.claims import (
    Claim,
    Contains,
    Equals,
    ExactMembers,
    Excludes,
    First,
    Last,
    Missing,
    Precedes,
    Predicate,
    referenced_key,
)
from pyvelo.config.compiler.compose import Intent, Selection
from pyvelo.config.compiler.coverage import Need, Population
from pyvelo.config.compiler.features.inputs import Ensure
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.issues import Issue, IssueCode
from pyvelo.config.compiler.keys import (
    Address,
    Entity,
    External,
    Facet,
    Field,
    Key,
    Kind,
    Layer,
    Member,
    Path,
    Slot,
    Subject,
    bind,
)
from pyvelo.config.compiler.values import Known
from pyvelo.core.identity import (
    AddressGroupIdentity,
    EdgeIdentity,
    ProfileIdentity,
    SegmentIdentity,
)
from pyvelo.resolvers.inventory import continuity, name_matches


@dataclass(frozen=True, slots=True)
class Alignment:
    """Only proven matches may unify observed and managed subjects."""

    claims: tuple[BoundClaim, ...]
    aliases: Mapping[External, Entity]
    allocations: tuple[Entity, ...]
    unclaimed: frozenset[Subject]
    proposals: tuple[Binding, ...]
    issues: tuple[Issue, ...]


def layer(kind: Kind) -> Layer:
    """The authored storage layer of a resource."""
    match kind:
        case "Profile":
            return Layer.PROFILE
        case "Edge":
            return Layer.LOCAL
        case _:
            return Layer.ENTERPRISE


def _population(
    kind: Kind,
) -> tuple[
    Population,
    type[ProfileIdentity | EdgeIdentity | AddressGroupIdentity | SegmentIdentity],
]:
    match kind:
        case "Profile":
            return "profiles", ProfileIdentity
        case "Edge":
            return "edges", EdgeIdentity
        case "AddressGroup":
            return "address_groups", AddressGroupIdentity
        case "Segment":
            return "segments", SegmentIdentity


@dataclass(slots=True)
class _Resolution:
    intent: Intent
    graph: Graph
    baseline: Baseline
    subjects: frozenset[Subject]
    aliases: dict[External, Entity] = field(default_factory=dict)
    allocations: list[Entity] = field(default_factory=list)
    proposals: list[Binding] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    entities: dict[Key, Entity] = field(default_factory=dict)
    segments: dict[Key, Member] = field(default_factory=dict)

    def hold(self, key: Key, code: IssueCode) -> None:
        claims = [c for c in self.intent.claims if c.address.owner == key]
        self.issues.append(
            Issue(
                code,
                (Address(key, (), Facet.EXISTS),),
                (),
                tuple(o for c in claims for o in c.origins),
            )
        )

    def _existing(
        self, pin: Binding, rows: tuple[External, ...], ensure: Ensure
    ) -> External | IssueCode:
        old = pin.external.resolver_identity
        matches = [(r, continuity(old, r.resolver_identity)) for r in rows]
        if any(result == "replaced" for _, result in matches):
            return "replaced"
        same = [r for r, result in matches if result == "same"]
        if not same:
            return "missing_bound"
        if len(same) != 1:
            return "ambiguous_binding"
        if ensure == "absent" and not pin.custody:
            return "no_custody"
        return same[0]

    def _new(
        self,
        entity: Entity,
        rows: tuple[External, ...],
        selection: Selection | None,
        ensure: Ensure,
    ) -> External | IssueCode | None:
        key = entity.key
        if ensure == "absent":
            return "no_custody"
        if selection:
            return self._review(entity, rows, selection)
        if ensure != "present":
            return "missing_target"
        address = Address(key, (Field("name"),), Facet.VALUE)
        names = [
            c.predicate.value
            for c in self.intent.claims
            if c.address == address
            and isinstance(c.predicate, Equals)
            and isinstance(c.predicate.value, str)
        ]
        if len(names) != 1:
            return "missing_target"
        if any(name_matches(r.resolver_identity, names[0], exact=False) for r in rows):
            return "name_collision"
        return None

    def _review(
        self, entity: Entity, rows: tuple[External, ...], selection: Selection
    ) -> External | IssueCode:
        matches = [
            r
            for r in rows
            if name_matches(r.resolver_identity, selection.selector.name, exact=True)
        ]
        if len(matches) != 1:
            return "ambiguous_binding" if matches else "missing_target"
        proposal = Binding(entity, matches[0])
        self.proposals.append(proposal)
        if proposal not in self.baseline.reviewed:
            return "review_required"
        return matches[0]

    def resolve(self, key: Key, ensure: Ensure, selection: Selection | None) -> None:
        pins = [p for p in self.baseline.bindings if p.entity.key == key]
        if any(p.key == key for p in self.baseline.pending):
            return self.hold(key, "uncertain_create")
        if len(pins) > 1:
            return self.hold(key, "ambiguous_binding")
        if not pins and any(p.key == key for p in self.baseline.tombstones):
            if ensure != "absent":
                self.hold(key, "retired")
            return None
        entity = pins[0].entity if pins else Entity(self.graph.tenant, key, 1)
        if key.kind == "Profile" and self._requires_identity(key, pins, ensure):
            return self.hold(key, "review_required")
        if any(isinstance(s, Entity) and s.key == key for s in self.subjects):
            return self._bound(entity, pins, ensure)
        return self._match(entity, pins[0] if pins else None, ensure, selection)

    def _requires_identity(self, key: Key, pins: list[Binding], ensure: Ensure) -> bool:
        if ensure == "absent":
            return True
        if not any(
            c.address.owner == key
            and isinstance(c.predicate, (Missing, Excludes, ExactMembers))
            for c in self.intent.claims
        ):
            return False
        return any(
            isinstance(b.external.resolver_identity, ProfileIdentity)
            and b.external.resolver_identity.logical_id is None
            for b in (*pins, *self.baseline.reviewed)
            if b.entity.key == key
        )

    def _bound(self, entity: Entity, pins: list[Binding], ensure: Ensure) -> None:
        slot = Slot(entity, layer(entity.key.kind), (), Facet.EXISTS)
        if not pins or self.graph.facts.get(slot) != Known(value=True):
            self.hold(entity.key, "ambiguous_binding")
        elif ensure == "absent" and not pins[0].custody:
            self.hold(entity.key, "no_custody")
        else:
            self.entities[entity.key] = entity

    def _match(
        self,
        entity: Entity,
        pin: Binding | None,
        ensure: Ensure,
        selection: Selection | None,
    ) -> None:
        key = entity.key
        population, identity = _population(key.kind)
        rows = tuple(
            s
            for s in self.subjects
            if isinstance(s, External) and isinstance(s.resolver_identity, identity)
        )
        if not self.graph.covers(Need(self.graph.tenant, population)) or any(
            self.graph.facts.get(Slot(row, layer(key.kind), (), Facet.EXISTS))
            != Known(value=True)
            for row in rows
        ):
            return self.hold(key, "incomplete_coverage")
        result = (
            self._existing(pin, rows, ensure)
            if pin
            else self._new(entity, rows, selection, ensure)
        )
        if isinstance(result, str):
            return self.hold(key, result)
        if result is None:
            self.allocations.append(entity)
        else:
            if result in self.aliases:
                return self.hold(key, "ambiguous_binding")
            self.aliases[result] = entity
            if isinstance(result.resolver_identity, SegmentIdentity):
                self.segments[key] = Member(str(result.resolver_identity.logical_id))
        self.entities[key] = entity
        return None

    def _path(self, entity: Entity, path: Path) -> Path:
        for child in self.baseline.children:
            if child.entity == entity and path[: len(child.authored)] == child.authored:
                return (*child.stored, *path[len(child.authored) :])
        match path:
            case (Field("segments"), Member(alias), *_):
                segment = self.segments.get(Key("Segment", alias))
                if segment:
                    return (path[0], segment, *path[2:])
            case _:
                pass
        return path

    def _members(self, entity: Entity, path: Path, predicate: Predicate) -> Predicate:
        def resolve(member: Member) -> Member:
            stored = self._path(entity, (*path, member))[-1]
            return stored if isinstance(stored, Member) else member

        match predicate:
            case Contains(Member() as m) | Excludes(Member() as m) | First(m) | Last(m):
                return replace(predicate, member=resolve(m))
            case ExactMembers(items):
                return ExactMembers(
                    tuple(resolve(m) if isinstance(m, Member) else m for m in items)
                )
            case Precedes(left, right):
                return replace(predicate, before=resolve(left), after=resolve(right))
            case _:
                return predicate

    def _occupied(self, entity: Entity, name: str) -> bool:
        _, kind = _population(entity.key.kind)
        for subject in self.subjects:
            if isinstance(subject, External):
                if (
                    isinstance(subject.resolver_identity, kind)
                    and self.aliases.get(subject) != entity
                    and name_matches(subject.resolver_identity, name, exact=False)
                ):
                    return True
            elif subject != entity and subject.key.kind == entity.key.kind:
                value = self.graph.facts.get(
                    Slot(subject, layer(entity.key.kind), (Field("name"),), Facet.VALUE)
                )
                if (
                    not isinstance(value, Known)
                    or not isinstance(value.value, str)
                    or value.value.lower() == name.lower()
                ):
                    return True
        return False

    def check_names(self) -> None:
        for claim in self.intent.claims:
            key = claim.address.owner
            if (
                claim.address.path != (Field("name"),)
                or key not in self.entities
                or not isinstance(claim.predicate, Equals)
                or not isinstance(claim.predicate.value, str)
            ):
                continue
            name = claim.predicate.value
            entity = self.entities[key]
            if self._occupied(entity, name) or any(
                other.address.owner.kind == key.kind
                and other.address.owner != key
                and other.address.path == claim.address.path
                and isinstance(other.predicate, Equals)
                and isinstance(other.predicate.value, str)
                and other.predicate.value.lower() == name.lower()
                for other in self.intent.claims
            ):
                self.hold(key, "name_collision")
                if entity in self.allocations:
                    self.allocations.remove(entity)
                    del self.entities[key]

    def locate(self, claim: Claim) -> BoundClaim | None:
        key = claim.address.owner
        entity = self.entities.get(key)
        target = referenced_key(claim)
        if target and target not in self.entities:
            self.hold(target, "missing_target")
            return None
        if not entity:
            return None
        if target and isinstance(claim.predicate, Equals):
            claim = replace(claim, predicate=Equals(self.entities[target]))
        elif self.baseline.children:
            claim = replace(
                claim,
                predicate=self._members(entity, claim.address.path, claim.predicate),
            )
        slot = bind(claim.address, entity, layer(key.kind))
        return BoundClaim(replace(slot, path=self._path(entity, slot.path)), claim)


def align(intent: Intent, observed: Graph, baseline: Baseline) -> Alignment:
    """Pin every claimed generation before comparing any of its fields."""
    subjects = frozenset(
        s.owner for s in observed.facts if s.facet == Facet.EXISTS and not s.path
    )
    result = _Resolution(intent, observed, baseline, subjects)
    tenant = observed.tenant
    issues = (*intent.issues, *observed.issues)
    if (
        not intent.target
        or intent.target.connection != tenant.connection_key
        or baseline.tenant != tenant
        or any(s.tenant != tenant for s in subjects)
        or any(
            b.entity.tenant != tenant or b.external.tenant != tenant
            for b in (*baseline.bindings, *baseline.reviewed)
        )
    ):
        issues = (*issues, Issue("tenant_mismatch", (), (), ()))
    elif not any(i.blocking for i in issues):
        inventory = {item.key: item for item in intent.target.inventory}
        policies: dict[Key, Ensure] = {
            life.key: life.ensure for life in intent.lifecycle
        }
        keys = {
            *inventory,
            *policies,
            *(c.address.owner for c in intent.claims),
            *(b.entity.key for b in baseline.bindings),
            *(e.key for e in baseline.pending),
        }
        pinned = {b.entity.key for b in baseline.bindings}
        for key in sorted(keys, key=lambda k: (k not in pinned, k)):
            result.resolve(key, policies.get(key, "existing"), inventory.get(key))
        result.check_names()
    claims = tuple(bound for c in intent.claims if (bound := result.locate(c)))
    return Alignment(
        claims,
        MappingProxyType(result.aliases),
        tuple(result.allocations),
        subjects.difference(result.aliases, result.entities.values()),
        tuple(result.proposals),
        (*issues, *result.issues),
    )


def bound_graph(graph: Graph, alignment: Alignment) -> Graph:
    """Use one generation consistently across indexes, facts and derivation inputs."""
    aliases = alignment.aliases
    if not aliases:
        return graph

    def subject(owner: Subject) -> Subject:
        return aliases.get(owner, owner) if isinstance(owner, External) else owner

    def slot(source: Slot) -> Slot:
        return replace(source, owner=subject(source.owner))

    return replace(
        graph,
        facts={
            slot(s): Known(subject(v.value))
            if isinstance(v, Known) and isinstance(v.value, External)
            else v
            for s, v in graph.facts.items()
        },
        collections={
            slot(s): tuple(map(slot, rows)) for s, rows in graph.collections.items()
        },
        relations=tuple(
            replace(
                r,
                source=slot(r.source),
                target=subject(r.target)
                if isinstance(r.target, External)
                else r.target,
            )
            for r in graph.relations
        ),
        derivations={
            slot(s): replace(d, inputs=tuple(map(slot, d.inputs)))
            for s, d in graph.derivations.items()
        },
    )
