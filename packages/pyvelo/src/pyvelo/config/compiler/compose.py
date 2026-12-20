"""Merge a complete workspace without depending on traversal or declaration order."""

from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from graphlib import CycleError, TopologicalSorter
from itertools import chain, pairwise

from pydantic import MISSING

from pyvelo.config.compiler.claims import (
    Claim,
    Contains,
    ExactMembers,
    Excludes,
    First,
    Last,
    Precedes,
    Predicate,
    expand,
    referenced_key,
)
from pyvelo.config.compiler.features.inputs import (
    Authority,
    Ensure,
    Part,
    Selector,
    TargetPart,
    parse_part,
)
from pyvelo.config.compiler.issues import Issue, IssueCode, Origin
from pyvelo.config.compiler.keys import Address, Facet, Key, Member
from pyvelo.config.compiler.source import Manifest, SourceDoc


@dataclass(frozen=True, slots=True)
class Selection:
    """Reference access to one existing resource."""

    key: Key
    selector: Selector
    origin: Origin


@dataclass(frozen=True, slots=True)
class Workspace:
    """The target and its typed inventory."""

    key: str
    connection: str
    enterprise: str
    inventory: tuple[Selection, ...]
    origin: Origin


@dataclass(frozen=True, slots=True)
class Lifecycle:
    """The resolved existence policy for a resource."""

    key: Key
    ensure: Ensure
    origins: tuple[Origin, ...]


@dataclass(frozen=True, slots=True)
class Scope:
    """The authority conferred on the union of one resource's parts."""

    key: Key
    authority: Authority
    origins: tuple[Origin, ...]


@dataclass(frozen=True, slots=True)
class Intent:
    """Claims and outstanding issues for a single source revision."""

    target: Workspace | None
    manifest_digest: str
    claims: tuple[Claim, ...]
    authorities: tuple[Scope, ...]
    lifecycle: tuple[Lifecycle, ...]
    issues: tuple[Issue, ...]


def origins(values: Iterable[Origin]) -> tuple[Origin, ...]:
    """Deduplicate and order witnesses by their original positions."""
    return tuple(
        sorted(set(values), key=lambda o: (o.file, o.document, o.line, o.column))
    )


def _workspace(header: TargetPart, source: SourceDoc) -> Workspace:
    selected: list[Selection] = []
    target = header.spec
    if target.inventory is not MISSING:
        for kind, entries in sorted(target.inventory.items()):
            for alias, selector in sorted(entries.items()):
                at = source.origin(("spec", "inventory", kind, alias, "name"))
                selected.append(Selection(Key(kind, alias), selector, at))
    return Workspace(
        header.key,
        target.connection,
        target.enterprise,
        tuple(selected),
        source.origin(("key",)),
    )


def _conflict(code: IssueCode, claims: Sequence[Claim]) -> Issue:
    return Issue(
        code,
        tuple(dict.fromkeys(c.address for c in claims)),
        (),
        origins(o for c in claims for o in c.origins),
    )


def merge_claims(claims: Iterable[Claim]) -> tuple[Claim, ...]:
    """Union the origins of identical constraints, retaining independent facets."""
    grouped: dict[tuple[Address, Predicate], list[Origin]] = defaultdict(list)
    moves: dict[tuple[Address, Predicate], bool | None] = {}
    for claim in claims:
        key = claim.address, claim.predicate
        if isinstance(claim.predicate, Precedes):
            move = claim.predicate.move_after
            if moves.setdefault(key, move) != move:
                moves[key] = None
        grouped[key].extend(claim.origins)
    return tuple(
        Claim(
            address,
            replace(predicate, move_after=moves[address, predicate])
            if isinstance(predicate, Precedes)
            else predicate,
            origins(locations),
        )
        for (address, predicate), locations in grouped.items()
    )


def _membership(claims: Sequence[Claim]) -> Iterator[Issue]:
    exact = [c for c in claims if isinstance(c.predicate, ExactMembers)]
    if len(exact) > 1:
        yield _conflict("disagreement", exact)
    included = {
        c.predicate.member: c for c in claims if isinstance(c.predicate, Contains)
    }
    excluded = {
        c.predicate.member: c for c in claims if isinstance(c.predicate, Excludes)
    }
    for member, claim in included.items():
        if member in excluded:
            yield _conflict("disagreement", (claim, excluded[member]))
    for scope in exact:
        if isinstance(scope.predicate, ExactMembers):
            members = set(scope.predicate.members)
            for member, claim in chain(included.items(), excluded.items()):
                if (member in members) != isinstance(claim.predicate, Contains):
                    yield _conflict("disagreement", (scope, claim))


def position_members(predicate: Predicate) -> tuple[Member, ...]:
    """List the members addressed by one order constraint."""
    match predicate:
        case First(member) | Last(member):
            return (member,)
        case Precedes(before, after):
            return before, after
        case _:
            return ()


def position_matches(predicate: Predicate, positions: dict[Member, int]) -> bool:
    """Check a placement in one scoped order."""
    if any(member not in positions for member in position_members(predicate)):
        return False
    match predicate:
        case First(member):
            return positions[member] == 0
        case Last(member):
            return positions[member] == len(positions) - 1
        case Precedes(before, after):
            return positions[before] < positions[after]
        case _:
            return False


def _order_conflicts(
    claims: Sequence[Claim], membership: Sequence[Claim]
) -> Iterator[Issue]:
    removed = {
        c.predicate.member: c for c in membership if isinstance(c.predicate, Excludes)
    }
    for claim in claims:
        for key in position_members(claim.predicate):
            if key in removed:
                yield _conflict("position_conflict", (claim, removed[key]))
    for scope in membership:
        if isinstance(scope.predicate, ExactMembers):
            positions = {
                m: i
                for i, m in enumerate(scope.predicate.members)
                if isinstance(m, Member)
            }
            for claim in claims:
                if not position_matches(claim.predicate, positions):
                    yield _conflict("position_conflict", (claim, scope))
            return
    yield from _relative_order(claims, membership)


def _relative_order(
    claims: Sequence[Claim], membership: Sequence[Claim]
) -> Iterator[Issue]:
    participants = {
        c.predicate.member: c
        for c in membership
        if isinstance(c.predicate, Contains) and isinstance(c.predicate.member, Member)
    }
    participants.update((m, c) for c in claims for m in position_members(c.predicate))
    starts = {c.predicate.member: c for c in claims if isinstance(c.predicate, First)}
    ends = {c.predicate.member: c for c in claims if isinstance(c.predicate, Last)}
    for endpoints in (starts, ends):
        if len(endpoints) > 1:
            yield _conflict("position_conflict", tuple(endpoints.values()))
            return
    edges = {c.predicate: c for c in claims if isinstance(c.predicate, Precedes)}
    for key, first in starts.items():
        for other, witness in participants.items():
            if other != key:
                if key in ends:
                    yield _conflict("position_conflict", (first, ends[key], witness))
                    return
                edges.setdefault(Precedes(key, other), first)
    for key, last in ends.items():
        for other in participants:
            if other != key:
                edges.setdefault(Precedes(other, key), last)
    yield from _cycles(edges)


def _cycles(edges: dict[Precedes, Claim]) -> Iterator[Issue]:
    order = TopologicalSorter[Member]()
    for edge in edges:
        order.add(edge.after, edge.before)
    try:
        order.prepare()
    except CycleError as error:
        cycle: list[Member] = error.args[1]
        witnesses = [edges[Precedes(a, b)] for a, b in pairwise(cycle)]
        yield _conflict("position_conflict", witnesses)


def by_address(claims: Iterable[Claim]) -> dict[Address, list[Claim]]:
    """Index independent constraints on the same semantic facet."""
    slots: dict[Address, list[Claim]] = defaultdict(list)
    for claim in claims:
        slots[claim.address].append(claim)
    return slots


def conflicts(claims: Sequence[Claim]) -> Iterator[Issue]:
    """Check the combined predicates after merging equal contributors."""
    slots = by_address(claims)
    for address, group in slots.items():
        if address.facet == Facet.MEMBER:
            yield from _membership(group)
        elif address.facet == Facet.ORDER:
            collection = Address(address.owner, address.path, Facet.MEMBER)
            yield from _order_conflicts(group, slots.get(collection, ()))
        elif len(group) > 1:
            yield _conflict("disagreement", group)


@dataclass(frozen=True, slots=True)
class _Contribution:
    source: SourceDoc
    claims: tuple[Claim, ...]
    ensure: Ensure | MISSING
    authority: Authority | MISSING

    def origin(self, field: str) -> Origin:
        return self.source.origin((field,))


def _policies(
    key: Key, parts: Sequence[_Contribution], issues: list[Issue]
) -> tuple[Lifecycle, Scope]:
    stated = [p for p in parts if p.ensure is not MISSING]
    owners = [p for p in parts if p.authority == "complete"]
    defaults = origins(p.origin("key") for p in parts)
    decisions = origins(p.origin("ensure") for p in stated)
    grants = origins(p.origin("authority") for p in owners)
    address = Address(key, (), Facet.EXISTS)
    if len(stated) > 1:
        issues.append(Issue("lifecycle_conflict", (address,), (), decisions))
    if len(owners) > 1:
        issues.append(Issue("authority_conflict", (address,), (), grants))
    ensure = stated[0].ensure if len(stated) == 1 else MISSING
    if ensure == "absent":
        other = [
            p.origin("key")
            for p in parts
            if p is not stated[0] and (p.authority == "complete" or p.claims)
        ]
        if other:
            issues.append(
                Issue(
                    "lifecycle_conflict", (address,), (), origins((*decisions, *other))
                )
            )
    life = Lifecycle(
        key, "existing" if ensure is MISSING else ensure, decisions or defaults
    )
    scope = Scope(key, "complete" if owners else "partial", grants or defaults)
    return life, scope


def _references(
    claims: Sequence[Claim], target: Workspace, lifecycle: Sequence[Lifecycle]
) -> Iterator[Issue]:
    available = {item.key for item in target.inventory}
    retired = {life.key: life.origins for life in lifecycle if life.ensure == "absent"}
    available.update(life.key for life in lifecycle)
    for claim in claims:
        key = referenced_key(claim)
        if key is not None and (key not in available or key in retired):
            locations = origins((*claim.origins, *retired.get(key, ())))
            yield Issue("missing_target", (claim.address,), (), locations)


def compose(parts: Sequence[Part], manifest: Manifest) -> Intent:
    """Index all declarations before checking references and merging their claims."""
    ordered = sorted(parts, key=lambda p: (p.source.file, p.source.document))
    verified = [parse_part(doc) for doc in manifest.documents]
    if ordered != verified:
        issue = Issue("manifest_mismatch", (), (), ())
        return Intent(None, manifest.digest, (), (), (), (issue,))
    targets: list[Workspace] = []
    groups: dict[Key, list[_Contribution]] = defaultdict(list)
    ids: dict[tuple[Key, str], list[Origin]] = defaultdict(list)
    for part in verified:
        header = part.header
        if isinstance(header, TargetPart):
            targets.append(_workspace(header, part.source))
            continue
        key = Key(header.kind, header.key)
        groups[key].append(
            _Contribution(part.source, expand(part), header.ensure, header.authority)
        )
        ids[key, header.part].append(
            part.source.origin(
                ("part",) if "part" in header.model_fields_set else ("key",)
            )
        )
    if len(targets) != 1:
        issue = Issue("target_count", (), (), origins(t.origin for t in targets))
        return Intent(None, manifest.digest, (), (), (), (issue,))
    (target,) = targets
    issues = [
        Issue("duplicate_part", (), (), origins(locations))
        for locations in ids.values()
        if len(locations) > 1
    ]
    lifecycle: list[Lifecycle] = []
    authorities: list[Scope] = []
    for key, contributors in sorted(groups.items()):
        life, scope = _policies(key, contributors, issues)
        lifecycle.append(life)
        authorities.append(scope)
    claims = merge_claims(
        c for key in sorted(groups) for part in groups[key] for c in part.claims
    )
    issues.extend(conflicts(claims))
    issues.extend(_references(claims, target, lifecycle))
    return Intent(
        target,
        manifest.digest,
        claims,
        tuple(authorities),
        tuple(lifecycle),
        tuple(issues),
    )
