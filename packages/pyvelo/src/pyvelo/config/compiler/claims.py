"""Translate explicitly authored fields into independent, attributed constraints."""

from collections.abc import Iterator
from dataclasses import dataclass, field
from ipaddress import IPv4Network

from pydantic import MISSING

from pyvelo.config.compiler.features.inputs import (
    After,
    Before,
    EdgePart,
    Entries,
    ExactRules,
    ExactSet,
    GroupPart,
    Part,
    Position,
    ProfilePart,
    Remove,
    Rule,
    RuleEdits,
    TargetPart,
)
from pyvelo.config.compiler.issues import Origin
from pyvelo.config.compiler.keys import Address, Facet, Field, Key, Member, Path, Symbol
from pyvelo.config.compiler.source import SourceDoc
from pyvelo.config.compiler.values import Value
from pyvelo.config.yaml import YamlPath


@dataclass(frozen=True, slots=True)
class Equals:
    """Require an authored scalar or symbolic reference."""

    value: Value


@dataclass(frozen=True, slots=True)
class Missing:
    """Require explicit absence."""


type Item = Member | IPv4Network | str | Key


@dataclass(frozen=True, slots=True)
class Contains:
    """Require one collection member."""

    member: Item


@dataclass(frozen=True, slots=True)
class Excludes:
    """Require one member to be absent."""

    member: Item


@dataclass(frozen=True, slots=True)
class ExactMembers:
    """The entire membership, in authored order for a sequence."""

    members: tuple[Item, ...]


@dataclass(frozen=True, slots=True)
class Precedes:
    """A relative order within a single list."""

    before: Member
    after: Member
    move_after: bool | None = field(default=False, compare=False)


@dataclass(frozen=True, slots=True)
class First:
    """Require the leading position."""

    member: Member


@dataclass(frozen=True, slots=True)
class Last:
    """Require the trailing position."""

    member: Member


type Order = Precedes | First | Last
type Predicate = Equals | Missing | Contains | Excludes | ExactMembers | Order


@dataclass(frozen=True, slots=True)
class Claim:
    """One requirement with every source that states it."""

    address: Address
    predicate: Predicate
    origins: tuple[Origin, ...]


def _position(key: Member, position: Position) -> Order:
    match position:
        case Before(before=anchor):
            return Precedes(key, Member(anchor))
        case After(after=anchor):
            return Precedes(Member(anchor), key, move_after=True)
        case "first":
            return First(key)
        case "last":
            return Last(key)


@dataclass(frozen=True, slots=True)
class _Scope:
    source: SourceDoc
    owner: Key
    path: Path = ()
    at: YamlPath = ()

    def claim(self, facet: Facet, predicate: Predicate, *location: str | int) -> Claim:
        origin = self.source.origin((*self.at, *location))
        return Claim(Address(self.owner, self.path, facet), predicate, (origin,))

    def child(self, path: Path, *location: str | int) -> "_Scope":
        return _Scope(self.source, self.owner, self.path + path, (*self.at, *location))

    def field(self, name: Symbol) -> "_Scope":
        return self.child((Field(name),), name)


def _entries[T: (str, IPv4Network)](
    scope: _Scope, entries: Entries[T]
) -> Iterator[Claim]:
    if isinstance(entries, ExactSet):
        yield scope.claim(
            Facet.MEMBER, ExactMembers(tuple(sorted(set(entries.exact)))), "exact"
        )
        return
    if entries.include is not MISSING:
        for index, value in enumerate(entries.include):
            yield scope.claim(Facet.MEMBER, Contains(value), "include", index)
    if entries.exclude is not MISSING:
        for index, value in enumerate(entries.exclude):
            yield scope.claim(Facet.MEMBER, Excludes(value), "exclude", index)


def _rule(scope: _Scope, rule: Rule) -> Iterator[Claim]:
    if rule.name is not MISSING:
        yield scope.field("name").claim(Facet.VALUE, Equals(rule.name))
    if rule.action is not MISSING:
        yield scope.field("action").claim(Facet.VALUE, Equals(rule.action))
    if rule.match is not MISSING:
        match = scope.field("match")
        if rule.match.family is not MISSING:
            yield match.field("family").claim(Facet.VALUE, Equals(rule.match.family))
        if rule.match.destination is not MISSING:
            target = Key("AddressGroup", rule.match.destination.address_group)
            yield (
                match.field("destination")
                .field("address_group")
                .claim(Facet.REFERENCE, Equals(target))
            )


def _outbound(scope: _Scope, rules: RuleEdits | ExactRules) -> Iterator[Claim]:
    if isinstance(rules, ExactRules):
        members = tuple(Member(row.key) for row in rules.exact)
        yield scope.claim(Facet.MEMBER, ExactMembers(members), "exact")
        for index, row in enumerate(rules.exact):
            yield from _rule(scope.child((Member(row.key),), "exact", index), row)
        return
    if rules.items is not MISSING:
        for key, item in rules.items.items():
            member = Member(key)
            if isinstance(item, Remove):
                yield scope.claim(
                    Facet.MEMBER, Excludes(member), "items", key, "ensure"
                )
            else:
                yield scope.claim(Facet.MEMBER, Contains(member), "items", key)
                yield from _rule(scope.child((member,), "items", key), item)
    if rules.position is not MISSING:
        for key, position in rules.position.items():
            yield scope.claim(
                Facet.ORDER, _position(Member(key), position), "position", key
            )


def _negative(predicate: Predicate) -> bool:
    return isinstance(predicate, Excludes) or predicate == ExactMembers(())


def referenced_key(claim: Claim) -> Key | None:
    """Include the segment needed to locate a purely negative contribution."""
    match claim.predicate:
        case Equals(Key() as key) | Contains(Key() as key):
            return key
        case _:
            if _negative(claim.predicate):
                match claim.address.path:
                    case (Field("segments"), Member(segment), *_):
                        return Key("Segment", segment)
                    case _:
                        return None
            return None


def _profile(scope: _Scope, header: ProfilePart) -> Iterator[Claim]:
    if header.spec.segments is MISSING:
        return
    segments = scope.field("segments")
    for key, segment in header.spec.segments.items():
        if segment.firewall is MISSING or segment.firewall.outbound is MISSING:
            continue
        firewall = segments.child((Member(key),), key).field("firewall")
        claims = tuple(_outbound(firewall.field("outbound"), segment.firewall.outbound))
        if any(not _negative(c.predicate) for c in claims):
            yield segments.claim(Facet.MEMBER, Contains(Key("Segment", key)), key)
        yield from claims


def _body(scope: _Scope, header: GroupPart | ProfilePart | EdgePart) -> Iterator[Claim]:
    if isinstance(header, GroupPart):
        if header.spec.name is not MISSING:
            yield scope.field("name").claim(Facet.VALUE, Equals(header.spec.name))
        if header.spec.addresses is not MISSING:
            yield from _entries(scope.field("addresses"), header.spec.addresses)
        if header.spec.domains is not MISSING:
            yield from _entries(scope.field("domains"), header.spec.domains)
    elif isinstance(header, ProfilePart):
        yield from _profile(scope, header)
    elif header.spec.vlans is not MISSING:
        for key, vlan in header.spec.vlans.items():
            row = scope.field("vlans").child((Member(key),), key)
            if vlan.address is not MISSING:
                yield row.field("address").claim(Facet.VALUE, Missing(), "state")
            if vlan.pool is not MISSING:
                yield row.field("pool").claim(Facet.VALUE, Missing(), "state")


def expand(part: Part) -> tuple[Claim, ...]:
    """Compile a single part without acquiring fields from sibling parts."""
    header = part.header
    if isinstance(header, TargetPart):
        return ()
    scope = _Scope(part.source, Key(header.kind, header.key))
    if header.ensure == "absent":
        return (scope.claim(Facet.EXISTS, Missing(), "ensure"),)
    claims: list[Claim] = []
    if header.ensure == "present":
        claims.append(scope.claim(Facet.EXISTS, Equals(value=True), "ensure"))
    claims.extend(_body(scope.child((), "spec"), header))
    return tuple(claims)
