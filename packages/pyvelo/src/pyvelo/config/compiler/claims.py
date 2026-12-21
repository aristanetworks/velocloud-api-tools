"""Translate explicitly authored fields into independent, attributed constraints."""

from dataclasses import dataclass, field
from ipaddress import IPv4Network
from typing import Protocol

from pyvelo.config.compiler.issues import Origin
from pyvelo.config.compiler.keys import Address, Field, Key, Member
from pyvelo.config.compiler.values import TypedValue


@dataclass(frozen=True, slots=True)
class Equals(TypedValue):
    """Require an authored scalar or symbolic reference."""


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


def negative(predicate: Predicate) -> bool:
    """Whether a contribution only requires removals."""
    return isinstance(predicate, Excludes) or predicate == ExactMembers(())


def referenced_key(claim: Claim) -> Key | None:
    """Include the segment needed to locate a purely negative contribution."""
    match claim.predicate:
        case Equals(Key() as key) | Contains(Key() as key):
            return key
        case _:
            if negative(claim.predicate):
                match claim.address.path:
                    case (Field("segments"), Member(segment), *_):
                        return Key("Segment", segment)
                    case _:
                        return None
            return None


class Part(Protocol):
    """A validated document that contributes independent claims."""

    def expand(self) -> tuple[Claim, ...]:
        """Collect the claims authored by this part."""
        ...


def expand(part: Part) -> tuple[Claim, ...]:
    """Compile a single part without acquiring fields from sibling parts."""
    return part.expand()
