"""Immutable domain values and evidence of what is known about them."""

from collections.abc import Hashable
from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv4Network

from pyvelo.config.compiler.issues import EvidenceId, ProofId
from pyvelo.config.compiler.keys import Key, Member, Subject

type Value = (
    bool
    | int
    | float
    | str
    | IPv4Network
    | IPv4Interface
    | Member
    | Key
    | Subject
    | tuple[Value, ...]
    | frozenset[Value]
)


def value_key(value: Value) -> Hashable:
    """Keep type distinctions when hashing and comparing nested values."""
    if isinstance(value, tuple):
        return tuple(value_key(item) for item in value)
    if isinstance(value, frozenset):
        return frozenset(value_key(item) for item in value)
    return type(value), value


def same_value(left: Value, right: Value) -> bool:
    """Whether two values agree in both content and type."""
    return value_key(left) == value_key(right)


@dataclass(frozen=True, slots=True)
class TypedValue:
    """Compare typed values without numeric coercion."""

    value: Value = field(compare=False)
    _key: Hashable = field(init=False, repr=False)

    def __post_init__(self) -> None:
        """Include nested type information in equality."""
        object.__setattr__(self, "_key", value_key(self.value))


@dataclass(frozen=True, slots=True)
class Known(TypedValue):
    """A value supported by the reading."""


@dataclass(frozen=True, slots=True)
class Absent:
    """A proven absence."""

    proof: ProofId


@dataclass(frozen=True, slots=True)
class Unknown:
    """Insufficient information to decide presence or absence."""

    reason: str


@dataclass(frozen=True, slots=True)
class Inconsistent:
    """Conflicting observations."""

    evidence: tuple[EvidenceId, ...]


type Fact = Known | Absent | Unknown | Inconsistent
