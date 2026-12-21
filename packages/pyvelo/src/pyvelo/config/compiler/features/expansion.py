"""Walk the authored fields of a validated contribution."""

from abc import ABC, abstractmethod
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import ClassVar, Final, TypeIs, get_args, override

from pydantic import MISSING, BaseModel, ConfigDict

from pyvelo.config.compiler.claims import Claim, Contains, Equals, Predicate, negative
from pyvelo.config.compiler.keys import (
    Address,
    Facet,
    Field,
    Key,
    Kind,
    Member,
    Path,
    Symbol,
)
from pyvelo.config.compiler.source import SourceDoc
from pyvelo.config.yaml import YamlPath


@dataclass(frozen=True, slots=True)
class Scope:
    """A semantic address and the path to its authored value."""

    source: SourceDoc
    owner: Key
    path: Path = ()
    at: YamlPath = ()

    def claim(self, facet: Facet, predicate: Predicate, *location: str | int) -> Claim:
        """Cite the authored operation or value."""
        origin = self.source.origin((*self.at, *location))
        return Claim(Address(self.owner, self.path, facet), predicate, (origin,))

    def child(self, path: Path, *location: str | int) -> "Scope":
        """Descend through potentially distinct semantic and document paths."""
        return Scope(self.source, self.owner, self.path + path, (*self.at, *location))


class Input(BaseModel):
    """A closed, validated input shape."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        hide_input_in_errors=True,
    )


class Contribution(Input, ABC):
    """An input that can supply claims at its own address."""

    @abstractmethod
    def claims(self, scope: Scope) -> Iterator[Claim]:
        """Yield the requirements stated at this scope."""


@dataclass(frozen=True, slots=True)
class Reference:
    """The inventory kind of a scalar alias or collection key."""

    kind: Kind


type _Leaf = Input | str | float | IPv4Network

_SYMBOLS: Final[tuple[Symbol, ...]] = get_args(Symbol.__value__)


def _is_symbol(name: str) -> TypeIs[Symbol]:
    return name in _SYMBOLS


@dataclass(frozen=True, slots=True)
class _Property:
    field: Field
    reference: Reference | None

    def walk[K](
        self,
        parent: Scope,
        value: _Leaf | Mapping[K, _Leaf],
    ) -> Iterator[Claim]:
        scope = parent.child((self.field,), self.field.symbol)
        if isinstance(value, Mapping):
            for key, child in value.items():
                if not isinstance(key, str) or not isinstance(child, Contribution):
                    raise TypeError(
                        f"Unsupported keyed contribution for {self.field.symbol}"
                    )
                claims = tuple(child.claims(scope.child((Member(key),), key)))
                if self.reference and any(not negative(c.predicate) for c in claims):
                    yield scope.claim(
                        Facet.MEMBER, Contains(Key(self.reference.kind, key)), key
                    )
                yield from claims
        elif isinstance(value, Contribution):
            yield from value.claims(scope)
        elif self.reference and isinstance(value, str):
            yield scope.claim(Facet.REFERENCE, Equals(Key(self.reference.kind, value)))
        elif (
            isinstance(value, (str, int, float, IPv4Network)) and self.reference is None
        ):
            yield scope.claim(Facet.VALUE, Equals(value))
        else:
            raise TypeError(f"Unsupported contribution for {self.field.symbol}")


class Fields(Contribution):
    """Bind each declared field to a symbol from the closed address vocabulary."""

    keyed: ClassVar[bool] = False
    _properties: ClassVar[tuple[_Property, ...]]

    @classmethod
    @override
    def __pydantic_on_complete__(cls) -> None:
        properties: list[_Property] = []
        for name, info in cls.model_fields.items():
            if cls.keyed and name == "key":
                continue
            if not _is_symbol(name):
                raise ValueError(f"Unknown semantic field {name}")
            ref = next((m for m in info.metadata if isinstance(m, Reference)), None)
            properties.append(_Property(Field(name), ref))
        cls._properties = tuple(properties)

    @override
    def claims(self, scope: Scope) -> Iterator[Claim]:
        """Yield directly authored fields before descending into nested records."""
        values = dict(self)
        for prop in sorted(
            self._properties, key=lambda p: isinstance(values[p.field.symbol], Fields)
        ):
            name = prop.field.symbol
            if name in self.model_fields_set and values[name] is not MISSING:
                yield from prop.walk(scope, values[name])
