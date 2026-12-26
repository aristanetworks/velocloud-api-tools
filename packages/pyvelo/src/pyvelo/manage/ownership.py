"""Ownership markers, used inside `Annotated` on user-model fields.

Granular: each field owned separately; the default for nested models.
Atomic: owned and replaced whole; the default for unions, unkeyed lists and scalars.
Tagged(key): a union of models told apart by their field *key*; each field of the
    member a value takes owned separately.
KeyedMap: entries keyed by identity, the collection owned whole; the default for dicts.
Set: members, owned whole.
Ordered(key): a keyed list where position matters, owned whole in file order.
Ref(kind): a reference by name to another resource.
KeysOf: the keys must exist in another resource's map; cascade removes them with it.
CreateOnly: fixed after creation.
OwnedWhenStated: owned while the files state it; absent, the VCO's value is kept.
TakesOver(inherited): each key is a unit stated whole either here, taken over, or in
    the map at *inherited*, inherited; a move between the two is one change.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final, Literal, TypeIs, get_args

from pyvelo.core.json import Json

type Kind = Literal["AddressGroup", "ServiceGroup", "Profile", "Edge"]
type ObjectGroupKind = Literal["AddressGroup", "ServiceGroup"]
_OBJECT_GROUP_KINDS: Final[frozenset[str]] = frozenset(
    get_args(ObjectGroupKind.__value__)
)


def is_object_group(kind: Kind) -> TypeIs[ObjectGroupKind]:
    """Whether *kind* is an enterprise object group, read from one object row."""
    return kind in _OBJECT_GROUP_KINDS


@dataclass(frozen=True)
class Granular:
    """Each field owned separately."""


@dataclass(frozen=True)
class Atomic:
    """Owned and replaced whole."""


@dataclass(frozen=True)
class Tagged:
    """A union of models told apart by the field *key*; each field owned separately."""

    key: str


@dataclass(frozen=True)
class KeyedMap:
    """Entries keyed by identity; the collection owned whole."""


@dataclass(frozen=True)
class Set:
    """Members, owned whole."""


@dataclass(frozen=True)
class Ordered:
    """Entries keyed by the field *key*, owned whole in file order."""

    key: str


@dataclass(frozen=True)
class CreateOnly:
    """Fixed after creation."""


@dataclass(frozen=True)
class OwnedWhenStated:
    """Owned while the files state it; absent, the VCO's value is kept, not compared."""

    unset: tuple[str, Json] | None = None
    """The one leaf the VCO holds where nobody set the field; stating the field over it
    is a change, not a conflict."""


@dataclass(frozen=True)
class Ref:
    """A reference by name to a resource of *kind*."""

    kind: Kind


@dataclass(frozen=True)
class KeysOf:
    """Keys of the map at *path* in the resource that the top-level field *via* names.

    With *cascade*, a write of the target that removes a key also removes each
    referrer's entry for it (the VCO does this for edge VLAN rows).
    """

    via: str
    path: tuple[str, ...]
    cascade: bool = False


@dataclass(frozen=True)
class TakesOver:
    """Each key is a unit taken over from the map at *inherited* in the resource."""

    inherited: tuple[str, ...]


type Shape = Granular | Atomic | Tagged | KeyedMap | Set | Ordered | CreateOnly
_SHAPES: Final[tuple[type[Shape], ...]] = get_args(Shape.__value__)


def is_shape(mark: object) -> TypeIs[Shape]:
    """Whether *mark* is one of the shape markers."""
    return isinstance(mark, _SHAPES)


def owned_when_stated(marks: Iterable[object]) -> bool:
    """Whether *marks* include `OwnedWhenStated`."""
    return any(isinstance(mark, OwnedWhenStated) for mark in marks)
