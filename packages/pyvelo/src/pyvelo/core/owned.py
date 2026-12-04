"""``Owned``: what an inheritable field holds on the edge layer, and its encodings."""

# layers imports this module, and the group checks import layers when they run.
# pyright: reportImportCycles=false, reportPrivateUsage=false

from __future__ import annotations

import copy
import functools
from dataclasses import dataclass
from typing import (
    TYPE_CHECKING,
    Any,
    ClassVar,
    override,
)

from pydantic import MISSING

if TYPE_CHECKING:
    from collections.abc import Callable

    from .base import VcoModel
    from .layers import Layered


@dataclass(frozen=True)
class ByPresence:
    """Encoding: a value is local when its key is present and not ``null``.

    ``false``, ``0``, ``{}`` and ``[]`` count as present.
    """


@dataclass(frozen=True)
class ByFlag:
    """Encoding: an object is local when it is present and its flag *flag* is true.

    *inherit_as* makes the object a path that persists a reset keeps (for
    instance ``{override: false, affinity: []}``); without it, inheriting
    omits the object. *presence_wins* records that the backend composer
    selects a present edge object without checking the flag.
    """

    flag: str
    inherit_as: Callable[[], object] | None = None
    presence_wins: bool = False


type Encoding = ByPresence | ByFlag


@dataclass(frozen=True)
class MemberOf:
    """Annotated marker: this ``Inheritable`` field is a member of a coupled group.

    The group is the one named *group*.

    Usage: ``Annotated[Inheritable[bool], ByPresence(), MemberOf("stateful"),
    Default(False)]``. The group is declared once on the class with an
    ``OwnedGroup``.
    """

    group: str


_WRITTEN_IN_A_DRAFT = (
    "{name}() writes an owned place in a draft; a model instance is read-only: "
    "write it in a pyvelo.engine.draft.edit block"
)
_READ_IN_A_VIEW = (
    "{name} is read on a view: the field's encoding decides it, and a model "
    "instance holds only what is stored; read it through pyvelo.engine.views.view"
)


class Owned[T]:
    """What an ``Inheritable[T]`` field holds on the edge layer.

    *stored* is what the edge layer holds at the key: a value, ``None`` for a
    stored ``null``, or ``MISSING`` when the key is absent.
    """

    stored: T | None | MISSING
    _field: str

    def __init__(self, stored: T | None | MISSING = MISSING) -> None:
        """An ``Owned`` no model holds yet; *stored* is ``MISSING`` unless given."""
        self.stored = stored
        self._field = ""

    def _attach(self, field: str) -> None:
        if not self._field:
            self._field = field

    @property
    def is_local(self) -> bool:
        """Whether *stored* overrides the profile; only a view or a draft node knows."""
        raise TypeError(_READ_IN_A_VIEW.format(name="is_local"))

    @property
    def local(self) -> T | MISSING:
        """*stored* when it is local; only a view or a draft node knows."""
        raise TypeError(_READ_IN_A_VIEW.format(name="local"))

    def set_local(self, value: T) -> None:
        """Make the place local with *value*; only a draft node can."""
        del value
        raise TypeError(_WRITTEN_IN_A_DRAFT.format(name="set_local"))

    def inherit(self) -> None:
        """Return the place to inheriting; only a draft node can."""
        raise TypeError(_WRITTEN_IN_A_DRAFT.format(name="inherit"))

    def localize(self) -> T:
        """Copy the profile's value in as local; only a draft node can."""
        raise TypeError(_WRITTEN_IN_A_DRAFT.format(name="localize"))

    def __deepcopy__(self, memo: dict[int, Any]) -> Owned[T]:
        """A copy of *stored* in an ``Owned`` that belongs to no model."""
        # The copy belongs to no model until the model that holds it attaches it.
        return Owned(copy.deepcopy(self.stored, memo))

    def __bool__(self) -> bool:
        """Raise ``TypeError``: an ``Owned`` is not a condition.

        The message names what to read instead: ``local``, ``stored`` or ``is_local``.
        """
        key = f" ({self._field})" if self._field else ""
        raise TypeError(
            f"an Owned{key} is not a condition: it holds what the edge stores "
            "at the key, and a test of it would be true whatever that is, "
            "and a comparison with a plain value is always False. Read "
            ".local (the edge's own value, MISSING when it inherits), "
            ".stored (what the key holds) or .is_local (whether the edge "
            "overrides the profile)"
        )

    @override
    def __eq__(self, other: object) -> bool:
        return isinstance(other, Owned) and self.stored == other.stored  # pyright: ignore[reportUnknownMemberType]

    __hash__: ClassVar[None] = None  # pyright: ignore[reportIncompatibleMethodOverride]

    @override
    def __repr__(self) -> str:
        return f"Owned({self.stored!r})"


def unwrap(value: object) -> object:
    """What a field's value holds: an ``Owned``'s ``stored``, anything else as it is.

    A walk that reads field values from a model instance reads through this,
    as one that reads field types goes through ``layers.field_kind``. What an
    ``Owned`` stores is ``MISSING`` when the edge stores nothing.
    """
    if isinstance(value, Owned):
        stored: object = value.stored  # pyright: ignore[reportUnknownMemberType]
        return stored
    return value


# ---------------------------------------------------------------------------
# Coupled groups
# ---------------------------------------------------------------------------


class OwnedGroup:
    """A coupled group on a ``Layered`` class: its members change owner together."""

    def __init__(self, name: str, *, anchor: str, bundle: type[VcoModel]) -> None:
        """The group *name*, its *anchor* member and its *bundle* model."""
        self.name: str = name
        self.anchor: str = anchor
        self.bundle: type[VcoModel] = bundle
        self.attribute: str = name

    def __set_name__(self, owner: type, name: str) -> None:
        """Keep the class attribute's name, which the handle's messages use."""
        self.attribute = name

    def members(self, cls: type[Layered[Any]]) -> tuple[str, ...]:
        """The python names of the members in *cls*, in declaration order."""
        from .layers import field_kind  # noqa: PLC0415 (layers imports this module)

        return tuple(
            name
            for name, info in cls.model_fields.items()
            if any(
                isinstance(m, MemberOf) and m.group == self.name
                for m in field_kind(info).metadata
            )
        )


@functools.cache
def groups_of(cls: type) -> dict[str, OwnedGroup]:
    """The groups declared on *cls* and its bases, by name."""
    found: dict[str, OwnedGroup] = {}
    for klass in reversed(cls.__mro__):
        for value in vars(klass).values():
            if isinstance(value, OwnedGroup):
                found[value.name] = value
    return found


def check_groups(cls: type[Layered[Any]]) -> None:
    """Check the groups of *cls*.

    ``TypeError`` for the first declaration that is wrong.
    """
    from .layers import Kind, field_kind  # noqa: PLC0415 (layers imports this module)

    groups = groups_of(cls)
    members: dict[str, list[str]] = {name: [] for name in groups}
    for name, info in cls.model_fields.items():
        for marker in field_kind(info).metadata:
            if not isinstance(marker, MemberOf):
                continue
            if field_kind(info).kind is not Kind.INHERITABLE:
                raise TypeError(
                    f"{cls.__name__}.{name}: MemberOf marks an Inheritable field, "
                    "the only kind that is owned by the edge or inherited"
                )
            if marker.group not in groups:
                raise TypeError(
                    f"{cls.__name__}.{name}: MemberOf({marker.group!r}) names a "
                    "group the class does not declare; declare it with "
                    f"{marker.group}: ClassVar[OwnedGroup] = "
                    f'OwnedGroup("{marker.group}", anchor=..., bundle=...)'
                )
            members[marker.group].append(name)
    for group in groups.values():
        named = members[group.name]
        anchor = cls.model_fields.get(group.anchor)
        if anchor is None or group.anchor not in named:
            raise TypeError(
                f"{cls.__name__}: the anchor {group.anchor!r} of the group "
                f"{group.name!r} is not an Inheritable field marked "
                f"MemberOf({group.name!r}); the anchor is one of the members"
            )
        bundle_fields = set(group.bundle.model_fields)
        if bundle_fields != set(named):
            missing = sorted(set(named) - bundle_fields)
            extra = sorted(bundle_fields - set(named))
            raise TypeError(
                f"{cls.__name__}: the bundle {group.bundle.__name__} of the group "
                f"{group.name!r} has the fields of its members and no others"
                + (f"; it lacks {missing}" if missing else "")
                + (f"; it has {extra} too" if extra else "")
            )


def item_identity(
    item: object, paths: tuple[str, ...], alt: str | None
) -> tuple[str, object]:
    """What names *item* in its list: its alt key, else its key.

    The alt key names it if the list has one and it has a value.
    """
    if alt is not None:
        found = item_value_at(item, alt)
        if found not in (None, MISSING):
            return ("alt", found)
    return ("key", tuple(item_value_at(item, path) for path in paths))


def item_value_at(item: object, path: str) -> object:
    """The value at the dotted python *path* in *item*; ``None`` past an absent step."""
    value = item
    for part in path.split("."):
        value = getattr(value, part, None)
    return value
