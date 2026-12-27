"""``Owned``: what an inheritable field holds on the edge layer.

Here too are the encodings that say how it is stored.

An edge layer may override a value its profile layer provides. ``Owned[T]``
keeps what the edge stores at the key, and whether that counts as an override
follows from the field's encoding, declared once on the field. Some keys change
ownership together (a coupled group, ``layers.OwnedGroup``).
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import (
    Any,
    ClassVar,
    override,
)

from pydantic import MISSING


@dataclass(frozen=True)
class ByPresence:
    """Encoding: a value is local when its key is present and not ``null``.

    ``false``, ``0``, ``{}`` and ``[]`` count as present.
    """


@dataclass(frozen=True)
class ByFlag:
    """Encoding: an object is local when it is present and its flag *flag* is true.

    *presence_wins* records that the backend composer
    selects a present edge object without checking the flag.
    """

    flag: str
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


class Owned[T]:
    """What an ``Inheritable[T]`` field holds on the edge layer.

    *stored* is what the edge layer holds at the key, parsed: a value,
    ``None`` for a stored JSON ``null``, or ``MISSING`` when the key is
    absent. *is_local* says whether that counts as the edge overriding the
    profile; *local* is *stored* then, and ``MISSING`` otherwise.

    A model of the edge layer tells each ``Owned`` it holds the field's name and
    encoding when it is validated, constructed or copied. A shallow copy of a
    model gets its own ``Owned`` values, which hold the same stored objects. An
    ``Owned`` that belongs to no model (one built by hand, or a deep copy of one
    taken from a model) reads *is_local* by presence.

    An ``Owned`` given as input to a model is copied, *stored* too, so the
    model does not hold the caller's object.
    """

    stored: T | None | MISSING
    _field: str
    _encoding: Encoding | None

    def __init__(self, stored: T | None | MISSING = MISSING) -> None:
        """An ``Owned`` no model holds yet; *stored* is ``MISSING`` unless given."""
        self.stored = stored
        self._field = ""
        self._encoding = None

    def _attach(self, field: str, encoding: Encoding | None) -> None:
        if self._field:
            # An Owned given to a second model stays the first model's.
            return
        self._field = field
        self._encoding = encoding

    @property
    def is_local(self) -> bool:
        """Whether *stored* counts as the edge overriding the profile.

        ``MISSING`` and ``None`` never do; on a ``ByFlag`` field the stored object's
        flag decides, and any other stored value does.
        """
        stored = self.stored
        if stored is MISSING or stored is None:
            return False
        encoding = self._encoding
        if isinstance(encoding, ByFlag):
            return bool(getattr(stored, encoding.flag, False))
        return True

    @property
    def local(self) -> T | MISSING:
        """*stored* when it is local (``is_local``), else ``MISSING``."""
        return self.stored if self.is_local else MISSING  # pyright: ignore[reportReturnType]

    def __deepcopy__(self, memo: dict[int, Any]) -> Owned[T]:
        """A copy of *stored* in an ``Owned`` that belongs to no model."""
        # The copy belongs to no model until the model that holds it attaches it.
        return Owned(copy.deepcopy(self.stored, memo))

    def __bool__(self) -> bool:
        """Raise ``TypeError``: an ``Owned`` is not a condition.

        The message names what to read instead: ``local``, ``stored``, ``is_local``
        or the effective view's value.
        """
        key = f" ({self._field})" if self._field else ""
        raise TypeError(
            f"an Owned{key} is not a condition: it holds what the edge stores "
            "at the key, and a test of it would be true whatever that is, "
            "and a comparison with a plain value is always False. Read "
            ".local (the edge's own value, MISSING when it inherits), "
            ".stored (what the key holds) or .is_local (whether the edge "
            "overrides the profile); the value the edge runs with is "
            "effective_view(edge, profile).<field>.value"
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
    as one that reads field types goes through ``field_kind.field_kind``. What an
    ``Owned`` stores is ``MISSING`` when the edge stores nothing.
    """
    if isinstance(value, Owned):
        stored: object = value.stored  # pyright: ignore[reportUnknownMemberType]
        return stored
    return value
