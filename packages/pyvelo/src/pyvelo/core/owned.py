"""``Owned``: what an inheritable field holds on the edge layer."""

from __future__ import annotations

import copy
from typing import (
    Any,
    ClassVar,
    override,
)

from pydantic import MISSING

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
