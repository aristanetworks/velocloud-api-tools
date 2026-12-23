"""``Owned``: what an inheritable field holds on the edge layer.

Here too are the encodings that say how it is stored, and the ways to change who owns
it.

An edge layer may override a value its profile layer provides. ``Owned[T]``
keeps what the edge stores at the key, and whether that counts as an override
follows from the field's encoding, declared once on the field. A caller
changes who owns the value by one of three intents, and by no assignment:

- ``set_local(value)``: the edge overrides the profile with *value*.
- ``inherit()``: the edge stores nothing, so the profile's value applies.
- ``localize()``: the edge's own value, returned to be edited in place. It is
  the value the edge already stores (a local one, or on a ``presence_wins``
  field an object stored with its flag off, which is kept and flagged on),
  else a copy of the profile's value.

Some keys change ownership together (a coupled group, ``layers.OwnedGroup``): the
group's handle does the intents for every member, and a member refuses the
ones that would leave the group half inherited. ``layers.bind_layers`` links an edge
layer to the profile layer it inherits from, which ``localize`` copies from.

An intent needs the model that holds the ``Owned``: its group, the type to
validate as and the profile's value. The ``Owned`` asks that model (``Owner``),
which ``layers.LayeredBase`` is, so this module imports none of them.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import (
    TYPE_CHECKING,
    Any,
    ClassVar,
    Protocol,
    override,
)

from pydantic import MISSING

from pyvelo.core.errors import UnboundError

if TYPE_CHECKING:
    from collections.abc import Callable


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


class Owner(Protocol):
    """What an ``Owned`` asks of the edge-layer model that holds it."""

    def check_not_detached(self, name: str) -> None:
        """Raise if the model belongs to a module the state no longer holds."""

    def _refuse_intent(self, field: str, intent: str) -> None:
        """Raise if *intent* on *field* would leave its coupled group half inherited."""

    def _validated_local(self, field: str, value: object) -> object:
        """*value* validated as the type of *field*; ``PatchError`` for ``None``."""

    def _parent_value(self, field: str) -> object:
        """A copy of what the profile gives *field*, as the edge stores it once local.

        ``UnboundError`` if the model knows no profile.
        """


class Owned[T]:
    """What an ``Inheritable[T]`` field holds on the edge layer.

    *stored* is what the edge layer holds at the key, parsed: a value,
    ``None`` for a stored JSON ``null``, or ``MISSING`` when the key is
    absent. *is_local* says whether that counts as the edge overriding the
    profile; *local* is *stored* then, and ``MISSING`` otherwise.

    A model of the edge layer attaches the ``Owned`` it holds to itself when it
    is validated, constructed or copied, which is what gives *is_local* the
    field's encoding and the intents the field to work on. The first model to
    attach it keeps it: a shallow copy of a model gets its own ``Owned`` values,
    which hold the same stored objects. An ``Owned`` that belongs to no model
    (one built by hand, or a deep copy of one taken from a model) reads
    *is_local* by presence, and its intents store what they are given without
    checking it.

    An ``Owned`` given as input to a model is copied, *stored* too, so the
    model does not hold the caller's object.
    """

    stored: T | None | MISSING
    _owner: Owner | None
    _field: str
    _encoding: Encoding | None

    def __init__(self, stored: T | None | MISSING = MISSING) -> None:
        """An ``Owned`` no model holds yet; *stored* is ``MISSING`` unless given."""
        self.stored = stored
        self._owner = None
        self._field = ""
        self._encoding = None

    def _attach(self, owner: Owner, field: str, encoding: Encoding | None) -> None:
        if self._owner is not None:
            # The model that held it first keeps it: an Owned given to a second
            # model (by model_construct, or validated as an instance) stays the
            # first model's.
            return
        self._owner = owner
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

    @property
    def stored_when_inherited(self) -> object:
        """What *stored* is once the field inherits (``inherit``).

        ``MISSING``, or on a ``ByFlag`` field with ``inherit_as`` a new reset object.
        """
        encoding = self._encoding
        if isinstance(encoding, ByFlag) and encoding.inherit_as is not None:
            return encoding.inherit_as()
        return MISSING

    @property
    def localize_copies(self) -> bool:
        """Whether ``localize`` makes local a copy of the profile's value.

        It does when the value is not local and the edge stores no object the
        backend runs with (a ``presence_wins`` object with its flag off, which
        ``localize`` keeps).
        """
        return not self.is_local and self._kept_object() is None

    # -- the intents ----------------------------------------------------------

    def set_local(self, value: T) -> None:
        """Override the profile with *value*.

        *value* is validated as the field's type, as a patch value is (a
        ``PatchError`` says why not, and nothing changes), and a copy of it is
        stored; a ``ByFlag`` field stores it with the flag set. A ``null`` is
        refused: at this key it means inherit. On a member of a coupled group
        this raises ``GroupOwnershipError`` unless the group is local. After
        a save or ``update_module`` replaced the module this belongs to, it
        raises ``DetachedObjectError``.
        """
        self._refuse("set_local")
        self.stored = self._local_value(value)  # pyright: ignore[reportAttributeAccessIssue]

    def inherit(self) -> None:
        """Store nothing, so the profile's value applies.

        A ``ByFlag`` field with ``inherit_as`` stores that object instead (a
        reset object the VCO keeps). On a member of a coupled group this
        raises ``GroupOwnershipError``: inherit the group. After a save or
        ``update_module`` replaced the module this belongs to, it raises
        ``DetachedObjectError``.
        """
        self._refuse("inherit")
        self._inherit()

    def localize(self) -> T:
        """Copy the profile's value in as the edge's own, and return it.

        It is returned to be edited in place.

        The value is the profile's, or the field's display default when the
        profile does not store one or the edge has no profile, copied deep;
        the profile is unchanged. What is returned is the stored object, so
        an edit through it is an edit of the edge. A value that is local
        already is returned as it is. A ``null`` cannot be local (``None`` is
        returned, and the field stays inherited). On a ``presence_wins`` field
        the edge may store an object with its flag off or absent; the backend
        runs with it, so ``localize`` keeps that object, with its values
        unchanged, and turns its flag on, and copies nothing from the profile.
        It raises ``UnboundError`` only when it has to copy from the profile
        (the edge stores nothing, or a ``null``, or on a field that is not
        ``presence_wins`` an object with its flag off) and the object did not
        come from a loaded state, so does not know its profile; a value that
        is local already, or an object it keeps, needs no profile. It raises
        ``GroupOwnershipError`` on a member of a coupled group that is not
        local (``localize`` the group). After a save or
        ``update_module`` replaced the module this belongs to, it raises
        ``DetachedObjectError``.
        """
        self._refuse("localize")
        return self._localize()  # pyright: ignore[reportReturnType]

    # -- the work, with no check of the group (the group handle does those) ----

    def _refuse(self, intent: str) -> None:
        """Raise if the intent *intent* may not be made now.

        It may not when the module was replaced, or when the field belongs to a group
        and the intent would split it.
        """
        owner = self._owner
        if owner is None:
            return
        owner.check_not_detached(f"{self._field}.{intent}()")
        owner._refuse_intent(self._field, intent)  # pyright: ignore[reportPrivateUsage]  # the owner's part of an intent

    def _inherit(self) -> None:
        self.stored = self.stored_when_inherited  # pyright: ignore[reportAttributeAccessIssue]

    def _local_value(self, value: object) -> object:
        """A copy of *value* validated as this field's type, ready to store as local."""
        owner = self._owner
        if owner is None:
            return copy.deepcopy(value)
        checked = owner._validated_local(self._field, copy.deepcopy(value))  # pyright: ignore[reportPrivateUsage]  # the owner's part of an intent
        return self._flagged(checked)

    def _flagged(self, value: object) -> object:
        encoding = self._encoding
        if isinstance(encoding, ByFlag) and value is not None:
            setattr(value, encoding.flag, True)
        return value

    def _parent_value(self) -> object:
        """A deep copy of what the profile gives this field, or the display default.

        ``UnboundError`` if unbound.
        """
        owner = self._owner
        if owner is None:
            raise unbound_error("this Owned", "<key>")
        return owner._parent_value(self._field)  # pyright: ignore[reportPrivateUsage]  # the owner's part of an intent

    def _kept_object(self) -> object | None:
        """The stored object of a ``presence_wins`` field in use, else ``None``.

        It is in use when the backend runs with it although its flag is off.
        """
        encoding = self._encoding
        stored = self.stored
        if (
            isinstance(encoding, ByFlag)
            and encoding.presence_wins
            and stored is not MISSING
            and stored is not None
        ):
            return stored
        return None

    def _localize_source(self) -> object:
        """What ``localize`` makes local.

        That is the object the backend already uses (``_kept_object``), else the
        profile's value.
        """
        kept = self._kept_object()
        return self._parent_value() if kept is None else kept

    def _localize(self) -> object:
        if self.is_local:
            return self.stored
        value = self._localize_source()
        self._store_copy(value)
        return value

    def _store_copy(self, value: object) -> None:
        """Make *value*, a copy of the parent's, the local value.

        A ``null`` cannot be local, so nothing changes.
        """
        if value is not None:
            self.stored = self._flagged(value)  # pyright: ignore[reportAttributeAccessIssue]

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
            "state.effective.<module>.<field>.value"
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


def unbound_error(where: str, key: str) -> UnboundError:
    """The refusal of a ``localize`` on *where*, which knows no profile.

    *key* is the field's JSON key.
    """
    return UnboundError(
        f"{where}: localize copies the profile's value, and this object does not "
        "know its profile, because it was not read from a loaded state. Take "
        "the object from the state (state.edge.<module>), where it is bound "
        "to its profile; or give the value yourself with .set_local(value), "
        f'or in a patch {{"{key}": <value>}}'
    )
