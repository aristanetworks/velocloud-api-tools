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
    cast,
    override,
)

from pydantic import MISSING

from .fields import get_key_spec

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from .base import VcoModel
    from .layers import Edge, Layered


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


class Owned[T]:
    """What an ``Inheritable[T]`` field holds on the edge layer.

    *stored* is what the edge layer holds at the key: a value, ``None`` for a
    stored ``null``, or ``MISSING`` when the key is absent.
    """

    stored: T | None | MISSING
    _owner: Layered[Edge] | None
    _field: str
    _encoding: Encoding | None

    def __init__(self, stored: T | None | MISSING = MISSING) -> None:
        """An ``Owned`` no model holds yet; *stored* is ``MISSING`` unless given."""
        self.stored = stored
        self._owner = None
        self._field = ""
        self._encoding = None

    def _attach(
        self, owner: Layered[Edge], field: str, encoding: Encoding | None
    ) -> None:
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


# ---------------------------------------------------------------------------
# An object the backend uses although its flag says it inherits
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UnflaggedInUse:
    """An object stored at a ``presence_wins`` field with its flag off.

    ``unflagged_in_use_at`` returns these.
    """

    steps: tuple[tuple[str, str | None], ...]
    """The route to the field in wire keys: each step is a key and, when it
    names a keyed list, the key of the item the route goes into."""
    flag: str
    """The wire key of the flag inside the object."""


def _wire_value(model: type[VcoModel], item: object, path: str) -> object:
    """The value at the python-name *path* below *item*; None when a step is absent.

    *item* is a raw dict of *model*, read under wire keys.
    """
    from .base import field_models, is_dict, wire_name  # noqa: PLC0415 (base imports this module)

    value: object = item
    current: type[VcoModel] | None = model
    for name in path.split("."):
        if current is None or not is_dict(value) or name not in current.model_fields:
            return None
        value = value.get(wire_name(current, name))
        found = field_models(current.model_fields[name])
        current = found[0] if found else None
    return value


def unflagged_in_use_at(  # noqa: C901 (existing: split it when it next changes)
    model: type[Layered[Any]], data: Mapping[str, object]
) -> list[UnflaggedInUse]:
    """Every object in raw *data* that the backend uses although its flag is off.

    *data* is read as *model*'s wire keys. A field declared
    ``ByFlag(..., presence_wins=True)`` is read by the backend composer
    whenever the edge stores the object, so an object that is present, not
    ``null``, and has its flag absent or false, is the one the edge runs with
    although ``is_local`` reads False. It walks structural ``Layered`` fields
    and keyed lists of ``Layered`` items, an item by its key or else its alt
    key; an item with neither is not walked. The plan names each place found
    in its ``flag_off_in_use`` warning.
    """
    from .base import field_models, is_dict, is_list, wire_name  # noqa: PLC0415 (base imports this module)
    from .layers import Kind, Layered, field_kind  # noqa: PLC0415 (layers imports this module)

    found: list[UnflaggedInUse] = []

    def walk(  # noqa: C901, PLR0912 (existing: split it when it next changes)
        cls: type[Layered[Any]],
        raw: Mapping[object, object],
        above: tuple[tuple[str, str | None], ...],
    ) -> None:
        for name, info in cls.model_fields.items():
            kind = field_kind(info)
            key = wire_name(cls, name)
            value = raw.get(key)
            if value is None:
                continue
            if kind.kind is Kind.INHERITABLE:
                encoding = kind.encoding
                if not (isinstance(encoding, ByFlag) and encoding.presence_wins):
                    continue
                if not is_dict(value):
                    continue
                inner = kind.inner_type
                flag = (
                    wire_name(inner, encoding.flag)
                    if isinstance(inner, type) and hasattr(inner, "model_fields")
                    else encoding.flag
                )
                if not value.get(flag):
                    found.append(UnflaggedInUse((*above, (key, None)), flag))
            elif kind.kind is Kind.STRUCTURAL:
                nested = [m for m in field_models(info) if issubclass(m, Layered)]
                if not nested:
                    continue
                if is_dict(value):
                    walk(nested[0], value, (*above, (key, None)))
                elif is_list(value):
                    spec = get_key_spec(info)
                    if spec is None:
                        continue
                    for entry in value:
                        if not is_dict(entry):
                            continue
                        identity = _wire_value(nested[0], entry, spec.paths[0])
                        if identity is None and spec.alt is not None:
                            identity = _wire_value(nested[0], entry, spec.alt)
                        if identity is None:
                            continue
                        walk(nested[0], entry, (*above, (key, str(identity))))

    walk(model, cast("Mapping[object, object]", data), ())
    return found
