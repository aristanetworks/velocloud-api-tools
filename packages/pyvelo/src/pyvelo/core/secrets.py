"""Show configuration with its secrets left out.

A field marked ``Secret`` holds a password, a key or a community string, or
is the ``data`` of a ref row: the data of the object the row refers to, which
can hold any of them.
``hide_secrets`` turns a value about to be shown (in a plan, an error or a
dump) into one that is safe to show: the mask ``HIDDEN`` stands where a secret
is. ``declares_secret`` says whether a model has a secret at any depth.

A value of the shape its field declares is read as declared: the keys of a
model are fields, a key no class declares is data with all below it, and the
keys of a map are data. A value that cannot be what its field declares is
read both as a model of the classes there and as the field its key names, and
a secret under either reading is hidden. There are three such values:

- an item of a list found where a map is declared (an entry of the map, or a
  map itself);
- an entry of a map that is neither an object nor ``null`` (the map is then
  one model, and the entry a field of it);
- an object found where a list of models is all the field declares (one item
  of the list, or a map of its items).

An object under a key of a map is always an entry of the map, which is what the
field declares, and a key spelled as a field is no exception. So where a map
is in fact one model, a secret below an object of it is hidden only where the
entry's class marks that key too.
"""

import functools
from enum import Enum, auto
from typing import Final, TypeIs

from pydantic import MISSING
from pydantic.fields import FieldInfo

from .base import (
    VcoModelBase,
    can_hold_field,
    field_models,
    python_name,
)
from .fields import is_secret
from .layers import field_shape
from .narrowing import is_dict, is_list
from .path import Path, PathPart

HIDDEN: Final = "***"
"""The mask: what stands in place of a secret in everything pyvelo shows."""

type _Classes = tuple[type[VcoModelBase], ...]


def _is_tuple(value: object) -> TypeIs[tuple[object, ...]]:
    return isinstance(value, tuple)


class _Holds(Enum):
    """How the classes at a place of a walk are held there."""

    MODEL = auto()
    """One model. A list found there is a list of them."""
    ITEMS = auto()
    """The items of a list, where a list of models is all the field declares."""
    ENTRIES = auto()
    """The values of a map, whose keys are data."""
    EITHER = auto()
    """One model, or the values of a map.

    An item of a list found where a map is declared: nothing says which.
    """


_ITEM: Final = {
    _Holds.MODEL: _Holds.MODEL,
    _Holds.ITEMS: _Holds.MODEL,
    _Holds.ENTRIES: _Holds.EITHER,
    _Holds.EITHER: _Holds.EITHER,
}
"""How the classes are held by an item of a list, by how the list holds them."""

type _Reading = tuple[_Classes, _Holds]
"""One way to read a value: the classes it is of, and how it holds them."""


def _only_a_list(field_info: FieldInfo) -> bool:
    """Whether a list is all *field_info* declares: an object there is never valid."""
    shape = field_shape(field_info)
    return shape.is_list and not shape.models


def _only_a_map(field_info: FieldInfo) -> bool:
    """Whether *field_info* declares a map of models, and no list."""
    shape = field_shape(field_info)
    return bool(shape.entries) and not shape.is_list


def _under(classes: _Classes, key: object) -> tuple[bool, _Classes, _Holds] | None:
    """The field JSON key *key* names in *classes*.

    Whether it is secret, the classes it holds, and how it holds them.

    None when no class has a field read from *key*. With several classes a
    field is secret if it is in any of them, and holds what it holds in each:
    a map if it is one in any, and only a list if it is that in every one.
    """
    if not isinstance(key, str):
        return None
    known = secret = is_map = False
    only_lists = True
    below: list[type[VcoModelBase]] = []
    for cls in classes:
        name = python_name(cls, key)
        if name is None:
            continue
        known = True
        field_info = cls.model_fields[name]
        secret = secret or is_secret(field_info)
        is_map = is_map or _only_a_map(field_info)
        only_lists = only_lists and _only_a_list(field_info)
        below.extend(m for m in field_models(field_info) if m not in below)
    if not known:
        return None
    if is_map:
        return secret, tuple(below), _Holds.ENTRIES
    return secret, tuple(below), _Holds.ITEMS if only_lists else _Holds.MODEL


def _is_entry(item: object) -> bool:
    """Whether *item* is what an entry of a map of models is: an object, or null."""
    return is_dict(item) or item is None


def _hide(value: object, classes: _Classes, holds: _Holds) -> object:
    """*value*, found where *classes* are held as *holds* says, with no secret.

    An object is one model only at ``_Holds.MODEL``: its keys are fields, and
    a key no class declares is kept with all below it. An object of classes
    with no secret at any depth is not walked: it is returned as it is.
    """
    if not classes:
        return value
    if is_list(value) or _is_tuple(value):
        return [_hide(item, classes, _ITEM[holds]) for item in value]
    if not is_dict(value) or not any(declares_secret(cls) for cls in classes):
        return value
    if holds is not _Holds.MODEL:
        return {
            key: _hide_under(key, item, classes, holds) for key, item in value.items()
        }
    hidden: dict[object, object] = {}
    for key, item in value.items():
        found = _under(classes, key)
        if found is None:
            hidden[key] = item
        elif found[0]:
            hidden[key] = HIDDEN
        else:
            hidden[key] = _hide(item, found[1], found[2])
    return hidden


def _hide_under(key: object, item: object, classes: _Classes, holds: _Holds) -> object:
    """*item*, under *key* of an object that is not one model, with no secret.

    The entry of a map, as it is declared, is a model of *classes* under a
    key that is data. Anything else is not what its field declares, and is
    read both ways: as such a model, and as the field *key* names. So it is
    for an entry that is neither an object nor null (the map is one model),
    for an object found where only a list is declared (one item of it, or a
    map of its items) and for an item of a list found where a map is declared
    (an entry of the map, or a map).
    """
    hidden = _hide(item, classes, _Holds.MODEL)
    if holds is _Holds.ENTRIES and _is_entry(item):
        return hidden
    found = _under(classes, key)
    if found is None:
        return hidden
    return HIDDEN if found[0] else _hide(hidden, found[1], found[2])


def _below(
    reading: _Reading, part: PathPart, *, is_entry: bool
) -> list[_Reading] | None:
    """The readings of what is under *part* of a value read as *reading*.

    None where it is, or is below, a secret; no reading where no class knows
    the place. *is_entry* is whether what is under *part* is an object or
    null. The readings are those of ``_hide``.
    """
    classes, holds = reading
    if not isinstance(part, str):
        return [(classes, _ITEM[holds])]  # an item of a list: the same classes
    readings: list[_Reading] = (
        [] if holds is _Holds.MODEL else [(classes, _Holds.MODEL)]
    )
    if holds is _Holds.ENTRIES and is_entry:
        return readings  # an entry of a map: the same classes
    found = _under(classes, part)
    if found is None:
        return readings
    return None if found[0] else [*readings, (found[1], found[2])]


def hide_secrets(model: type[VcoModelBase] | None, path: Path, value: object) -> object:
    """*value*, the JSON at *path* of a document of *model*, with the secrets hidden.

    The string ``"***"`` stands in place of the value of every field marked
    ``Secret``, at any depth, and is the result when *path* is at or below such
    a field. A tuple is walked as a list is. *value* is returned as it is when
    it is ``MISSING``, when *model* is None, and where the model does not know
    the place. The value given is never changed.

    A value of another shape than its field declares (a list where a map is
    declared, an object where only a list is, an entry of a map that is no
    object) is read both as a model of the classes there and as the field its
    key names, and a secret under either reading is hidden. The module's text
    says which values those are, and what is still read as declared.
    """
    if model is None or value is MISSING:
        return value
    readings: list[_Reading] = [((model,), _Holds.MODEL)]
    parts = path.parts
    for position, part in enumerate(parts):
        rest = parts[position + 1 :]
        is_entry = isinstance(rest[0], str) if rest else _is_entry(value)
        found: list[_Reading] = []
        for reading in readings:
            below = _below(reading, part, is_entry=is_entry)
            if below is None:
                return HIDDEN
            found += below
        if not found:
            return value
        readings = found
    for classes, holds in readings:
        value = _hide(value, classes, holds)
    return value


@functools.cache
def declares_secret(model: type[VcoModelBase]) -> bool:
    """Whether *model*, or a class a field of it can hold at any depth, has a secret.

    The classes are those ``hide_secrets`` walks (``field_models`` of each
    field, which ``models_below`` follows), each looked at once. The answer
    is kept per class.
    """
    return can_hold_field(model, is_secret)
