import functools
import json
from collections.abc import Iterator
from typing import Final, NamedTuple

from declared_models import Held, held_by, model_classes
from pyvelo.client.schemas.configuration import ConfigurationBase
from pyvelo.core import Path, VcoModel, hide_secrets, wire_name
from pyvelo.core.fields import get_key_field, is_secret
from pyvelo.core.secrets import declares_secret

SECRET: Final = "s3cret"


@functools.cache
def held(cls: type[VcoModel]) -> tuple[Held, ...]:
    """What the fields of *cls* hold (``held_by``), but a configuration's rows.

    The class of a row of ``modules`` is known from its ``name`` alone, and each
    row class is a root here.
    """
    if issubclass(cls, ConfigurationBase):
        return tuple(h for h in held_by(cls) if h.name != "modules")
    return tuple(held_by(cls))


def has_a_secret(cls: type[VcoModel]) -> bool:
    return any(is_secret(field_info) for field_info in cls.model_fields.values())


@functools.cache
def secret_holders() -> frozenset[type[VcoModel]]:
    """Every class that has a ``Secret()`` field, or holds one that does, at any depth.

    By the fields each class declares (``held``), to a fixed point, so that a
    class that holds itself is answered right.
    """
    universe: set[type[VcoModel]] = set()
    left = list(model_classes())
    while left:
        cls = left.pop()
        if cls not in universe:
            universe.add(cls)
            left.extend(h.cls for h in held(cls))
    holding = {cls for cls in universe if has_a_secret(cls)}
    grown = True
    while grown:
        found = {
            cls
            for cls in universe - holding
            if any(h.cls in holding for h in held(cls))
        }
        holding |= found
        grown = bool(found)
    return frozenset(holding)


def roots() -> tuple[type[VcoModel], ...]:
    return model_classes()


def nested(parts: tuple[str | int, ...], value: object) -> object:
    """*value* at *parts* below a field: in an item of a list, an entry of a map."""
    for part in reversed(parts):
        value = [value] * (part + 1) if isinstance(part, int) else {part: value}
    return value


class Step(NamedTuple):
    """A key on the way to a secret, and where the next class is below it."""

    key: str
    """The key, as the VCO spells it."""
    parts: tuple[str | int, ...]
    """Where the next class is below the key's value (``Held.parts``)."""
    only_a_list: bool
    """Whether a list of that class is all the field declares."""


def only_a_list(cls: type[VcoModel], name: str) -> bool:
    """Whether the field *name* of *cls* holds a class in the items of a list only."""
    return all(h.parts[:1] == (0,) for h in held(cls) if h.name == name)


def secret_trails(
    root: type[VcoModel], inside: tuple[type[VcoModel], ...] = ()
) -> Iterator[tuple[Step, ...]]:
    """For each ``Secret()`` field *root* reaches, the keys on the way to it.

    The last is the secret's own. A class is entered once per path (*inside*).
    """
    for name, field_info in root.model_fields.items():
        if is_secret(field_info):
            yield (Step(wire_name(root, name), (), only_a_list=False),)
    for place in held(root):
        if place.cls in (*inside, root) or place.cls not in secret_holders():
            continue
        step = Step(
            wire_name(root, place.name), place.parts, only_a_list(root, place.name)
        )
        for trail in secret_trails(place.cls, (*inside, root)):
            yield (step, *trail)


def document_of(trail: tuple[Step, ...]) -> object:
    """The smallest document that holds ``SECRET`` at the end of *trail*.

    An object per model, a one-item list per list, a one-entry map per map,
    and so a list in an entry where a class declares a map of lists.
    """
    value: object = SECRET
    for step in reversed(trail):
        value = {step.key: nested(step.parts, value)}
    return value


def other_shapes(trail: tuple[Step, ...]) -> Iterator[tuple[Step, ...]]:
    """*trail* with one value in another shape than its field declares.

    Each of the shapes whose secrets the walk hides: an entry of a map given
    as the item of a list (a list where a map is declared); an item of a
    list given as an entry of a map, where a list is all the field declares
    (a map where a list is), or as the one object itself (one object where
    only a list is); one object of a class given as the item of a list (a
    list where one object is); and a map of the class that has the secret
    given as one object of it, where the key of that object on the way holds
    the secret or a list (one object where a map is: a key there that holds
    an object is an entry of the map, as declared).
    """

    def with_parts(position: int, parts: tuple[str | int, ...]) -> tuple[Step, ...]:
        step = trail[position]._replace(parts=parts)
        return (*trail[:position], step, *trail[position + 1 :])

    for position, step in enumerate(trail):
        for index, part in enumerate(step.parts):
            if isinstance(part, str):
                parts = (*step.parts[:index], 0, *step.parts[index + 1 :])
                yield with_parts(position, parts)
        if step.only_a_list and step.parts == (0,):
            yield with_parts(position, ("e0",))
            yield with_parts(position, ())
        if step.parts == () and position < len(trail) - 1:
            yield with_parts(position, (0,))
        holds_no_object = position == len(trail) - 2 or (
            position + 1 < len(trail) and trail[position + 1].parts[:1] == (0,)
        )
        if step.parts == ("k",) and holds_no_object:
            yield with_parts(position, ())


def documents_with_a_secret(root: type[VcoModel]) -> Iterator[object]:
    """For each ``Secret()`` field *root* reaches, the smallest document with it.

    In the VCO's keys, as the classes declare it (``document_of``), then in
    each other shape the walk reads (``other_shapes``).
    """
    for trail in secret_trails(root):
        yield document_of(trail)
        yield from map(document_of, other_shapes(trail))


def test_every_declared_secret_is_hidden_wherever_the_classes_reach_it() -> None:
    reached = 0
    for root in roots():
        for document in documents_with_a_secret(root):
            assert SECRET not in json.dumps(hide_secrets(root, Path(()), document)), (
                root,
                document,
            )
            reached += 1
    # 3607 documents from 90 roots, 697 of them of the declared shape and
    # 2910 of another: a fall is a secret the walk no longer reaches.
    assert reached >= 3600


def secret_keys() -> list[str]:
    """Each key path and alt key of a keyed list that names a secret.

    A path is of python names from an item of the list (``KeyField``); it
    names a secret where any field on the way is marked ``Secret()``.
    """
    found: list[str] = []
    for cls in model_classes():
        for name, field_info in cls.model_fields.items():
            key_field = get_key_field(field_info)
            if key_field is None:
                continue
            items = {h.cls for h in held(cls) if h.name == name}
            found.extend(
                f"{cls.__name__}.{name}: {path}"
                for path in (*key_field.key_paths, key_field.alt)
                if path is not None and names_a_secret(items, path)
            )
    return found


def names_a_secret(classes: set[type[VcoModel]], path: str) -> bool:
    for part in path.split("."):
        below: set[type[VcoModel]] = set()
        for cls in classes:
            field_info = cls.model_fields.get(part)
            if field_info is None:
                continue
            if is_secret(field_info):
                return True
            below |= {h.cls for h in held(cls) if h.name == part and not h.parts}
        classes = below
    return False


def test_no_key_alt_key_or_label_of_a_list_is_a_secret() -> None:
    assert secret_keys() == []


def test_only_a_configurations_rows_hold_a_secret_that_is_not_hidden() -> None:
    for cls in model_classes():
        for place in held_by(cls):
            assert not issubclass(place.cls, ConfigurationBase), (cls, place.name)
            if not place.direct and not issubclass(cls, ConfigurationBase):
                assert not declares_secret(place.cls), (cls, place.name)
