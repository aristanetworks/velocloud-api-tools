"""The model classes pyvelo defines, and the model classes each field can hold."""

import functools
import itertools
from collections.abc import Iterator, Mapping
from types import UnionType
from typing import (
    Annotated,
    NamedTuple,
    TypeAliasType,
    TypeVar,
    Union,  # pyright: ignore[reportDeprecated]  # the origin of ``T | MISSING``
    cast,
    get_args,
    get_origin,
)

import pyvelo
from pyvelo.core import (
    VcoModel,
    field_kind,
)
from subclasses import import_all, subclasses

type _Parts = tuple[str | int, ...]
"""The parts of a path from a field to a model class it holds."""

_UNION_ORIGINS = (Union, UnionType)  # pyright: ignore[reportDeprecated]  # still an origin


@functools.cache
def model_classes() -> tuple[type[VcoModel], ...]:
    """Every model class of pyvelo, and each generic one with each layer.

    The classes pyvelo defines are the subclasses of ``VcoModel`` in its
    modules, a class a test defines left out. A generic one is not taken as
    found with an argument: it is made here once per constraint of its type
    parameter, so the answer does not depend on which of them another test
    has made in this process.
    """
    _ = import_all(pyvelo)
    found: dict[type[VcoModel], None] = {
        cls: None
        for cls in subclasses(VcoModel)
        if cls.__module__.startswith("pyvelo.")
        and cls.__pydantic_generic_metadata__["origin"] is None
    }
    for cls in list(found):
        parameters = cls.__pydantic_generic_metadata__["parameters"]
        constraints = [parameter.__constraints__ for parameter in parameters]
        if constraints and all(constraints):
            for args in itertools.product(*constraints):
                found[cls[args]] = None
    return tuple(found)


class Held(NamedTuple):
    """A model class a field can hold."""

    name: str
    """The attribute name of the field."""
    parts: _Parts
    """Where below the field's value the class is: ``0`` an item, ``"k"`` an entry."""
    cls: type[VcoModel]
    direct: bool
    """Whether the field's own type says so, one level deep.

    The class is the field's type, the type of the items of its list or of
    its tuple of any length, or of the values of its map, with no type alias
    on the way. It is not where it is behind a type alias, in a tuple of
    fixed length, or in a list or a map inside another.
    """


type _Holding = tuple[_Parts, type[VcoModel], bool]
"""A model class a value can hold: where below the value, the class, if direct."""


def _holdings(
    annotation: object,
    parts: _Parts,
    given: Mapping[object, object],
    inside: tuple[TypeAliasType, ...],
    *,
    direct: bool,
) -> Iterator[_Holding]:
    """Each model class a value of *annotation*, found at *parts*, can hold.

    A type alias is read as what it stands for, with its arguments in the
    place of its parameters (*given*), and not again inside itself (*inside*).
    """
    if isinstance(annotation, TypeVar):
        annotation = given.get(annotation, annotation)
    origin, args = get_origin(annotation), get_args(annotation)
    alias = origin if isinstance(origin, TypeAliasType) else annotation
    if isinstance(alias, TypeAliasType):
        if not any(alias is other for other in inside):
            named = [given.get(arg, arg) for arg in args]
            below: dict[object, object] = dict(
                zip(alias.__type_params__, named, strict=False)
            )
            value: object = alias.__value__
            yield from _holdings(value, parts, below, (*inside, alias), direct=False)
    elif isinstance(annotation, type) and issubclass(annotation, VcoModel):
        yield parts, _with_arguments(annotation, given), direct
    else:
        for inner, place, one_level in _members(annotation, parts):
            still = direct and one_level
            yield from _holdings(inner, place, given, inside, direct=still)


def _members(annotation: object, parts: _Parts) -> list[tuple[object, _Parts, bool]]:
    """The types *annotation*, found at *parts*, is made of, and where their values are.

    An item of a list, and of a tuple of any length, is at ``0``; an item of a
    fixed tuple at its position; a value of a map at ``"k"``. The last of
    each says whether the walk reads that far: not into a fixed tuple, and
    not into a list or a map that is inside another.
    """
    origin, args = get_origin(annotation), get_args(annotation)
    if origin is Annotated:
        return [(args[0], parts, True)]
    if origin in _UNION_ORIGINS:
        return [(member, parts, True) for member in args]
    if origin is list or (origin is tuple and args[1:] == (Ellipsis,)):
        return [(args[0], (*parts, 0), not parts)]
    if origin is dict:
        return [(args[1], (*parts, "k"), not parts)]
    if origin is tuple:
        return [(member, (*parts, at), False) for at, member in enumerate(args)]
    return []


def _with_arguments(
    cls: type[VcoModel], given: Mapping[object, object]
) -> type[VcoModel]:
    """*cls* with each type parameter it was written with replaced by its argument.

    A generic model written inside a type alias with the alias's parameter
    (``Module[L]``) is a class of its own; the model the alias stands for is
    the same generic one with the argument the alias was given.
    """
    metadata = cls.__pydantic_generic_metadata__
    origin, args = metadata["origin"], metadata["args"]
    if origin is None or not any(arg in given for arg in args):
        return cls
    replaced = origin[tuple(given.get(arg, arg) for arg in args)]
    return cast("type[VcoModel]", replaced)


def held_by(cls: type[VcoModel]) -> list[Held]:
    """Each model class a field of *cls* can hold, once per place below the field.

    The field's annotation is resolved here, not by the walk under test. A
    class found at one place two ways is direct if either way is.
    """
    found: dict[tuple[str, _Parts, type[VcoModel]], bool] = {}
    for name, field_info in cls.model_fields.items():
        held_type = field_kind(field_info).inner_type
        for parts, held, direct in _holdings(held_type, (), {}, (), direct=True):
            place = (name, parts, held)
            found[place] = found.get(place, False) or direct
    return [Held(*place, direct) for place, direct in found.items()]
