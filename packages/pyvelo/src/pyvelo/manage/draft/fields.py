"""What each field of the engine's models holds, and the check of a value for it.

Kind of a field: a section's model, items (a list or a map of them), or a plain value.
"""

import functools
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal, cast, get_args, get_origin

from pydantic import BaseModel, TypeAdapter, ValidationError

from pyvelo.manage.flatten import (
    FieldPath,
    is_model,
    item_type,
    shape_of,
    unwrap,
)
from pyvelo.manage.load import validation_problems
from pyvelo.manage.model.common import GLOBAL_SEGMENT, names_of
from pyvelo.manage.model.profile import LIFTED
from pyvelo.manage.model_path import (
    is_unordered,
    item_model,
    known_steps,
    setting_text,
)
from pyvelo.manage.ownership import Granular, KeyedMap, Ordered
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import field_adapter

_GLOBAL: Final = f'segments["{GLOBAL_SEGMENT}"].'
_MOST_NAMED: Final = 30


def some_of(names: Sequence[str]) -> str:
    """*names* as text; the first of them and a count when there are many."""
    more = len(names) - _MOST_NAMED
    return names_of(names[:_MOST_NAMED]) + (f" and {more} more" * (more > 0))


class DraftError(ValueError):
    """An edit the draft refuses, on the line that wrote it."""


@dataclass(frozen=True)
class ItemsKind:
    """A field that holds items: what they are and how they are named."""

    item: object
    """What each item is annotated as."""
    key: object = None
    """What a map's keys are annotated as."""
    name: str | None = None
    """The field that names an item of a named list."""


type FieldKind = type[BaseModel] | ItemsKind | None
"""What an annotation holds: a section's model, items, or a plain value."""


@functools.cache
def kind_of(model: type[BaseModel], name: str) -> FieldKind:
    """What the field *name* of *model* holds."""
    info = model.model_fields[name]
    return annotated_kind(info.annotation, tuple(info.metadata))


def annotated_kind(annotation: object, metadata: tuple[object, ...] = ()) -> FieldKind:
    """What a value annotated *annotation* holds."""
    if is_unordered(annotation, metadata):
        return None
    core, shape = shape_of(annotation, metadata)
    match shape:
        case Granular() if is_model(core):
            return core
        case KeyedMap():
            kind = ItemsKind(item_type(core), key=get_args(core)[0])
        case Ordered(key=key):
            kind = ItemsKind(item_type(core), name=key)
        case _ if get_origin(core) is tuple:
            kind = ItemsKind(item_type(core))
        case _:
            return None
    return None if annotated_kind(kind.item) is None else kind


@functools.cache
def only_choices(model: type[BaseModel]) -> Mapping[str, object]:
    """The settings of *model* that must be stated and have one choice, with it."""
    found = dict[str, object]()
    for name, info in model.model_fields.items():
        core, _ = unwrap(info.annotation)
        if info.is_required() and get_origin(core) is Literal:
            choices: tuple[object, ...] = get_args(core)
            if len(choices) == 1:
                (found[name],) = choices
    return found


def _checked(
    adapter: TypeAdapter[object], annotation: object, value: object, where: str
) -> object:
    try:
        return adapter.validate_python(value)
    except ValidationError as error:
        problems = "; ".join(map(str, validation_problems(error, None, annotation)))
        raise DraftError(f"{where}: {problems}") from None


def check_field(model: type[BaseModel], name: str, value: object, where: str) -> object:
    """*value* as *model*'s field *name* takes it; refused, naming *where*, if not."""
    annotation = model.model_fields[name].annotation
    return _checked(field_adapter(model, name), annotation, value, where)


@functools.cache
def _part_adapter(annotation: object) -> TypeAdapter[object]:
    # An annotation read from a model at run time has no static type.
    return TypeAdapter(cast("type[object]", annotation))


def check_part(annotation: object, value: object, where: str) -> object:
    """*value* as a map's key or a list's entry takes it; refused, naming *where*."""
    return _checked(_part_adapter(annotation), annotation, value, where)


def code_text(model: type[BaseModel], path: FieldPath) -> str:
    """*path* in *model* as a draft's code writes it: firewall["a"].source.

    Without the Global Segment it may lie in, and without the match or action of a rule.
    """
    steps = known_steps(model, path)
    below = len(steps)
    item = item_model(steps)
    if (
        item is not None
        and path[below : below + 1]
        and path[below] in LIFTED.get(item, ())
    ):
        path = (*path[:below], *path[below + 1 :])
    return setting_text(model, path).removeprefix(_GLOBAL)


def in_code(problem: Problem) -> str:
    """*problem* as a draft tells it, less the segment its code leaves out."""
    parts = (str(problem.file or ""), problem.location, problem.message)
    return ": ".join(filter(None, parts)).replace(_GLOBAL, "")
