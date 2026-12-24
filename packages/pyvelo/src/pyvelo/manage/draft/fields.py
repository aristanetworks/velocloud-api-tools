"""What each field of the engine's models holds, and the check of a value for it.

Kind of a field: a section's model, items (a list or a map of them), or a plain value.
"""

import functools
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Literal, cast, get_args, get_origin

from pydantic import BaseModel, TypeAdapter, ValidationError

from pyvelo.manage.flatten import FieldPath, is_model, item_type, shape_of, unwrap
from pyvelo.manage.load import validation_problems
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.profile import LIFTED
from pyvelo.manage.model_path import item_model, known_steps, setting_text
from pyvelo.manage.ownership import Granular, KeyedMap, Ordered
from pyvelo.manage.problems import Problem

_GLOBAL: Final = f'segments["{GLOBAL_SEGMENT}"].'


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


def check_value(adapter: TypeAdapter[object], value: object, where: str) -> object:
    """*value* as *adapter* takes it; refused, naming *where*, when it does not."""
    try:
        return adapter.validate_python(value)
    except ValidationError as error:
        problems = "; ".join(map(str, validation_problems(error, None)))
        raise DraftError(f"{where}: {problems}") from None


@functools.cache
def key_adapter(annotation: object) -> TypeAdapter[object]:
    """The adapter that validates a map's key, annotated *annotation*."""
    # An annotation read from a model at run time has no static type.
    return TypeAdapter(cast("type[object]", annotation))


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
