"""What each field of the engine's models holds, and the check of a value for it.

Kind of a field: a section's model, items (a list or a map of them), or a plain value.
"""

import functools
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Annotated, Final, cast, get_args, get_origin

from pydantic import BaseModel, TypeAdapter, ValidationError

from pyvelo.manage.flatten import FieldPath, is_model, item_type, shape_of
from pyvelo.manage.load import validation_problems
from pyvelo.manage.model.profile import FirewallRule
from pyvelo.manage.ownership import Granular, KeyedMap, Ordered

LIFTED: Final[Mapping[type[BaseModel], str]] = {FirewallRule: "match"}
"""A field whose own settings a handle has on the model that holds it."""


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


def setting_text(model: type[BaseModel], path: FieldPath) -> str:
    """*path* in *model* as code writes it: bgp.neighbors["192.0.2.1"].remote_as."""
    return _walked(model, path)[0]


def _walked(model: type[BaseModel], path: FieldPath) -> tuple[str, FieldKind]:
    """*path* in *model* as code writes it, and what it holds."""
    text = ""
    kind: FieldKind = model
    for name in path:
        if isinstance(kind, ItemsKind):
            text += f"[{json.dumps(name, ensure_ascii=False)}]"
            kind = annotated_kind(kind.item)
        else:
            text += f".{name}" if text else name
            known = kind is not None and name in kind.model_fields
            kind = kind_of(kind, name) if kind is not None and known else None
    return text, kind


def is_named_list(model: type[BaseModel], path: FieldPath) -> bool:
    """Whether *path* in *model* is a list of items with names, such as rules."""
    kind = _walked(model, path)[1]
    return isinstance(kind, ItemsKind) and kind.name is not None


def check_value(annotation: object, value: object, where: str) -> object:
    """*value* as *annotation* takes it; refused, naming *where*, when it does not."""
    try:
        return _adapter(annotation).validate_python(value)
    except ValidationError as error:
        raise refusal(where, error) from None


def refusal(where: str, error: ValidationError) -> DraftError:
    """The error that a model refused the values at *where*."""
    problems = validation_problems(error, None)
    return DraftError(f"{where}: {'; '.join(str(problem) for problem in problems)}")


@functools.cache
def _adapter(annotation: object) -> TypeAdapter[object]:
    # An annotation read from a model at run time has no static type.
    return TypeAdapter(cast("type[object]", annotation))


@functools.cache
def field_type(model: type[BaseModel], name: str) -> object:
    """The annotation of the field *name* of *model*, with its constraints."""
    info = model.model_fields[name]
    if not info.metadata:
        return info.annotation
    return Annotated[info.annotation, *info.metadata]
