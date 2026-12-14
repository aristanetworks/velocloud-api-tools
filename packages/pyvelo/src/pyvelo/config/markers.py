"""Walking a resource's `Ref` and `KeysOf` markers with their values and paths."""

import functools
from collections.abc import Iterator
from dataclasses import dataclass
from typing import cast, get_origin

from pydantic import BaseModel

from pyvelo.config.flatten import FieldPath, item_type, marked
from pyvelo.config.model import RESOURCES
from pyvelo.config.ownership import KeysOf, Kind, Ordered, Ref


@dataclass(frozen=True)
class MarkerSite:
    """A `Ref` or `KeysOf` marker with the value and path it marks."""

    marker: Ref | KeysOf
    value: object
    path: FieldPath


def marker_sites(resource: BaseModel) -> Iterator[MarkerSite]:
    """Each marker site in *resource*, depth first."""
    yield from _model(resource, ())


def _model(value: BaseModel, path: FieldPath) -> Iterator[MarkerSite]:
    for name, info in type(value).model_fields.items():
        yield from _value(
            info.annotation,
            tuple(info.metadata),
            _attribute(value, name),
            (*path, name),
        )


def _value(
    annotation: object,
    metadata: tuple[object, ...],
    value: object,
    path: FieldPath,
) -> Iterator[MarkerSite]:
    core, marks = marked(annotation, metadata)
    for marker in marks:
        if isinstance(marker, Ref | KeysOf):
            yield MarkerSite(marker, value, path)
    if value is None:
        return
    if isinstance(value, BaseModel):
        yield from _model(value, path)
    elif isinstance(value, dict):
        for key, item in cast("dict[object, object]", value).items():
            yield from _value(item_type(core), (), item, (*path, str(key)))
    elif isinstance(value, tuple) and get_origin(core) is tuple:
        yield from _items(
            item_type(core), cast("tuple[object, ...]", value), marks, path
        )


def _items(
    annotation: object,
    items: tuple[object, ...],
    marks: tuple[object, ...],
    path: FieldPath,
) -> Iterator[MarkerSite]:
    keyed = next((m for m in marks if isinstance(m, Ordered)), None)
    for item in items:
        at = path
        if keyed is not None:
            at = (*path, str(_attribute(item, keyed.key)))
        yield from _value(annotation, (), item, at)


def _attribute(value: object, name: str) -> object:
    return cast("object", getattr(value, name, None))


@functools.cache
def keys_of_sites() -> tuple[tuple[Kind, FieldPath, KeysOf, Kind], ...]:
    """Each `KeysOf` on a resource model: referrer kind, field, marker, target kind."""
    return tuple(
        (kind, path, marker, target)
        for kind, model in RESOURCES.items()
        for path, marker, target in _keys_of(model, ())
    )


def _keys_of(
    model: type[BaseModel], path: FieldPath
) -> Iterator[tuple[FieldPath, KeysOf, Kind]]:
    for name, info in model.model_fields.items():
        core, marks = marked(info.annotation, info.metadata)
        for marker in marks:
            if isinstance(marker, KeysOf):
                via = model.model_fields[marker.via]
                _, via_marks = marked(via.annotation, via.metadata)
                ref = next(m for m in via_marks if isinstance(m, Ref))
                yield (*path, name), marker, ref.kind
        if isinstance(core, type) and issubclass(core, BaseModel):
            yield from _keys_of(core, (*path, name))
