"""Walking a resource's `Ref` and `KeysOf` markers with their values and paths."""

import functools
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import cast, get_origin

from pydantic import BaseModel

from pyvelo.config.flatten import FieldPath, is_model, item_type, marked
from pyvelo.config.model import RESOURCES, ResourceKey
from pyvelo.config.ownership import KeysOf, Kind, Ordered, Ref


@dataclass(frozen=True)
class MarkerSite:
    """A `Ref` or `KeysOf` marker with the value and path it marks."""

    marker: Ref | KeysOf
    value: object
    path: FieldPath

    @property
    def referenced(self) -> ResourceKey | None:
        """The resource a `Ref` site names, or None."""
        if isinstance(self.marker, Ref) and isinstance(self.value, str):
            return ResourceKey(self.marker.kind, self.value)
        return None


@dataclass(frozen=True)
class KeysOfSite:
    """A `KeysOf` on a resource model: the referrer, its field and the target kind."""

    referrer: Kind
    path: FieldPath
    marker: KeysOf
    target: Kind


def marker_sites(resource: BaseModel) -> Iterator[MarkerSite]:
    """Each marker site in *resource*, depth first."""
    yield from _model(resource, ())


def references(resource: BaseModel) -> frozenset[ResourceKey]:
    """Every resource that a `Ref` field of *resource* names."""
    sites = marker_sites(resource)
    return frozenset(site.referenced for site in sites if site.referenced is not None)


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


def map_keys(value: object, path: FieldPath = ()) -> tuple[str, ...]:
    """The keys of the map at *path* of *value*, in map order; empty if none."""
    for name in path:
        value = _attribute(value, name)
    if not isinstance(value, dict):
        return ()
    return tuple(str(k) for k in cast("dict[object, object]", value))


def _via_kind(model: type[BaseModel], marker: KeysOf) -> Kind:
    if (via := model.model_fields.get(marker.via)) is not None:
        for mark in marked(via.annotation, via.metadata)[1]:
            if isinstance(mark, Ref):
                return mark.kind
    raise TypeError(f"{model.__name__}.{marker.via} is not a Ref field")


def via_name(resource: BaseModel | None, path: FieldPath, marker: KeysOf) -> str | None:
    """The name the via field of the `KeysOf` at *path* of *resource* holds."""
    holder: object = resource
    for name in (*path[:-1], marker.via):
        holder = _attribute(holder, name)
    return holder if isinstance(holder, str) else None


@functools.cache
def keys_of_sites() -> tuple[KeysOfSite, ...]:
    """Each `KeysOf` on a resource model."""
    return tuple(
        site for kind, model in RESOURCES.items() for site in _keys_of(kind, model, ())
    )


@functools.cache
def _by_path(
    sites: tuple[KeysOfSite, ...],
) -> Mapping[tuple[Kind, FieldPath], KeysOfSite]:
    return {(site.referrer, site.path): site for site in sites}


def keys_of_site(kind: Kind, path: FieldPath) -> KeysOfSite:
    """The `KeysOf` on *kind*'s model at *path*."""
    return _by_path(keys_of_sites())[kind, path]


def _keys_of(
    kind: Kind, model: type[BaseModel], path: FieldPath
) -> Iterator[KeysOfSite]:
    for name, info in model.model_fields.items():
        core, marks = marked(info.annotation, info.metadata)
        for marker in marks:
            if isinstance(marker, KeysOf):
                target = _via_kind(model, marker)
                yield KeysOfSite(kind, (*path, name), marker, target)
        if is_model(core):
            yield from _keys_of(kind, core, (*path, name))
        elif _items_hold_keys_of(kind, core):
            raise TypeError(f"{model.__name__}.{name} holds a KeysOf in its items")


def _items_hold_keys_of(kind: Kind, core: object) -> bool:
    if get_origin(core) not in {dict, tuple}:
        return False
    item, marks = marked(item_type(core))
    return (
        any(isinstance(mark, KeysOf) for mark in marks)
        or (is_model(item) and any(_keys_of(kind, item, ())))
        or _items_hold_keys_of(kind, item)
    )
