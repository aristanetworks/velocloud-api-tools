"""Walking a resource's `Ref` and `KeysOf` markers with their values and paths."""

import functools
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import NamedTuple, cast, get_origin

from pydantic import BaseModel

from pyvelo.manage.flatten import FieldPath, is_model, item_type, marked
from pyvelo.manage.model import RESOURCES, ResourceKey
from pyvelo.manage.ownership import KeysOf, Kind, Ordered, Ref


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
    for child in _children(None, (), resource, ()):
        yield from _value(child.annotation, child.metadata, child.value, child.path)


def references(resource: BaseModel) -> frozenset[ResourceKey]:
    """Every resource that a `Ref` field of *resource* names."""
    sites = marker_sites(resource)
    return frozenset(site.referenced for site in sites if site.referenced is not None)


@dataclass(frozen=True)
class _Child:
    slot: object
    """The field name, the map key or the item index that holds the value."""
    annotation: object
    metadata: tuple[object, ...]
    value: object
    path: FieldPath


def _children(
    core: object, marks: tuple[object, ...], value: object, path: FieldPath
) -> Iterator[_Child]:
    if isinstance(value, BaseModel):
        for name, info in type(value).model_fields.items():
            yield _Child(
                name,
                info.annotation,
                tuple(info.metadata),
                _attribute(value, name),
                (*path, name),
            )
    elif isinstance(value, dict):
        # isinstance narrows to dict[Unknown, Unknown]; the annotation types the items
        for key, item in cast("dict[object, object]", value).items():
            yield _Child(key, item_type(core), (), item, (*path, str(key)))
    elif isinstance(value, tuple) and get_origin(core) is tuple:
        keyed = next((m for m in marks if isinstance(m, Ordered)), None)
        # isinstance narrows to tuple[Unknown, ...]; the annotation types the items
        items = cast("tuple[object, ...]", value)
        for index, item in enumerate(items):
            at = path if keyed is None else (*path, str(_attribute(item, keyed.key)))
            yield _Child(index, item_type(core), (), item, at)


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
    for child in _children(core, marks, value, path):
        yield from _value(child.annotation, child.metadata, child.value, child.path)


def with_refs[M: BaseModel](value: M, names: Mapping[ResourceKey, str]) -> M:
    """*value* with each `Ref` naming a key of *names* naming its new name instead.

    Unchanged parts are kept as they are: with nothing to rename, *value* itself.
    """
    update: dict[str, object] = {}
    for child in _children(None, (), value, ()):
        now = _with_new_names(child.annotation, child.metadata, child.value, names)
        if now is not child.value and isinstance(child.slot, str):
            update[child.slot] = now
    return value.model_copy(update=update) if update else value


def _with_new_names(
    annotation: object,
    metadata: tuple[object, ...],
    value: object,
    names: Mapping[ResourceKey, str],
) -> object:
    core, marks = marked(annotation, metadata)
    ref = next((m for m in marks if isinstance(m, Ref)), None)
    if ref is not None and isinstance(value, str):
        return names.get(ResourceKey(ref.kind, value), value)
    if isinstance(value, BaseModel):
        return with_refs(value, names)
    children = tuple(_children(core, marks, value, ()))
    now = [_with_new_names(c.annotation, c.metadata, c.value, names) for c in children]
    if all(n is c.value for n, c in zip(now, children, strict=True)):
        return value
    if isinstance(value, dict):
        return {c.slot: n for n, c in zip(now, children, strict=True)}
    return tuple(now)


def _attribute(value: object, name: str) -> object:
    # pydantic types model attributes as Any; the walk reads them as plain objects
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


def via_name(resource: BaseModel | None, marker: KeysOf) -> str | None:
    """The name *resource*'s via field of *marker* holds."""
    holder = _attribute(resource, marker.via)
    return holder if isinstance(holder, str) else None


@functools.cache
def keys_of_sites() -> tuple[KeysOfSite, ...]:
    """Each `KeysOf` on a resource model."""
    return tuple(
        site for kind, model in RESOURCES.items() for site in _keys_of(kind, model, ())
    )


@functools.cache
def keys_of_site(kind: Kind, path: FieldPath) -> KeysOfSite:
    """The `KeysOf` on *kind*'s model at *path*."""
    sites = {(site.referrer, site.path): site for site in keys_of_sites()}
    return sites[kind, path]


class MarkedField(NamedTuple):
    """One field of a model, by its path from the root, with its core type and marks."""

    owner: type[BaseModel]
    path: FieldPath
    core: object
    marks: tuple[object, ...]


def marked_fields(model: type[BaseModel], path: FieldPath) -> Iterator[MarkedField]:
    """Every field of *model* and of the models it nests, under *path*."""
    for name, info in model.model_fields.items():
        core, marks = marked(info.annotation, info.metadata)
        yield MarkedField(model, (*path, name), core, marks)
        if is_model(core):
            yield from marked_fields(core, (*path, name))


def _keys_of(
    kind: Kind, model: type[BaseModel], path: FieldPath
) -> Iterator[KeysOfSite]:
    for field in marked_fields(model, path):
        for marker in field.marks:
            if isinstance(marker, KeysOf):
                target = _via_kind(RESOURCES[kind], marker)
                yield KeysOfSite(kind, field.path, marker, target)
        if _items_hold_keys_of(field.core):
            name = f"{field.owner.__name__}.{field.path[-1]}"
            raise TypeError(f"{name} holds a KeysOf in its items")


def _items_hold_keys_of(core: object) -> bool:
    if get_origin(core) not in {dict, tuple}:
        return False
    item, marks = marked(item_type(core))
    return (
        any(isinstance(mark, KeysOf) for mark in marks)
        or (is_model(item) and _holds_keys_of(item))
        or _items_hold_keys_of(item)
    )


def _holds_keys_of(model: type[BaseModel]) -> bool:
    return any(
        any(isinstance(mark, KeysOf) for mark in field.marks)
        or _items_hold_keys_of(field.core)
        for field in marked_fields(model, ())
    )
