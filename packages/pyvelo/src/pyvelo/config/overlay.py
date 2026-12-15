"""The user value a module write sends, rebuilt per binding field from leaves."""

from collections.abc import Mapping
from typing import Final, TypeAliasType, cast, get_args

from pydantic import BaseModel

from pyvelo.config.bindings import BY_KIND
from pyvelo.config.bindings.base import Source
from pyvelo.config.flatten import (
    FieldPath,
    flatten,
    item_type,
    owned_when_stated,
    shape_of,
    starts_with,
)
from pyvelo.config.model import Resource
from pyvelo.config.ownership import Granular, KeyedMap, Ordered, Set
from pyvelo.config.read import field_adapter
from pyvelo.config.steps import Write
from pyvelo.core.json import Absent, Json

_MISSING: Final = object()


def binding_fields(resource: Resource, source: Source) -> tuple[FieldPath, ...]:
    """The binding fields of *resource* whose binding writes to *source*."""
    registries = BY_KIND[resource.kind]
    fields: list[FieldPath] = [
        (b.field,) for b in registries.resource if b.source == source
    ]
    segments: Mapping[str, object] = getattr(resource, "segments", {})
    fields += [
        ("segments", s, b.field)
        for s in segments
        for b in registries.segment
        if b.source == source
    ]
    return tuple(fields)


def field_value(
    model: type[BaseModel], field: str, leaves: Mapping[FieldPath, Json]
) -> object:
    """*model*'s field *field* rebuilt from its *leaves*, the inverse of flatten."""
    info = model.model_fields[field]
    _, shape = shape_of(info.annotation, info.metadata)
    under = _under(leaves, (field,))
    built = _built(info.annotation, tuple(info.metadata), (field,), under)
    if built is _MISSING:
        if _optional(info.annotation):
            return None
        if isinstance(shape, KeyedMap):
            built = {}
        elif isinstance(shape, Set | Ordered):
            built = []
        else:
            return info.get_default(call_default_factory=True)
    return field_adapter(model, field).validate_python(built)


def written(
    observed: Resource, desired: Resource, write: Write, *, new: bool
) -> Resource:
    """*observed* with *write*'s binding fields as the write sends them."""
    fields = set(binding_fields(desired, write.source))
    leaves: dict[FieldPath, Json] = {}
    if not new:
        fields |= set(binding_fields(observed, write.source))
        leaves = dict(flatten(observed).leaves)
        for change in write.changes:
            if isinstance(change.desired, Absent):
                _ = leaves.pop(change.path, None)
            else:
                leaves[change.path] = change.desired
    model = type(observed)
    parts: dict[str, object] = dict(observed)
    segments = {s: dict(v) for s, v in getattr(observed, "segments", {}).items()}
    for path in sorted(fields):
        value = _desired(desired, path) if new else _rebuilt(model, path, leaves)
        owner = model if len(path) == 1 else _segment_model(model)
        if new and value is None and owned_when_stated(owner, path[-1]):
            continue
        if len(path) == 1:
            parts[path[0]] = value
        else:
            segments.setdefault(path[1], {})[path[2]] = value
    if "segments" in parts:
        segment_model = _segment_model(model)
        parts["segments"] = {
            s: segment_model.model_validate(own) for s, own in segments.items()
        }
    return model.model_validate(parts)


def _rebuilt(
    model: type[BaseModel], path: FieldPath, leaves: Mapping[FieldPath, Json]
) -> object:
    if len(path) == 1:
        return field_value(model, path[0], leaves)
    own = {p[2:]: v for p, v in _under(leaves, path).items()}
    return field_value(_segment_model(model), path[2], own)


def _desired(desired: Resource, path: FieldPath) -> object:
    if len(path) == 1:
        return getattr(desired, path[0])
    segments: Mapping[str, BaseModel] = getattr(desired, "segments", {})
    segment = segments[path[1]]
    return getattr(segment, path[2])


def _segment_model(model: type[BaseModel]) -> type[BaseModel]:
    core, _ = shape_of(model.model_fields["segments"].annotation)
    return cast("type[BaseModel]", item_type(core))


def _optional(annotation: object) -> bool:
    while isinstance(annotation, TypeAliasType):
        annotation = annotation.__value__
    return type(None) in get_args(annotation)


def _under(leaves: Mapping[FieldPath, Json], path: FieldPath) -> dict[FieldPath, Json]:
    return {p: v for p, v in leaves.items() if starts_with(p, path)}


def _model(
    model: type[BaseModel], path: FieldPath, leaves: Mapping[FieldPath, Json]
) -> dict[str, object]:
    if leaves.get(path) == {}:
        return {}
    found: dict[str, object] = {}
    for name, info in model.model_fields.items():
        at = (*path, name)
        value = _built(info.annotation, tuple(info.metadata), at, _under(leaves, at))
        if value is not _MISSING:
            found[name] = value
    return found


def _built(
    annotation: object,
    metadata: tuple[object, ...],
    path: FieldPath,
    leaves: Mapping[FieldPath, Json],
) -> object:
    if not leaves:
        return _MISSING
    core, shape = shape_of(annotation, metadata)
    depth = len(path)
    match shape:
        case Granular() if isinstance(core, type) and issubclass(core, BaseModel):
            built: object = _model(core, path, leaves)
        case KeyedMap():
            keys = dict.fromkeys(p[depth] for p in leaves if len(p) > depth)
            built = {
                key: _built(
                    item_type(core), (), (*path, key), _under(leaves, (*path, key))
                )
                for key in keys
            }
        case Set():
            built = [p[depth] for p in leaves if len(p) == depth + 1]
        case Ordered():
            order = cast("list[Json]", leaves[path])
            built = [leaves[(*path, str(key))] for key in order]
        case _:
            built = leaves[path]
    return built
