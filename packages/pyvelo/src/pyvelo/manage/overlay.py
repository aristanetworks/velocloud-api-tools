"""The user value a module write sends, rebuilt per binding field from leaves."""

from collections.abc import Collection, Generator, Iterable, Mapping
from contextlib import contextmanager
from dataclasses import replace
from typing import Final, TypeAliasType, get_args, override

from pydantic import BaseModel, ValidationError

from pyvelo.core.json import ABSENT, Absent, Json, Value, is_list
from pyvelo.manage.bindings import BY_KIND
from pyvelo.manage.bindings.base import Source
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.compare import FieldChange
from pyvelo.manage.flatten import (
    FieldPath,
    Leaves,
    flatten,
    is_model,
    item_type,
    path_order,
    render_path,
    shape_of,
    starts_with,
    tagged_member,
    under,
)
from pyvelo.manage.load import field_problems
from pyvelo.manage.location import Location
from pyvelo.manage.model import RESOURCES, Resource, segments_of
from pyvelo.manage.model.common import RENAMED_FROM, FieldProblem
from pyvelo.manage.model_path import annotation_at
from pyvelo.manage.owned import kept
from pyvelo.manage.ownership import Granular, KeyedMap, Kind, Ordered, Set, Tagged
from pyvelo.manage.read import field_adapter
from pyvelo.manage.state import with_changes
from pyvelo.manage.steps import Write
from pyvelo.manage.units import unit_of

_RENAMED: Final = RENAMED_FROM[0]
_PARTLY_LEFT: Final = "part of it would stay without the rest: it would have {}"


class UnfitValue(PutError):  # noqa: N818 (a refusal, not a failure)
    """A value to write that the user model refuses, with each field it is about."""

    problems: tuple[FieldProblem, ...]

    def __init__(self, problems: tuple[FieldProblem, ...]) -> None:
        """Keep *problems*, also as the only argument, so the error pickles."""
        super().__init__(problems)
        self.problems = problems

    @override
    def __str__(self) -> str:
        """The problems in one line, each at its field."""
        return "; ".join(f"{render_path(p)}: {why}" for p, why in self.problems)


@contextmanager
def _checking(model: type[BaseModel], at: FieldPath) -> Generator[None]:
    """Raise what is refused of the value at *at* in *model*, by its path there.

    A value rebuilt from leaves is refused by its path in the model that holds it.
    """
    try:
        yield
    except UnfitValue as error:
        raise UnfitValue(
            tuple(((*at[:-1], *path), why) for path, why in error.problems)
        ) from error
    except ValidationError as error:
        raise UnfitValue(
            tuple(
                ((*at, *path), why)
                for path, why in field_problems(error, annotation_at(model, at))
            )
        ) from error


def binding_fields(resource: Resource, source: Source) -> tuple[FieldPath, ...]:
    """The paths of *resource*'s binding fields whose binding writes to *source*."""
    return tuple(at.path for at in _locations(resource, source))


def _locations(resource: Resource, source: Source) -> tuple[Location, ...]:
    registries = BY_KIND[resource.kind]
    fields = [Location(b.field) for b in registries.resource if b.source == source]
    fields += [
        Location(b.field, s)
        for s in segments_of(resource)
        for b in registries.segment
        if b.source == source
    ]
    return tuple(fields)


def field_value(model: type[BaseModel], field: str, leaves: Leaves) -> object:
    """*model*'s field *field* rebuilt from its *leaves*, the inverse of flatten."""
    info = model.model_fields[field]
    _, shape = shape_of(info.annotation, info.metadata)
    own = under(leaves, ((field,),))
    built = _built(info.annotation, tuple(info.metadata), (field,), own)
    if isinstance(built, Absent):
        if _optional(info.annotation):
            return None
        if isinstance(shape, KeyedMap):
            built = {}
        elif isinstance(shape, Set | Ordered):
            built = []
        else:
            return info.get_default(call_default_factory=True)
    return field_adapter(model, field).validate_python(built)


def resource_of(kind: Kind, leaves: Leaves) -> Resource:
    """The resource of *kind* rebuilt from its *leaves*, the inverse of flatten."""
    model = RESOURCES[kind]
    return model.model_validate(_model(model, (), leaves))


def written(
    observed: Resource,
    desired: Resource,
    write: Write,
    *,
    new: bool,
    held: Collection[FieldPath],
) -> Resource:
    """*observed* with *write*'s binding fields as the write sends them.

    Under each key *held* names, which the reading lacks, the files' value stands
    in; the put leaves a held key as the VCO has it. A field held whole stays out.
    Raises `UnfitValue` when the VCO's values and the write's do not fit together.
    With anything held, only what the write itself makes unfit counts.
    """
    fields = set(_locations(desired, write.source))
    leaves: dict[FieldPath, Json] = {}
    if not new:
        fields |= set(_locations(observed, write.source))
        read = flatten(observed)
        stated = flatten(desired)
        stand_in = under(stated.leaves, held)
        base = replace(read, leaves={**read.leaves, **stand_in, **write.resent})
        leaves = _taken_over(
            desired.kind, write.changes, with_changes(base, write.changes).leaves
        )
        if held:
            own = (base.leaves, stated.leaves)
            _refuse_new_problems(type(observed), own, leaves)
    model = type(observed)
    parts: dict[str, object] = dict(observed)
    segments = {s: dict(v) for s, v in segments_of(observed).items()}
    for at in sorted(fields, key=lambda f: path_order(f.path)):
        with _checking(model, at.path):
            value = _desired(desired, at) if new else _rebuilt(model, at, leaves)
        if not new and at.segment is None:
            value = _renames_kept(value, _desired(desired, at))
        if new and kept(_owner(model, at), at.name, value):
            continue
        if at.segment is None:
            parts[at.name] = value
        else:
            segments.setdefault(at.segment, {})[at.name] = value
    if "segments" in parts:
        segment_model = _segment_model(model)
        checked: dict[str, BaseModel] = {}
        for s, own in segments.items():
            with _checking(model, ("segments", s)):
                checked[s] = _checked(segment_model, own, whole=not held)
        parts["segments"] = checked
    with _checking(model, ()):
        return _checked(model, parts, whole=not held)


def _taken_over(
    kind: Kind, changes: Iterable[FieldChange], leaves: Leaves
) -> dict[FieldPath, Json]:
    """*leaves* without the inherited side of each unit that *changes* take over.

    An earlier write of the profile can give the edge an inherited value there.
    """
    gone = {
        unit.inherited
        for change in changes
        if change.desired is not ABSENT
        and (unit := unit_of(kind, change.path)) is not None
        and starts_with(change.path, unit.overridden)
    }
    return {
        path: value
        for path, value in leaves.items()
        if not any(starts_with(path, side) for side in gone)
    }


def _refuse_new_problems(
    model: type[BaseModel], own: Iterable[Leaves], merged: Leaves
) -> None:
    """Raise what is wrong with a *model* of *merged* and with none of its *own* parts.

    What is wrong with the VCO's values or the files' alone comes from a field that
    is not read, which neither may state.
    """
    known = {problem for leaves in own for problem in _unfit(model, leaves)}
    if problems := tuple(p for p in _unfit(model, merged) if p not in known):
        raise UnfitValue(problems)


def _unfit(model: type[BaseModel], leaves: Leaves) -> tuple[FieldProblem, ...]:
    try:
        with _checking(model, ()):
            _ = model.model_validate(_model(model, (), leaves))
    except UnfitValue as error:
        return error.problems
    return ()


def _checked[M: BaseModel](
    model: type[M], parts: Mapping[str, object], *, whole: bool
) -> M:
    """A *model* of *parts*, each checked already; *whole* checks them together."""
    return (
        model.model_validate(parts) if whole else model.model_construct(None, **parts)
    )


def _renamed(item: object, stated: object) -> object:
    if not isinstance(item, BaseModel) or not isinstance(stated, BaseModel):
        return item
    old = getattr(stated, _RENAMED, None)  # nested items are not one model type
    return item if old is None else item.model_copy(update={_RENAMED: old})


def _renames_kept(value: object, stated: object) -> object:
    """*value*'s items with `renamed_from` as *stated* gives it; leaves drop it."""
    if not isinstance(value, dict) or not isinstance(stated, Mapping):
        return value
    return {key: _renamed(item, stated.get(key)) for key, item in value.items()}


def _rebuilt(model: type[BaseModel], at: Location, leaves: Leaves) -> object:
    depth = len(at.path) - 1
    own = {p[depth:]: v for p, v in under(leaves, (at.path,)).items()}
    return field_value(_owner(model, at), at.name, own)


def _desired(desired: Resource, at: Location) -> object:
    holder = desired if at.segment is None else segments_of(desired)[at.segment]
    return getattr(holder, at.name)


def _owner(model: type[BaseModel], at: Location) -> type[BaseModel]:
    return model if at.segment is None else _segment_model(model)


def _segment_model(model: type[BaseModel]) -> type[BaseModel]:
    core, _ = shape_of(model.model_fields["segments"].annotation)
    found = item_type(core)
    if not is_model(found):
        raise TypeError(f"{model.__name__}'s segments are not models")
    return found


def _optional(annotation: object) -> bool:
    while isinstance(annotation, TypeAliasType):
        annotation = annotation.__value__
    return type(None) in get_args(annotation)


def _model(model: type[BaseModel], path: FieldPath, leaves: Leaves) -> dict[str, Json]:
    if leaves.get(path) == {}:
        return {}
    found: dict[str, Json] = {}
    for name, info in model.model_fields.items():
        at = (*path, name)
        value = _built(info.annotation, tuple(info.metadata), at, under(leaves, (at,)))
        if not isinstance(value, Absent):
            found[name] = value
    return found


def _built(
    annotation: object,
    metadata: tuple[object, ...],
    path: FieldPath,
    leaves: Leaves,
) -> Value:
    if not leaves:
        return ABSENT
    core, shape = shape_of(annotation, metadata)
    depth = len(path)
    match shape:
        case Granular() if is_model(core):
            built: Json = _model(core, path, leaves)
        case Tagged(key=key):
            member = tagged_member(core, key, leaves.get((*path, key)))
            if member is None:
                raise UnfitValue(((path, _PARTLY_LEFT.format(f"no {key}")),))
            built = _model(member, path, leaves)
        case KeyedMap():
            keys = dict.fromkeys(p[depth] for p in leaves if len(p) > depth)
            built = {
                key: item
                for key in keys
                if not isinstance(
                    item := _built(
                        item_type(core),
                        (),
                        (*path, key),
                        under(leaves, ((*path, key),)),
                    ),
                    Absent,
                )
            }
        case Set():
            built = [p[depth] for p in leaves if len(p) == depth + 1]
        case Ordered():
            order = leaves.get(path)
            if not is_list(order):
                raise UnfitValue(((path, _PARTLY_LEFT.format("no order")),))
            built = [leaves[(*path, str(key))] for key in order]
        case _:
            built = leaves[path]
    return built
