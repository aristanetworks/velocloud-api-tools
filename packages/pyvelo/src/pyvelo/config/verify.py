"""After a step: a write or call checked by its re-read; others by the names read."""

from collections.abc import Collection, Mapping
from typing import assert_never

from pyvelo.config.compare import same_value
from pyvelo.config.flatten import FieldPath, flatten, render_path, within
from pyvelo.config.identity import ids_by_name, names_shown
from pyvelo.config.model import Resource, ResourceKey
from pyvelo.config.operations import Operation, is_rename
from pyvelo.config.overlay import binding_fields
from pyvelo.config.read import Observation, Seen, observed_flat
from pyvelo.config.snapshot import Module, Snapshot
from pyvelo.config.steps import is_held_key
from pyvelo.core.json import ABSENT, Json


def _differing(
    read: Mapping[FieldPath, Json],
    sent: Mapping[FieldPath, Json],
    fields: Collection[FieldPath],
) -> tuple[str, ...]:
    paths = {path for path in read.keys() | sent.keys() if within(path, fields)}
    return tuple(
        render_path(path)
        for path in sorted(paths)
        if not same_value(read.get(path, ABSENT), sent.get(path, ABSENT))
    )


def write_problems(
    observation: Observation,
    value: Resource,
    source: Module,
    *,
    preserved: Collection[FieldPath] = (),
) -> tuple[str, ...]:
    """The paths under *source*'s binding fields where the reading is not *value*.

    Only keys held before the write and deliberately left alone may stay unreadable.
    """
    fields = {
        *binding_fields(value, source),
        *binding_fields(observation.value, source),
    }
    keys = {p for p in observation.held if is_held_key(p) and p in preserved}
    unread = sorted(p for p in observation.held if within(p, fields) and p not in keys)
    if unread:
        return tuple(map(render_path, unread))
    sent = {p: v for p, v in flatten(value).leaves.items() if not within(p, keys)}
    return _differing(observed_flat(observation).leaves, sent, fields)


def _written(
    op: Operation, seen: Seen, desired: Mapping[FieldPath, Json]
) -> tuple[str, ...]:
    if op.writes is None:
        raise ValueError(f"{type(op).__name__} is verified by a field it does not name")
    key = op.resource
    found = seen.get(key)
    if found is None:
        return (f"{key.label} is not read",)
    if paths := _differing(observed_flat(found).leaves, desired, (op.writes,)):
        return (f"{key.label} reads differently after the call: {', '.join(paths)}",)
    return ()


def _shown(op: Operation, seen: Seen) -> tuple[str, ...]:
    found = seen.get(op.resource)
    shown = frozenset() if found is None else found.shown
    return () if op.done(shown) else ("the re-read does not show the call's effect",)


def _rename_problems(op: Operation, snapshot: Snapshot) -> tuple[str, ...]:
    if not is_rename(op):
        raise ValueError(f"{type(op).__name__} is verified as a rename it is not")
    key, shown = op.resource, names_shown(op.resource.kind, snapshot)
    return (
        *(() if key.name in shown else (_not_read(key),)),
        *((f"{key.kind} {op.old!r} is still read",) if op.old in shown else ()),
    )


def _not_read(key: ResourceKey) -> str:
    return f"no {key.kind} named {key.name!r} is read"


def _created(
    key: ResourceKey, found: int | None, new_id: int | None
) -> tuple[str, ...]:
    if found is None:
        return (_not_read(key),)
    if found != new_id:
        return (f"{key.label} reads with ID {found}, not {new_id}",)
    return ()


def call_problems(
    op: Operation,
    snapshot: Snapshot,
    new_id: int | None,
    *,
    seen: Seen,
    desired: Mapping[FieldPath, Json],
) -> tuple[str, ...]:
    """What the re-read shows wrong after *op*, by the rule its record names.

    *desired* is the leaves the documents give *op*'s resource.
    """
    key = op.resource
    found = ids_by_name(key.kind, snapshot).get(key.name)
    match op.verified_by:
        case "deleted":
            return () if found is None else (f"{key.label} is still read",)
        case "created":
            return _created(key, found, new_id)
        case "unread":
            return ()
        case "written":
            return _written(op, seen, desired)
        case "shown":
            return _shown(op, seen)
        case "renamed":
            return _rename_problems(op, snapshot)
        case _:
            assert_never(op.verified_by)
