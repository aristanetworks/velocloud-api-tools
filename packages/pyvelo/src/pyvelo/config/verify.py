"""Checks after a step: a write by its re-read, a create or delete by its object."""

from typing import assert_never

from pyvelo.config.compare import same_value
from pyvelo.config.flatten import flatten, render_path, within
from pyvelo.config.identity import ids_by_name
from pyvelo.config.model import Resource
from pyvelo.config.operations import Operation
from pyvelo.config.overlay import binding_fields
from pyvelo.config.read import Observation, observed_flat
from pyvelo.config.snapshot import Module, Snapshot
from pyvelo.core.json import ABSENT


def write_problems(
    observation: Observation, value: Resource, source: Module
) -> tuple[str, ...]:
    """The paths under *source*'s binding fields where the reading is not *value*."""
    fields = {
        *binding_fields(value, source),
        *binding_fields(observation.value, source),
    }
    read = observed_flat(observation).leaves
    sent = flatten(value).leaves
    paths = {path for path in read.keys() | sent.keys() if within(path, fields)}
    return tuple(
        render_path(path)
        for path in sorted(paths)
        if not same_value(read.get(path, ABSENT), sent.get(path, ABSENT))
    )


def call_problems(
    op: Operation, snapshot: Snapshot, new_id: int | None
) -> tuple[str, ...]:
    """What *snapshot* shows wrong after *op*: a create's object, a delete's absence."""
    key = op.resource
    found = ids_by_name(key.kind, snapshot).get(key.name)
    match op.verified_by:
        case "deleted":
            return () if found is None else (f"{key.label} is still read",)
        case "created" if found is None:
            return (f"no {key.kind} named {key.name!r} is read",)
        case "created" if found != new_id:
            return (f"{key.label} reads with ID {found}, not {new_id}",)
        case "created" | "written" | "shown" | "unread":
            return ()
        case _:
            assert_never(op.verified_by)
