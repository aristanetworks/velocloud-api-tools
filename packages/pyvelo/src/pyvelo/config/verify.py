"""Checks after a step: a write by its re-read, a create or delete by its object."""

from collections.abc import Mapping

from pyvelo.config import operations as ops
from pyvelo.config.flatten import flatten, render_path, starts_with
from pyvelo.config.model import Resource, ResourceKey
from pyvelo.config.operations import Operation
from pyvelo.config.overlay import binding_fields
from pyvelo.config.read import Observation, observed_flat
from pyvelo.config.snapshot import Module, Snapshot, vco_id
from pyvelo.core.json import ABSENT, Json, same_json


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
    paths = {
        path
        for path in read.keys() | sent.keys()
        if any(starts_with(path, field) for field in fields)
    }
    return tuple(
        render_path(path)
        for path in sorted(paths)
        if not _same(read.get(path, ABSENT), sent.get(path, ABSENT))
    )


def _same(read: object, sent: object) -> bool:
    if read is ABSENT or sent is ABSENT:
        return read is sent
    return same_json(read, sent)


def _rows(snapshot: Snapshot, key: ResourceKey) -> Mapping[str, Mapping[str, Json]]:
    match key.kind:
        case "Profile":
            return {name: wire.record for name, wire in snapshot.profiles.items()}
        case "Edge":
            return {name: wire.record for name, wire in snapshot.edges.items()}
        case "AddressGroup":
            return snapshot.address_groups


def call_problems(
    op: Operation, snapshot: Snapshot, new_id: int | None
) -> tuple[str, ...]:
    """What *snapshot* shows wrong after *op*: a create's object, a delete's absence."""
    key = op.resource
    row = _rows(snapshot, key).get(key.name)
    if isinstance(op, ops.DELETES):
        return () if row is None else (f"{key.label} is still read",)
    if not isinstance(op, ops.CREATES):
        return ()
    if row is None:
        return (f"no {key.kind} named {key.name!r} is read",)
    found = vco_id(row)
    if found != new_id:
        return (f"{key.label} reads with ID {found}, not {new_id}",)
    return ()
