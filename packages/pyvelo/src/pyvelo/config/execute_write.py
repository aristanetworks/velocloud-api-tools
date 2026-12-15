"""A module write built from the fetched reading, and whether it changes the module."""

from collections.abc import Collection, Mapping
from dataclasses import dataclass

from pyvelo.config.bindings.base import Source
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.module_writes import (
    module_payload,
    put_creation,
    put_source,
    wire_of,
)
from pyvelo.config.execute_record import Context, new_resources
from pyvelo.config.flatten import FieldPath, flatten, starts_with
from pyvelo.config.model import Edge, Profile, ResourceKey
from pyvelo.config.overlay import binding_fields, written
from pyvelo.config.read import observed_flat, read_profile, read_resource
from pyvelo.config.snapshot import EdgeWire, Module, ProfileWire, Snapshot
from pyvelo.config.state import Sending
from pyvelo.config.steps import Write
from pyvelo.core.json import Json, same_json


@dataclass(frozen=True)
class ModuleWrite:
    """The update to send, whether it changes the module, its value and its marker."""

    module_id: int
    data: dict[str, Json]
    refs: dict[str, Json]
    changes: bool
    value: Profile | Edge | None
    """The user value written; None for a creation write."""
    sending: Sending


def module_of(source: Source) -> Module:
    """*source* as a module; PutError for a record or object."""
    if source in ("record", "object"):
        raise PutError(f"{source} is not a module")
    return source


def under(
    leaves: Mapping[FieldPath, Json], fields: Collection[FieldPath]
) -> dict[FieldPath, Json]:
    """The *leaves* under any of *fields*."""
    return {p: v for p, v in leaves.items() if any(starts_with(p, f) for f in fields)}


def _wire(snapshot: Snapshot, key: ResourceKey) -> ProfileWire | EdgeWire:
    try:
        wire = wire_of(snapshot, key)
    except KeyError as error:
        raise PutError(f"{key.label} is not read") from error
    if not isinstance(wire, ProfileWire | EdgeWire):
        raise PutError(f"{key.label} has no modules")
    return wire


def _put(
    wire: ProfileWire | EdgeWire, source: Module, value: Profile | Edge, ctx: Desired
) -> ProfileWire | EdgeWire:
    if isinstance(wire, ProfileWire):
        return put_source(wire, source, value, ctx)
    return put_source(wire, source, value, ctx)


def build_write(step: Write, fetched: Snapshot, context: Context) -> ModuleWrite:
    """*step*'s update over the *fetched* wire; PutError when it cannot be built."""
    key, source = step.resource, module_of(step.source)
    wire = _wire(fetched, key)
    ctx = Desired.of(fetched, context.version())
    value: Profile | Edge | None = None
    if step.creation:
        if not isinstance(wire, ProfileWire):
            raise PutError(f"{key.label} has no creation writes")
        after = put_creation(wire, source, ctx)
        reading = read_profile(after, ctx.names)
        fields = binding_fields(reading.value, source)
        leaves = observed_flat(reading).leaves
    else:
        reading = read_resource(fetched, key)
        if reading is None:
            raise PutError(f"{key.label} is not read")
        observed = reading.value
        new = key in new_resources(context)
        built = written(observed, context.desired[key], step, new=new)
        if not isinstance(built, Profile | Edge):
            raise PutError(f"{key.label} has no module writes")
        value = built
        after = _put(wire, source, value, ctx)
        fields = binding_fields(value, source)
        leaves = flatten(value).leaves
    module_id, before_data, before_refs = module_payload(wire, source)
    _, data, refs = module_payload(after, source)
    same = same_json(data, before_data) and same_json(refs, before_refs)
    sending = Sending(frozenset(fields), under(leaves, fields))
    return ModuleWrite(module_id, data, refs, not same, value, sending)
