"""A module write built from the fetched reading, and whether it changes the module."""

from dataclasses import dataclass

from pyvelo.config.bindings.base import Source
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.helpers import module_data
from pyvelo.config.bindings.module_writes import (
    module_payload,
    put_creation,
    put_source,
)
from pyvelo.config.bindings.put_helpers import with_module
from pyvelo.config.execute_context import Context, new_resources
from pyvelo.config.flatten import flatten, under
from pyvelo.config.identity import ConfiguredWire, wire_of
from pyvelo.config.model import Edge, Profile, ResourceKey
from pyvelo.config.overlay import binding_fields, written
from pyvelo.config.read import observed_flat, read_profile, read_resource
from pyvelo.config.snapshot import EdgeWire, Module, ProfileWire, Snapshot
from pyvelo.config.state import Sending
from pyvelo.config.steps import Write
from pyvelo.core.json import Json, same_json
from pyvelo.wire.fills import completed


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


def _wire(snapshot: Snapshot, key: ResourceKey) -> ConfiguredWire:
    try:
        wire = wire_of(snapshot, key)
    except KeyError as error:
        raise PutError(f"{key.label} is not read") from error
    if not isinstance(wire, ProfileWire | EdgeWire):
        raise PutError(f"{key.label} has no modules")
    return wire


def _completed[W: ConfiguredWire](
    wire: W, key: ResourceKey, source: Module, context: Context
) -> W:
    filling = context.filling(key, source)
    if filling is None:
        return wire
    module, fill = filling
    data = completed(module, module_data(wire, module), fill)
    return with_module(wire, source, lambda found: found.update(data=data))


def build_write(step: Write, fetched: Snapshot, context: Context) -> ModuleWrite:
    """*step*'s update over the *fetched* wire, filled after the put when it completes.

    The fill goes after the put because bindings rebuild rows from templates
    that lack the fill's keys (a profile's routed port rows).
    """
    key, source = step.resource, module_of(step.source)
    read = _wire(fetched, key)
    ctx = Desired.of(fetched, context.version())
    value: Profile | Edge | None = None
    if step.creation:
        if not isinstance(read, ProfileWire):
            raise PutError(f"{key.label} has no creation writes")
        after = _completed(put_creation(read, source, ctx), key, source, context)
        reading = read_profile(after, ctx.names)
        fields = binding_fields(reading.value, source)
        leaves = observed_flat(reading).leaves
    else:
        reading = read_resource(fetched, key, ctx.names)
        if reading is None:
            raise PutError(f"{key.label} is not read")
        observed = reading.value
        new = key in new_resources(context)
        built = written(observed, context.desired[key], step, new=new)
        if not isinstance(built, Profile | Edge):
            raise PutError(f"{key.label} has no module writes")
        value = built
        after = _completed(put_source(read, source, value, ctx), key, source, context)
        fields = binding_fields(value, source)
        leaves = flatten(value).leaves
    module_id, before_data, before_refs = module_payload(read, source)
    _, data, refs = module_payload(after, source)
    same = same_json(data, before_data) and same_json(refs, before_refs)
    sending = Sending(frozenset(fields), under(leaves, fields))
    return ModuleWrite(module_id, data, refs, not same, value, sending)
