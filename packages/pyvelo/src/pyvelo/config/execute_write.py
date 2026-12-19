"""A module write built from the fetched reading, and whether it changes the module."""

from dataclasses import dataclass
from typing import NamedTuple

from pydantic import ValidationError

from pyvelo.config.bindings.base import Names, Source
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.helpers import module_data
from pyvelo.config.bindings.module_writes import (
    module_payload,
    put_creation,
    put_source,
)
from pyvelo.config.bindings.put_helpers import with_module
from pyvelo.config.compliance import edge_profile_data
from pyvelo.config.execute_context import Context, new_resources
from pyvelo.config.flatten import flatten, under
from pyvelo.config.identity import wire_of
from pyvelo.config.model import Edge, Profile, ResourceKey
from pyvelo.config.overlay import binding_fields, written
from pyvelo.config.read import observed_flat, read_profile, read_resource
from pyvelo.config.snapshot import EdgeWire, Module, ProfileWire, Snapshot
from pyvelo.config.state import ModuleKey, Sending
from pyvelo.config.steps import Write
from pyvelo.core.json import Json, same_json
from pyvelo.wire.fills import (
    completed,
    completed_after_put,
    completed_edge,
    is_edge_module,
    is_filled_module,
)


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


def _wire(snapshot: Snapshot, key: ResourceKey) -> ProfileWire | EdgeWire:
    try:
        wire = wire_of(snapshot, key)
    except KeyError as error:
        raise PutError(f"{key.label} is not read") from error
    if not isinstance(wire, ProfileWire | EdgeWire):
        raise PutError(f"{key.label} has no modules")
    return wire


class _Put(NamedTuple):
    read: ProfileWire | EdgeWire
    after: ProfileWire | EdgeWire
    """The wire after the put, and after the fill once `_completed` adds it."""
    value: Profile | Edge | None
    """The user value written; None for a creation write."""
    names: Names


def _put(step: Write, fetched: Snapshot, context: Context) -> _Put:
    key, source = step.resource, module_of(step.source)
    read = _wire(fetched, key)
    ctx = Desired.of(fetched, context.version())
    if step.creation:
        if not isinstance(read, ProfileWire):
            raise PutError(f"{key.label} has no creation writes")
        return _Put(read, put_creation(read, source, ctx), None, ctx.names)
    reading = read_resource(fetched, key, ctx.names)
    if reading is None:
        raise PutError(f"{key.label} is not read")
    new = key in new_resources(context)
    built = written(reading.value, context.desired[key], step, new=new)
    if not isinstance(built, Profile | Edge):
        raise PutError(f"{key.label} has no module writes")
    return _Put(read, put_source(read, source, built, ctx), built, ctx.names)


def _completed(put: _Put, key: ResourceKey, source: Module, context: Context) -> _Put:
    fill = context.fill
    if fill is None:
        return put
    data = module_data(put.after, source)
    if isinstance(put.after, EdgeWire):
        if not is_edge_module(source):
            return put
        profile = edge_profile_data(put.after, source)
        data = completed_edge(source, data, profile, fill)
    elif (
        not is_filled_module(source) or ModuleKey(key, source) not in context.decisions
    ):
        return put
    elif context.filling(key, source) is None:
        data = completed_after_put(source, data, module_data(put.read, source), fill)
    else:
        data = completed(source, data, fill)
    after = with_module(put.after, source, lambda found: found.update(data=data))
    return put._replace(after=after)


def put_data(
    step: Write, fetched: Snapshot, context: Context
) -> dict[str, Json] | None:
    """The data *step*'s put leaves in its module before any fill; None if unbuilt."""
    try:
        put = _put(step, fetched, context)
    except (PutError, ValidationError):
        return None
    return module_data(put.after, module_of(step.source))


def build_write(step: Write, fetched: Snapshot, context: Context) -> ModuleWrite:
    """*step*'s update over the *fetched* wire, with the fill it carries."""
    source = module_of(step.source)
    # The fill goes after the put: bindings rebuild rows from templates lacking it.
    unfilled = _put(step, fetched, context)
    put = _completed(unfilled, step.resource, source, context)
    if put.value is None:
        if not isinstance(put.after, ProfileWire):
            raise PutError(f"{step.resource.label} has no creation writes")
        reading = read_profile(put.after, put.names)
        fields = binding_fields(reading.value, source)
        leaves = observed_flat(reading).leaves
    else:
        fields = binding_fields(put.value, source)
        leaves = flatten(put.value).leaves
    module_id, before_data, before_refs = module_payload(put.read, source)
    _, data, refs = module_payload(put.after, source)
    # An edge's fill rides on a write its put changes; it never makes one alone.
    changing = unfilled if isinstance(put.after, EdgeWire) else put
    _, changed_data, changed_refs = module_payload(changing.after, source)
    same = same_json(changed_data, before_data) and same_json(changed_refs, before_refs)
    sending = Sending(frozenset(fields), under(leaves, fields))
    return ModuleWrite(module_id, data, refs, not same, put.value, sending)
