"""A module write built from the fetched reading, and whether it changes the module."""

from dataclasses import dataclass, replace
from typing import NamedTuple

from pydantic import ValidationError

from pyvelo.core.json import Json, same_json
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.bindings.desired import Desired, PutError
from pyvelo.manage.bindings.edge_lan import EdgeLan
from pyvelo.manage.bindings.helpers import as_object, edge_profile_data, module_data
from pyvelo.manage.bindings.module_writes import (
    module_payload,
    module_version,
    put_creation,
    put_source,
    refs_to_send,
    stored_module,
)
from pyvelo.manage.bindings.put_helpers import with_module
from pyvelo.manage.bindings.unreadable_rules import stored_rules, without_rules
from pyvelo.manage.compliance import PutModule
from pyvelo.manage.execute_context import Context, new_resources
from pyvelo.manage.flatten import FieldPath, flatten, path_order, under
from pyvelo.manage.identity import wire_of
from pyvelo.manage.merged_values import merged_value, released_by
from pyvelo.manage.model import Edge, Profile, ResourceKey
from pyvelo.manage.model.edge_overrides import VLAN_OVERRIDES
from pyvelo.manage.overlay import binding_fields
from pyvelo.manage.read import observed_flat, read_edge_view, read_profile
from pyvelo.manage.snapshot import (
    EdgeWire,
    Module,
    ProfileWire,
    Snapshot,
)
from pyvelo.manage.state import ModuleKey, Sending
from pyvelo.manage.steps import Write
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
    version: str
    """The version of the module the write was built from."""
    data: dict[str, Json]
    refs: dict[str, Json] | None
    """The refs to send; None leaves them out, and the VCO keeps its own."""
    changes: bool
    changes_data: bool
    """Whether the data to send differs from the data the write was built from."""
    value: Profile | Edge | None
    """The user value written; None for a creation write."""
    sending: Sending
    preserved: frozenset[FieldPath]
    """The keys the reading held before the write and the write left as they were."""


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
    """The wire as fetched."""
    after: ProfileWire | EdgeWire
    """The wire after the put, before any fill."""
    preserved: frozenset[FieldPath]
    value: Profile | Edge
    """The user value written."""


class _Creation(NamedTuple):
    read: ProfileWire
    """The new profile's wire as fetched."""
    after: ProfileWire
    """The wire after the creation write, before any fill."""
    names: Names
    """The names the creation write resolved, to read the written profile back."""


def _put(step: Write, fetched: Snapshot, context: Context) -> _Put | _Creation:
    key, source = step.resource, step.source
    read = _wire(fetched, key)
    ctx = Desired.of(fetched, context.version(), comment_stamp=context.comment_stamp)
    if step.creation:
        if not isinstance(read, ProfileWire):
            raise PutError(f"{key.label} has no creation writes")
        return _Creation(read, put_creation(read, source, ctx), ctx.names)
    if isinstance(read, EdgeWire):
        lan = EdgeLan(read, ctx.names)
        reading = read_edge_view(lan)
    else:
        lan = None
        reading = read_profile(read, ctx.names, filed_as=key.name)
    released = released_by(step, reading.held)
    outgrown = {(*VLAN_OVERRIDES, str(vlan_id)) for vlan_id in reading.outgrown}
    if newly := released - context.released.get(key, frozenset()) - outgrown:
        told = "; ".join(reading.held[path] for path in sorted(newly, key=path_order))
        raise PutError(f"{key.label} can no longer be read as planned: {told}")
    ctx = replace(ctx, released=released)
    built = merged_value(step, reading, context, new=key in new_resources(context))
    if not isinstance(built, Profile | Edge):
        raise PutError(f"{key.label} has no module writes")
    return _Put(
        read,
        put_source(read, source, built, ctx, lan=lan),
        frozenset(reading.held) - ctx.released,
        built,
    )


def _filled_data(
    read: ProfileWire | EdgeWire,
    after: ProfileWire | EdgeWire,
    key: ResourceKey,
    source: Module,
    context: Context,
) -> dict[str, Json] | None:
    """The data *after* holds with the fill its write carries.

    None when the write carries no fill.
    """
    fill = context.fill
    if fill is None:
        return None
    if isinstance(after, EdgeWire):
        if not is_edge_module(source):
            return None
        profile = edge_profile_data(after, source)
        return completed_edge(source, module_data(after, source), profile, fill)
    if not is_filled_module(source) or ModuleKey(key, source) not in context.decisions:
        return None
    data = module_data(after, source)
    if context.filling(key, source) is not None:
        return completed(source, data, fill)
    return completed_after_put(source, data, module_data(read, source), fill)


def _completed[W: ProfileWire | EdgeWire](
    read: ProfileWire | EdgeWire,
    after: W,
    key: ResourceKey,
    source: Module,
    context: Context,
) -> W:
    """*after* with the fill its write carries."""
    data = _filled_data(read, after, key, source, context)
    if data is None:
        return after
    return with_module(after, source, lambda found: found.update(data=data))


def put_data(step: Write, fetched: Snapshot, context: Context) -> PutModule | None:
    """The data and refs *step*'s put leaves in its module before any fill.

    None when the put cannot be built.
    """
    try:
        put = _put(step, fetched, context)
    except (PutError, ValidationError):
        return None
    _, data, refs = module_payload(put.after, step.source)
    return PutModule(data, refs)


def _removal(step: Write, fetched: Snapshot) -> ModuleWrite:
    """The update that takes out the rules *step* removes, and changes no other."""
    module = step.removes[0].module
    read = _wire(fetched, step.resource)
    if not isinstance(read, ProfileWire):
        raise PutError(f"{step.resource.label} has no rules to remove")
    module_id, before_data, before = module_payload(read, module)
    _, data, refs = module_payload(without_rules(read, module, step.removes), module)
    return ModuleWrite(
        module_id,
        module_version(read, module),
        data,
        refs_to_send(module, data, before, refs),
        changes=True,
        changes_data=not same_json(data, before_data),
        value=None,
        sending=Sending(frozenset(), {}),
        preserved=frozenset(),
    )


def creation_kept(
    built: ModuleWrite, after: Snapshot, key: ResourceKey, source: Module
) -> bool:
    """Whether a write with no user value stored the data it sent."""
    stored = as_object(stored_module(after, key, source)).get("data")
    return same_json(stored, built.data)


def removal_kept(step: Write, sent: ModuleWrite, after: Snapshot) -> bool:
    """Whether the rules of *step*'s module are those *sent*, if it removes any."""
    if not step.removes:
        return True
    module = step.removes[0].module
    stored = as_object(stored_module(after, step.resource, module))
    return same_json(
        stored_rules(stored, module), stored_rules({"data": sent.data}, module)
    )


def build_write(step: Write, fetched: Snapshot, context: Context) -> ModuleWrite:
    """*step*'s update over the *fetched* wire, with the fill it carries."""
    key, source = step.resource, step.source
    if step.removes:
        return _removal(step, fetched)
    put = _put(step, fetched, context)
    # The fill goes after the put: bindings rebuild rows from templates lacking it.
    if isinstance(put, _Creation):
        after: ProfileWire | EdgeWire = _completed(
            put.read, put.after, key, source, context
        )
        reading = read_profile(after, put.names)
        fields = binding_fields(reading.value, source)
        leaves = observed_flat(reading).leaves
        value = None
    else:
        after = _completed(put.read, put.after, key, source, context)
        fields = binding_fields(put.value, source)
        leaves = flatten(put.value).leaves
        value = put.value
    module_id, before_data, before_refs = module_payload(put.read, source)
    _, data, refs = module_payload(after, source)
    # An edge's fill rides on a write its put changes; it never makes one alone.
    changing = put.after if isinstance(after, EdgeWire) else after
    _, changed_data, changed_refs = module_payload(changing, source)
    same = same_json(changed_data, before_data) and same_json(changed_refs, before_refs)
    sending = Sending(frozenset(fields), under(leaves, fields))
    preserved = put.preserved if isinstance(put, _Put) else frozenset[FieldPath]()
    return ModuleWrite(
        module_id,
        module_version(put.read, source),
        data,
        refs_to_send(source, data, before_refs, refs),
        not same,
        not same_json(data, before_data),
        value,
        sending,
        preserved,
    )
