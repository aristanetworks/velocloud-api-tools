"""A module write: every registered put of one module source, over a resource's wire."""

from collections.abc import Callable, Mapping
from typing import Any, Final

from pydantic import BaseModel

from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.firewall_put import put_creation_settings
from pyvelo.config.bindings.puts import (
    EDGE_PUTS,
    EDGE_SEGMENT_PUTS,
    PROFILE_PUTS,
    PROFILE_SEGMENT_PUTS,
    Put,
    SegmentPut,
)
from pyvelo.config.bindings.resources_ops import CREATION_WRITES
from pyvelo.config.flatten import owned_when_stated
from pyvelo.config.model import Edge, Profile, ResourceKey
from pyvelo.config.snapshot import EdgeWire, Module, ProfileWire, Snapshot, vco_id
from pyvelo.core.json import Json, is_dict, same_json

CREATION_PUTS: Final[Mapping[Module, Callable[[ProfileWire, Desired], ProfileWire]]] = {
    "firewall": put_creation_settings
}
if tuple(CREATION_PUTS) != CREATION_WRITES["Profile"]:
    raise ValueError(
        f"creation puts {tuple(CREATION_PUTS)} differ from the creation writes"
        f" {CREATION_WRITES['Profile']}"
    )


def wire_of(
    snapshot: Snapshot, key: ResourceKey
) -> ProfileWire | EdgeWire | dict[str, Json]:
    """The wire *snapshot* holds for *key*; KeyError when it holds none."""
    match key.kind:
        case "Profile":
            return snapshot.profiles[key.name]
        case "Edge":
            return snapshot.edges[key.name]
        case "AddressGroup":
            return snapshot.address_groups[key.name]


def _puts(
    wire: ProfileWire | EdgeWire,
) -> tuple[Put[Any, Any] | SegmentPut[Any, Any], ...]:
    if isinstance(wire, ProfileWire):
        return (*PROFILE_PUTS, *PROFILE_SEGMENT_PUTS)
    return (*EDGE_PUTS, *EDGE_SEGMENT_PUTS)


def _stated(model: BaseModel, field: str) -> bool:
    unstated = getattr(model, field) is None
    return not (unstated and owned_when_stated(type(model), field))


def put_source[W: (ProfileWire, EdgeWire)](
    wire: W, source: Module, value: Profile | Edge, ctx: Desired
) -> W:
    """*wire* with every registered put of module *source* writing *value*'s fields."""
    written = wire
    for put in _puts(wire):
        if put.binding.source != source:
            continue
        field = put.binding.field
        if isinstance(put, SegmentPut):
            segments = value.segments.items()
            stated = {s: getattr(g, field) for s, g in segments if _stated(g, field)}
            written = put.put(written, stated, ctx)
        elif _stated(value, field):
            written = put.put(written, getattr(value, field), ctx)
    return written


def put_creation(wire: ProfileWire, source: Module, ctx: Desired) -> ProfileWire:
    """*wire* with a new profile's creation write of module *source*."""
    return CREATION_PUTS[source](wire, ctx)


def module_payload(
    wire: ProfileWire | EdgeWire, source: Module
) -> tuple[int, dict[str, Json], dict[str, Json]]:
    """Module *source*'s ID, data and refs (``{}`` for none), as an update sends."""
    module = wire.modules[source]
    data, refs = module["data"], module.get("refs") or {}
    if not is_dict(data) or not is_dict(refs):
        raise PutError(f"module {source} holds no data or refs object")
    return vco_id(module), data, refs


def _module(snapshot: Snapshot, key: ResourceKey, source: Module) -> Json:
    match key.kind:
        case "Profile":
            wire = snapshot.profiles.get(key.name)
        case "Edge":
            wire = snapshot.edges.get(key.name)
        case "AddressGroup":
            return None
    return None if wire is None else wire.modules.get(source)


def module_changed(
    before: Snapshot, after: Snapshot, key: ResourceKey, source: Module
) -> bool:
    """Whether *key*'s module *source*, read in both, differs in data or refs."""
    was, now = _module(before, key, source), _module(after, key, source)
    if not is_dict(was) or not is_dict(now):
        return False
    return not (
        same_json(was.get("data"), now.get("data"))
        and same_json(was.get("refs"), now.get("refs"))
    )
