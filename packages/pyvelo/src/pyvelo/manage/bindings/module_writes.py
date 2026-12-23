"""A module write: every registered put of one module source, over a resource's wire."""

from collections.abc import Callable, Mapping
from typing import Any, Final

from pydantic import BaseModel

from pyvelo.manage.bindings.desired import Desired, PutError
from pyvelo.manage.bindings.edge_lan import EdgeLan
from pyvelo.manage.bindings.edge_lan_put import list_vlan_ports, put_lan
from pyvelo.manage.bindings.firewall_put import put_creation_settings
from pyvelo.manage.bindings.puts import (
    EDGE_PUTS,
    EDGE_SEGMENT_PUTS,
    PROFILE_PUTS,
    PROFILE_SEGMENT_PUTS,
    LanPut,
    ResourcePut,
    SegmentPut,
)
from pyvelo.manage.identity import ConfiguredWire, wire_of
from pyvelo.manage.model import Edge, Profile, ResourceKey
from pyvelo.manage.owned import kept
from pyvelo.manage.snapshot import EdgeWire, Module, ProfileWire, Snapshot, vco_id
from pyvelo.core.json import Json, is_dict, same_json

CREATION_PUTS: Final[Mapping[Module, Callable[[ProfileWire, Desired], ProfileWire]]] = {
    "firewall": put_creation_settings
}


def _puts(
    wire: ConfiguredWire,
) -> tuple[ResourcePut[Any] | SegmentPut[Any, Any], ...]:
    if isinstance(wire, ProfileWire):
        return (*PROFILE_PUTS, *PROFILE_SEGMENT_PUTS)
    return (*EDGE_PUTS, *EDGE_SEGMENT_PUTS)


def _stated(model: BaseModel, field: str) -> bool:
    return not kept(type(model), field, getattr(model, field))


def put_source[W: ConfiguredWire](
    wire: W,
    source: Module,
    value: Profile | Edge,
    ctx: Desired,
    *,
    lan: EdgeLan | None = None,
) -> W:
    """*wire* with every registered put of module *source* writing *value*'s fields.

    An edge's LAN puts run first, as steps of one edit read from *lan*, the reading of
    *wire* when the caller already has it; the edit ends by listing each VLAN's ports.
    """
    puts = [put for put in _puts(wire) if put.binding.source == source]
    steps = [
        put.step(getattr(value, put.binding.field))
        for put in puts
        if isinstance(put, LanPut) and _stated(value, put.binding.field)
    ]
    written: W = wire
    if steps:
        if not isinstance(wire, EdgeWire):
            raise TypeError(f"LAN puts write an edge, not {type(wire).__name__}")
        reading = lan if lan is not None else EdgeLan(wire, ctx.names)
        written = put_lan(wire, reading, (*steps, list_vlan_ports), ctx.released)
    for put in puts:
        field = put.binding.field
        if isinstance(put, LanPut):
            continue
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
    wire: ConfiguredWire, source: Module
) -> tuple[int, dict[str, Json], dict[str, Json]]:
    """Module *source*'s ID, data and refs (``{}`` for none), as an update sends."""
    module = wire.modules[source]
    data, refs = module["data"], module.get("refs") or {}
    if not is_dict(data) or not is_dict(refs):
        raise PutError(f"module {source} holds no data or refs object")
    return vco_id(module), data, refs


def _module(snapshot: Snapshot, key: ResourceKey, source: Module) -> Json:
    try:
        wire = wire_of(snapshot, key)
    except KeyError:
        return None
    if not isinstance(wire, ProfileWire | EdgeWire):
        return None
    return wire.modules.get(source)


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
