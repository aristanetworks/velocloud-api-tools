"""A module write: every registered put of one module source, over a resource's wire."""

from collections.abc import Callable, Mapping
from typing import Any, Final

from pydantic import BaseModel

from pyvelo.config.bindings.bgp_put import apply_bgp
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.edge_lan import EdgeLan
from pyvelo.config.bindings.edge_lan_put import LanEdit
from pyvelo.config.bindings.firewall_put import put_creation_settings
from pyvelo.config.bindings.put_helpers import with_module
from pyvelo.config.bindings.puts import (
    EDGE_PUTS,
    EDGE_SEGMENT_PUTS,
    PROFILE_PUTS,
    PROFILE_SEGMENT_PUTS,
    Put,
    SegmentPut,
)
from pyvelo.config.bindings.switched_rows import reconcile_vlan_ports
from pyvelo.config.identity import ConfiguredWire, wire_of
from pyvelo.config.model import Edge, Profile, ResourceKey
from pyvelo.config.owned import kept
from pyvelo.config.snapshot import EdgeWire, Module, ProfileWire, Snapshot, vco_id
from pyvelo.core.json import Json, is_dict, same_json

CREATION_PUTS: Final[Mapping[Module, Callable[[ProfileWire, Desired], ProfileWire]]] = {
    "firewall": put_creation_settings
}


def _puts(
    wire: ConfiguredWire,
) -> tuple[Put[Any, Any] | SegmentPut[Any, Any], ...]:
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
    """*wire* with every registered put of module *source* writing *value*'s fields."""
    if isinstance(wire, EdgeWire) and source == "deviceSettings":
        if not isinstance(value, Edge):
            raise PutError("edge device settings need an edge")

        def change(module: dict[str, Json]) -> None:
            edit = LanEdit(lan or EdgeLan(wire, ctx.names), module, ctx.released)
            edit.addresses(value.vlans)
            edit.interfaces(value.interfaces)
            edit.local(value.local_vlans)
            edit.overrides(value.overrides)
            reconcile_vlan_ports(wire, module)
            apply_bgp(
                module,
                {s: g.bgp for s, g in value.segments.items() if _stated(g, "bgp")},
                ctx.version,
            )

        return with_module(wire, source, change)
    written: W = wire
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
