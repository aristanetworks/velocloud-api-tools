"""A module write: every registered put of one module source, over a resource's wire."""

from collections.abc import Callable, Mapping
from typing import Any, Final

from pydantic import BaseModel

from pyvelo.client.ref_names import REBUILDING_MODULES, REBUILT_REF_NAMES
from pyvelo.core.json import Json, dig, is_dict, is_list, same_json
from pyvelo.manage.bindings.desired import Desired, PutError
from pyvelo.manage.bindings.edge_lan import EdgeLan
from pyvelo.manage.bindings.edge_lan_put import list_vlan_ports, put_lan
from pyvelo.manage.bindings.firewall_put import put_creation_settings
from pyvelo.manage.bindings.helpers import rows_at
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
from pyvelo.manage.snapshot import (
    MODULE_NAMES,
    RULE_LISTS,
    EdgeWire,
    Module,
    ProfileWire,
    Snapshot,
    vco_id,
)

CREATION_PUTS: Final[Mapping[Module, Callable[[ProfileWire, Desired], ProfileWire]]] = {
    "firewall": put_creation_settings
}


_REBUILT_FROM: Final[tuple[tuple[str, ...], ...]] = (
    ("segments", "handOffGateways", "gatewayList"),
    ("segments", "handOffControllers", "gatewayList"),
    ("segments", "css", "sites"),
    ("segments", "edgeDirect", "providers"),
    ("vnfs", "securityVnf"),
    ("zscaler", "config", "enabled"),
    ("zscaler", "deployment", "location"),
    ("zscaler", "deployment", "mtgreSite"),
    ("zscaler", "deployment", "subLocations"),
)
"""The ``deviceSettings`` settings the VCO makes ref rows from, when they are set."""

_ENCRYPTED: Final = "{ENCRYPTED}"
"""How a secret begins for a user who may not see it, encrypted anew at each read."""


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
        raise PutError(f"module {MODULE_NAMES[source]} holds no data or refs object")
    return vco_id(module), data, refs


def module_version(wire: ConfiguredWire, source: Module) -> str:
    """The version module *source* was read at."""
    version = wire.modules[source].get("version")
    if not isinstance(version, str):
        raise PutError(f"module {MODULE_NAMES[source]} was read with no version")
    return version


def _is_set(value: Json, path: tuple[str, ...]) -> bool:
    if is_list(value):
        return any(_is_set(item, path) for item in value)
    if not path:
        return bool(value)
    return is_dict(value) and _is_set(value.get(path[0]), path[1:])


def _routes_to_wss(data: dict[str, Json]) -> bool:
    return any(
        dig(rule, "action", "edge2CloudRouteAction", "routeCfg", "type")
        == "wssIntegration"
        for segment in rows_at(data, "segments")
        for rule in rows_at(segment, RULE_LISTS["QOS"])
    )


def _rebuilds_refs(
    source: Module, data: dict[str, Json], refs: dict[str, Json]
) -> bool:
    if source not in REBUILDING_MODULES:
        return False
    return (
        not REBUILT_REF_NAMES.isdisjoint(refs)
        or any(_is_set(data, path) for path in _REBUILT_FROM)
        or _routes_to_wss(data)
    )


def refs_to_send(
    source: Module,
    data: dict[str, Json],
    before: dict[str, Json],
    after: dict[str, Json],
) -> dict[str, Json] | None:
    """The refs to send with *data*; None when leaving them out keeps them.

    They are left out when *after* equals *before* and the VCO makes no rows of
    its own on the write, since making any drops every row not sent.
    """
    if same_json(before, after) and not _rebuilds_refs(source, data, before):
        return None
    return after


def stored_module(snapshot: Snapshot, key: ResourceKey, source: Module) -> Json:
    """*key*'s module *source* as *snapshot* holds it; None when it holds none."""
    try:
        wire = wire_of(snapshot, key)
    except KeyError:
        return None
    if not isinstance(wire, ProfileWire | EdgeWire):
        return None
    return wire.modules.get(source)


def _without_ciphertexts(value: Json) -> Json:
    """A copy of *value* that has only the mark of each encrypted secret."""
    if is_dict(value):
        return {key: _without_ciphertexts(item) for key, item in value.items()}
    if is_list(value):
        return [_without_ciphertexts(item) for item in value]
    if isinstance(value, str) and value.startswith(_ENCRYPTED):
        return _ENCRYPTED
    return value


def _same_in_both_reads(was: Json, now: Json) -> bool:
    """Whether two reads show the same, whatever each has for an encrypted secret."""
    return same_json(was, now) or same_json(
        _without_ciphertexts(was), _without_ciphertexts(now)
    )


def module_changed(
    before: Snapshot,
    after: Snapshot,
    key: ResourceKey,
    source: Module,
    *,
    refs: bool = True,
) -> bool:
    """Whether *key*'s module *source*, read in both, differs in data, or in *refs*.

    Two encrypted secrets count as the same: nothing tells whether one was changed.
    """
    was, now = (stored_module(read, key, source) for read in (before, after))
    if not is_dict(was) or not is_dict(now):
        return False
    return not (
        _same_in_both_reads(was.get("data"), now.get("data"))
        and (not refs or _same_in_both_reads(was.get("refs"), now.get("refs")))
    )
