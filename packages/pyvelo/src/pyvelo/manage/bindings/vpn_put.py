"""Writes of a profile's VPN in each segment named: hubs, backhaul and hub rows."""

from collections.abc import Mapping

from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.manage.bindings.desired import Desired, PutError
from pyvelo.manage.bindings.helpers import (
    as_list,
    as_object,
    module_refs,
    module_segment_refs,
    segment_refs,
)
from pyvelo.manage.bindings.put_helpers import segment_entry, with_module
from pyvelo.manage.bindings.vpn_get import HUB_REF, hub_services
from pyvelo.manage.model.profile import Vpn
from pyvelo.manage.snapshot import ProfileWire


def _hub(
    wire: ProfileWire, segment: str, name: str, ctx: Desired, *, own_name: bool = False
) -> dict[str, Json]:
    logical_id = ctx.edge(name).logical_id
    services = hub_services(wire, segment, logical_id)
    if len(services) != 1:
        raise PutError(f"hub {name!r} has no hub service on this profile")
    row = next(
        r
        for r in segment_refs(wire, HUB_REF, segment)
        if r.get("logicalId") in services
    )
    listed = name if own_name else row.get("name")
    return {"logicalId": logical_id, "name": listed, "type": "edgeHub"}


def _listed(existing: Json, wanted: list[dict[str, Json]]) -> Json:
    found = [as_object(e).get("logicalId") for e in as_list(existing)]
    if is_list(existing) and found == [e["logicalId"] for e in wanted]:
        return existing
    return list[Json](wanted)


def _on(
    wire: ProfileWire, segment: str, block: dict[str, Json], vpn: Vpn, ctx: Desired
) -> None:
    hubs = [_hub(wire, segment, name, ctx) for name in vpn.hubs]
    backhaul = [_hub(wire, segment, name, ctx, own_name=True) for name in vpn.backhaul]
    hub_list = dict(as_object(block.get("edgeToEdgeHub")))
    hub_list["enabled"] = bool(hubs)
    hub_list["vpnHubs"] = _listed(hub_list.get("vpnHubs"), hubs)
    if block.get("enabled") is not True or backhaul or "backHaulEdges" in block:
        block["backHaulEdges"] = _listed(block.get("backHaulEdges"), backhaul)
    if vpn.conditional_backhaul or "conditionalBackhaul" in block:
        block["conditionalBackhaul"] = vpn.conditional_backhaul
    block["edgeToEdgeHub"] = hub_list
    block["enabled"] = True


def _off(block: dict[str, Json]) -> None:
    if block.get("enabled") is not True:
        return
    block["enabled"] = False
    block["edgeToEdgeHub"] = as_object(block.get("edgeToEdgeHub")) | {
        "enabled": False,
        "vpnHubs": [],
    }
    for key, value in (("backHaulEdges", []), ("conditionalBackhaul", False)):
        if key in block:
            block[key] = value


def _drop_unlisted(
    module: dict[str, Json], segment: str, vpn: Vpn, ctx: Desired
) -> None:
    """Drop the segment's hub ref rows of hubs *vpn* no longer lists."""
    owned = module_segment_refs(module, HUB_REF, segment)
    listed = {ctx.edge(n).logical_id for n in (*vpn.hubs, *vpn.backhaul)}
    rows = module_refs(module, HUB_REF)
    kept = [
        r
        for r in rows
        if r not in owned or as_object(r.get("data")).get("logicalId") in listed
    ]
    if len(kept) == len(rows):
        return
    refs = as_object(module.get("refs"))
    if kept:
        refs[HUB_REF] = list[Json](kept)
    else:
        del refs[HUB_REF]


def put_vpn(
    wire: ProfileWire, value: Mapping[str, Vpn | None], ctx: Desired
) -> ProfileWire:
    """*wire* with VPN in each segment named made *value*; None turns it off."""

    def change(module: dict[str, Json]) -> None:
        data = as_object(module.get("data"))
        for segment, vpn in value.items():
            entry = segment_entry(data, segment, "deviceSettings")
            block = entry.get("vpn")
            if is_dict(block) and vpn is None:
                _off(block)
            elif is_dict(block) and vpn is not None:
                _on(wire, segment, block, vpn, ctx)
            elif vpn is not None:
                raise PutError(f"segment {segment!r} has no VPN settings")
            if vpn is not None:
                _drop_unlisted(module, segment, vpn, ctx)

    return with_module(wire, "deviceSettings", change)
