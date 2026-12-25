"""The ref rows of a profile's business policy that name the hubs its rules use.

The VCO neither adds nor checks them, but lists who uses a hub only from them.
"""

from collections.abc import Iterator
from typing import Final

from pyvelo.core.json import Json, is_dict, is_list, same_json
from pyvelo.manage.bindings.helpers import (
    SEGMENT_REF,
    as_object,
    module_refs,
    refs,
    rows_at,
    segment_name,
    segment_refs,
)
from pyvelo.manage.bindings.hub_use import backhaul_hub_ids, policy_rows
from pyvelo.manage.bindings.put_helpers import put_refs, ref_row, required
from pyvelo.manage.bindings.vpn_get import HUB_REF
from pyvelo.manage.snapshot import ProfileWire

BACKHAUL_REF: Final = "deviceSettings:backHaulEdge"


def _texts(node: Json) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif is_dict(node):
        for value in node.values():
            yield from _texts(value)
    elif is_list(node):
        for item in node:
            yield from _texts(item)


def _hub_row(hub: dict[str, Json], module: dict[str, Json]) -> dict[str, Json]:
    """A new row in *module* for the hub of device settings row *hub*."""
    held = "the hub's ref row"
    segment = {
        "logicalId": required(hub, "segmentLogicalId", held),
        "enterpriseObjectId": required(hub, "segmentObjectId", held),
    }
    target = {**hub, "id": required(hub, "enterpriseObjectId", held)}
    return ref_row(target, BACKHAUL_REF, segment, module)


def backhaul_refs(wire: ProfileWire, module: dict[str, Json]) -> None:
    """Sets *module*'s hub rows to one per segment and hub that its rules name.

    *module* is *wire*'s business policy, edited; with its data as stored, the rows
    stay as stored too. A row stays while any rule names its hub, readable or not.
    """
    if same_json(module.get("data"), wire.modules["QOS"].get("data")):
        return
    names = {
        row.get("logicalId"): row.get("name")
        for row in refs(wire, "deviceSettings", SEGMENT_REF)
    }
    entries = {segment_name(e): e for e in rows_at(module.get("data"), "segments")}
    named = {
        name: {*_texts(list[Json](policy_rows(entry)))}
        for name, entry in entries.items()
    }

    def needed(row: dict[str, Json]) -> bool:
        texts = named.get(str(names.get(row.get("segmentLogicalId"))))
        hub = as_object(row.get("data")).get("logicalId")
        return texts is None or row.get("logicalId") in texts or hub in texts

    rows = [row for row in module_refs(module, BACKHAUL_REF) if needed(row)]
    held = {(r.get("segmentLogicalId"), r.get("logicalId")) for r in rows}
    for name, entry in entries.items():
        used = {hub for rule in policy_rows(entry) for hub in backhaul_hub_ids(rule)}
        rows += [
            _hub_row(hub, module)
            for hub in segment_refs(wire, HUB_REF, name)
            if as_object(hub.get("data")).get("logicalId") in used
            and (hub.get("segmentLogicalId"), hub.get("logicalId")) not in held
        ]
    put_refs(module, BACKHAUL_REF, rows)
