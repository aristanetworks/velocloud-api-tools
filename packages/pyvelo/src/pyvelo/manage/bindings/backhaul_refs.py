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


def _hub(row: dict[str, Json]) -> str:
    """The logical ID of the hub edge of *row*."""
    return str(as_object(row.get("data")).get("logicalId"))


def _place(row: dict[str, Json]) -> tuple[str, str]:
    """The segment and the hub edge of *row*."""
    return str(row.get("segmentLogicalId")), _hub(row)


def _hub_row(hub: dict[str, Json], module: dict[str, Json]) -> dict[str, Json]:
    """A new row in *module* for the hub of device settings row *hub*."""
    held = "the hub's ref row"
    segment = {
        "logicalId": required(hub, "segmentLogicalId", held),
        "enterpriseObjectId": required(hub, "segmentObjectId", held),
    }
    target = {**hub, "id": required(hub, "enterpriseObjectId", held)}
    return ref_row(target, BACKHAUL_REF, segment, module)


def _needed(wire: ProfileWire, module: dict[str, Json]) -> list[dict[str, Json]]:
    """*module*'s hub rows whose hub a rule of its segment names, readable or not."""
    names = {
        row.get("logicalId"): row.get("name")
        for row in refs(wire, "deviceSettings", SEGMENT_REF)
    }
    named = {
        segment_name(entry): {*_texts(list[Json](policy_rows(entry)))}
        for entry in rows_at(module.get("data"), "segments")
    }

    def needed(row: dict[str, Json]) -> bool:
        texts = named.get(str(names.get(row.get("segmentLogicalId"))))
        return texts is None or str(row.get("logicalId")) in texts or _hub(row) in texts

    return [row for row in module_refs(module, BACKHAUL_REF) if needed(row)]


def drop_unused_backhaul_refs(wire: ProfileWire, module: dict[str, Json]) -> None:
    """Takes out *module*'s hub rows of hubs that its rules do not name."""
    put_refs(module, BACKHAUL_REF, _needed(wire, module))


def backhaul_refs(wire: ProfileWire, module: dict[str, Json]) -> None:
    """Sets *module*'s hub rows to one per segment and hub that its rules name.

    *module* is *wire*'s business policy, edited; with its data as stored, the rows
    stay as stored too. A row stays while any rule names its hub, readable or not,
    unless a row for the same hub's current service takes its place.
    """
    if same_json(module.get("data"), wire.modules["QOS"].get("data")):
        return
    entries = {segment_name(e): e for e in rows_at(module.get("data"), "segments")}
    services = {
        _place(hub): hub
        for name, entry in entries.items()
        for hub in segment_refs(wire, HUB_REF, name)
        if _hub(hub) in {h for r in policy_rows(entry) for h in backhaul_hub_ids(r)}
    }
    rows = [
        row
        for row in _needed(wire, module)
        if services.get(_place(row), row).get("logicalId") == row.get("logicalId")
    ]
    held = {_place(row) for row in rows}
    rows += [_hub_row(hub, module) for at, hub in services.items() if at not in held]
    put_refs(module, BACKHAUL_REF, rows)
