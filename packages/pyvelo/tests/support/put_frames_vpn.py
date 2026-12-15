from collections.abc import Callable
from typing import Final

from put_frame_rows import Rows
from pyvelo.config.bindings.helpers import (
    as_list,
    as_object,
    module_refs,
    segment_name,
)
from pyvelo.config.bindings.put_helpers import SEGMENT_REF
from pyvelo.core.json import Json, is_dict

VPN_KEYS: Final = frozenset(
    {
        "enabled",
        "edgeToEdgeHub.enabled",
        "edgeToEdgeHub.vpnHubs",
        "backHaulEdges",
        "conditionalBackhaul",
    }
)
CLOUD_SECURITY_KEYS: Final = frozenset({"enabled", "provider", "config"})


def segment_blocks(key: str) -> Callable[[dict[str, Json]], Rows]:
    def rows(data: dict[str, Json]) -> Rows:
        return {
            segment_name(entry): block
            for entry in as_list(data.get("segments"))
            if is_dict(entry) and is_dict(block := entry.get(key))
        }

    return rows


def unlisted_hub(module: dict[str, Json], row: dict[str, Json]) -> bool:
    segment = next(
        (
            r.get("name")
            for r in module_refs(module, SEGMENT_REF)
            if r.get("logicalId") == row.get("segmentLogicalId")
        ),
        None,
    )
    blocks = segment_blocks("vpn")(as_object(module.get("data")))
    block = blocks.get(segment) if isinstance(segment, str) else None
    if block is None or block.get("enabled") is not True:
        return False
    hub_list = as_object(block.get("edgeToEdgeHub"))
    entries = [*as_list(hub_list.get("vpnHubs")), *as_list(block.get("backHaulEdges"))]
    listed = [as_object(e).get("logicalId") for e in entries]
    return as_object(row.get("data")).get("logicalId") not in listed
