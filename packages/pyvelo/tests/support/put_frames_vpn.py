from collections.abc import Callable
from typing import Final

from put_frame_rows import Rows
from pyvelo.config.bindings.helpers import as_list, segment_name
from pyvelo.core.json import Json, copy_json, is_dict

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


def without_segment_blocks(key: str) -> Callable[[dict[str, Json]], Json]:
    def rest(data: dict[str, Json]) -> Json:
        kept = copy_json(data)
        for entry in as_list(kept.get("segments")):
            if is_dict(entry):
                entry.pop(key, None)
        return kept

    return rest
