from typing import Final

from put_frame_rows import Rows
from pyvelo.config.bindings.helpers import as_list, segment_name
from pyvelo.core.json import Json, copy_json, is_dict

BGP_KEYS: Final = frozenset(
    f"bgp.{key}"
    for key in ("enabled", "override", "ASN", "asn", "neighbors", "filters")
)


def bgp_rows(data: dict[str, Json]) -> Rows:
    return {
        segment_name(entry): {"bgp": block}
        for entry in as_list(data.get("segments"))
        if is_dict(entry) and is_dict(block := entry.get("bgp"))
    }


def without_bgp(data: dict[str, Json]) -> Json:
    kept = copy_json(data)
    for entry in as_list(kept.get("segments")):
        if is_dict(entry):
            entry.pop("bgp", None)
            entry.pop("routeMapsVersion", None)
    return kept
