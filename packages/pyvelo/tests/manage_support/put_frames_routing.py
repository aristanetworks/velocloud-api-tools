from typing import Final

from put_frame_rows import Rows, segment_entries
from pyvelo.manage.bindings.helpers import segment_name
from pyvelo.core.json import Json, is_dict

BGP_KEYS: Final = frozenset(
    f"bgp.{key}"
    for key in ("enabled", "override", "ASN", "asn", "neighbors", "filters")
)


def bgp_rows(data: dict[str, Json]) -> Rows:
    return {
        segment_name(entry): {"bgp": block}
        for entry in segment_entries(data)
        if is_dict(block := entry.get("bgp"))
    }
