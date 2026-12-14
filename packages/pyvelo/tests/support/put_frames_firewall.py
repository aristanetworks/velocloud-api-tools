from typing import Final

from put_frame_rows import Rows, without
from pyvelo.core.json import Json

RULE_KEYS: Final = frozenset(
    {
        "name",
        "action.allow_or_deny",
        "match.dip",
        "match.dsm",
        "match.dAddressGroup",
        "match.ipVersion",
        "match.sipV6",
        "match.dipV6",
    }
)


def object_rows(data: dict[str, Json]) -> Rows:
    del data
    return {}


def without_prefixes(data: dict[str, Json]) -> Json:
    return without(data, frozenset({"data"}))
