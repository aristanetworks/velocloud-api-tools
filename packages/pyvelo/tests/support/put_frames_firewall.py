from typing import Final

from put_frame_rows import Rows, without
from pyvelo.config.bindings.helpers import as_list, segment_name
from pyvelo.core.json import Json, copy_json, is_dict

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


def rule_rows(data: dict[str, Json]) -> Rows:
    return {
        (segment_name(entry), row.get("name")): row
        for entry in as_list(data.get("segments"))
        if is_dict(entry)
        for row in as_list(entry.get("outbound"))
        if is_dict(row)
    }


def without_rules(data: dict[str, Json]) -> Json:
    kept = copy_json(data)
    for entry in as_list(kept.get("segments")):
        if is_dict(entry):
            entry.pop("outbound", None)
    return kept


def object_rows(data: dict[str, Json]) -> Rows:
    del data
    return {}


def without_prefixes(data: dict[str, Json]) -> Json:
    return without(data, frozenset({"data"}))
