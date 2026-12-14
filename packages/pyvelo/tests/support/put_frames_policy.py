from collections.abc import Callable
from typing import Final

from put_frame_rows import Rows
from pyvelo.config.bindings.helpers import as_list, segment_name
from pyvelo.core.json import Json, copy_json, is_dict

POLICY_RULE_KEYS: Final = frozenset(
    {
        "name",
        "action",
        "match.appid",
        "match.classid",
        "match.dip",
        "match.dsm",
        "match.dAddressGroup",
        "match.ipVersion",
        "match.dipV6",
        "match.sipV6",
        "match.dip_prenat_enabledV6",
        "match.sip_prenat_enabledV6",
    }
)
DEFAULT_RULE_KEYS: Final = frozenset({"action"})


def policy_rows(key: str) -> Callable[[dict[str, Json]], Rows]:
    def rows(data: dict[str, Json]) -> Rows:
        return {
            (segment_name(entry), row.get("name")): row
            for entry in as_list(data.get("segments"))
            if is_dict(entry)
            for row in as_list(entry.get(key))
            if is_dict(row)
        }

    return rows


def without_policy_rows(key: str) -> Callable[[dict[str, Json]], Json]:
    def rest(data: dict[str, Json]) -> Json:
        kept = copy_json(data)
        for entry in as_list(kept.get("segments")):
            if is_dict(entry):
                entry.pop(key, None)
        return kept

    return rest
