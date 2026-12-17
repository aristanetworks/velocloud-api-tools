from collections.abc import Callable
from typing import Final

from put_frame_rows import Rows, without
from pyvelo.config.bindings.helpers import as_list
from pyvelo.core.json import Json, is_dict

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


def _is_domain(entry: Json) -> bool:
    return is_dict(entry) and "domain" in entry


def _keeping(keep: Callable[[Json], bool]) -> Callable[[dict[str, Json]], Json]:
    def rest(data: dict[str, Json]) -> Json:
        kept = without(data, frozenset({"data"}))
        kept["data"] = [e for e in as_list(data.get("data")) if keep(e)]
        return kept

    return rest


without_prefixes: Final = _keeping(_is_domain)
without_domains: Final = _keeping(lambda entry: not _is_domain(entry))
