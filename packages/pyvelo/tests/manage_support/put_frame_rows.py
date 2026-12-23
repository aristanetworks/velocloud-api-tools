from collections.abc import Callable

from pyvelo.core.json import Json, copy_json, is_dict
from pyvelo.manage.bindings.helpers import as_list, segment_name

type Rows = dict[object, dict[str, Json]]


def without(item: dict[str, Json], mapped: frozenset[str]) -> dict[str, Json]:
    kept = copy_json(item)
    for dotted in mapped:
        *parents, last = dotted.split(".")
        at: Json = kept
        for key in parents:
            at = at.get(key) if is_dict(at) else None
        if is_dict(at):
            at.pop(last, None)
    return kept


def segment_entries(data: dict[str, Json]) -> list[dict[str, Json]]:
    return [e for e in as_list(data.get("segments")) if is_dict(e)]


def segment_rows(key: str) -> Callable[[dict[str, Json]], Rows]:
    def rows(data: dict[str, Json]) -> Rows:
        return {
            (segment_name(entry), row.get("name")): row
            for entry in segment_entries(data)
            for row in as_list(entry.get(key))
            if is_dict(row)
        }

    return rows


def without_in_segments(*keys: str) -> Callable[[dict[str, Json]], Json]:
    def rest(data: dict[str, Json]) -> Json:
        kept = copy_json(data)
        for entry in segment_entries(kept):
            for key in keys:
                entry.pop(key, None)
        return kept

    return rest
