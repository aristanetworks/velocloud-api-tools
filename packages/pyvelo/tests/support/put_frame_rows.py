from pyvelo.core.json import Json, copy_json, is_dict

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
