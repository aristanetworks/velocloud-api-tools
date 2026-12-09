from pyvelo.client.models.configuration.device_settings import families
from pyvelo.engine import layers
from pyvelo.engine.annotations import KeepBy
from pyvelo.engine.effective_base import Here, item_object, selected, without
from pyvelo.engine.inventory import MODELS
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.schema import Keyed, List, Node, Object, node_objects

_OVERRIDE = "override"
SUBS = "subinterfaces"
_SUB_KEY = "subinterfaceId"
V6 = "v6Detail"


def _key_wire(node: List) -> str | None:
    identity = node.identity
    objects = node_objects(node.item)
    if not isinstance(identity, Keyed) or len(identity.key) != 1 or not objects:
        return None
    try:
        return objects[0].field(identity.key[0]).wire
    except KeyError:
        return None


def _first(pool: list[Json], key: str, item: dict[str, Json]) -> Value:
    wanted = item.get(key, ABSENT)
    return next(
        (p for p in pool if is_dict(p) and same_json(p.get(key, ABSENT), wanted)),
        ABSENT,
    )


def _holder(value: Json, dotted: str) -> tuple[dict[str, Json], str] | None:
    *steps, last = dotted.split(".")
    for step in steps:
        value = value.get(step) if is_dict(value) else None
    return (value, last) if is_dict(value) else None


def _completed(table: KeepBy, ran: dict[str, Json], mine: dict[str, Json]) -> None:
    if table.within is not None and not (
        is_dict(mine.get(table.within)) and is_dict(ran.get(table.within))
    ):
        return
    if _holder(ran, table.at) is None:
        return
    taken = layers.chosen_keep(table, ran)
    for dotted in (*table.clears, *taken):
        found = _holder(ran, dotted)
        if found is not None:
            held, last = found
            _ = held.pop(last, None)
            if dotted in table.clears:
                held[last] = None
    for dotted in taken:
        own = layers.wire_value(mine, dotted)
        found = _holder(ran, dotted)
        if found is not None and not isinstance(own, Absent):
            held, last = found
            held[last] = copy_json(own)


def _parent(node: List, mine: dict[str, Json], theirs: dict[str, Json]) -> Json:
    ran = copy_json(theirs)
    obj = item_object(node, theirs)
    for table in () if obj is None else layers.keep_tables(obj):
        _completed(table, ran, mine)
    field = None if obj is None else obj.by_key(SUBS)
    subs = None if field is None else field.node
    own, held = mine.get(SUBS), theirs.get(SUBS)
    ran[SUBS] = _subinterfaces(
        subs if isinstance(subs, List) else None,
        own if is_list(own) else [],
        held if is_list(held) else [],
    )
    return ran


def _subinterface(
    obj: Object | None, mine: dict[str, Json], theirs: dict[str, Json]
) -> Json:
    ran = copy_json(mine)
    for dotted in (None if obj is None else layers.inherited_paths(obj)) or ():
        path = tuple(dotted.split("."))
        source: Value = theirs
        for step in path:
            source = source.get(step, ABSENT) if is_dict(source) else ABSENT
        target: Json = ran
        for step in path[:-1]:
            target = target.get(step) if is_dict(target) else None
        if not isinstance(source, Absent) and is_dict(target):
            target[path[-1]] = copy_json(source)
    return ran


def _subinterfaces(
    node: List | None, mine: list[Json], theirs: list[Json]
) -> list[Json]:
    key = (None if node is None else _key_wire(node)) or _SUB_KEY
    out: list[Json] = []
    for item in mine:
        if not is_dict(item) or selected(item.get(_OVERRIDE, ABSENT)):
            out.append(copy_json(item))
        elif is_dict(paired := _first(theirs, key, item)):
            obj = None if node is None else item_object(node, item)
            out.append(_subinterface(obj, item, paired))
    held = [item.get(key, ABSENT) for item in mine if is_dict(item)]
    for item in theirs:
        wanted = item.get(key, ABSENT) if is_dict(item) else ABSENT
        if not any(same_json(wanted, h) for h in held):
            out.append(copy_json(item))
    return out


def routed(node: Node | None, mine: Value, theirs: Value, at: Here) -> Value:
    if not is_list(mine) or isinstance(theirs, Absent) or not isinstance(node, List):
        return at.either(mine, theirs)
    pool = theirs if is_list(theirs) else []
    key = _key_wire(node) or "name"
    out: list[Json] = []
    for item in mine:
        if not is_dict(item):
            out.append(copy_json(item))
        elif selected(item.get(_OVERRIDE, ABSENT)):
            out.append(without(item, _OVERRIDE))
        elif is_dict(paired := _first(pool, key, item)):
            out.append(_parent(node, item, paired))
    return out


def matched_block(profile: dict[str, Json], model: str | None) -> Value:
    held = profile.get(MODELS)
    if not model or not is_dict(held):
        return ABSENT
    return held.get(families.block_key(model, held.keys()), ABSENT)
