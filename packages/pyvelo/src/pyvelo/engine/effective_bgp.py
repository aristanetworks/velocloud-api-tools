from pyvelo.engine.effective_base import Here, Origin, put, text
from pyvelo.engine.effective_routed import V6
from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict, is_list
from pyvelo.engine.schema import Node

BGP = "bgp"
_BGP_OWNED = ("neighbors", "aggregation")
_BGP_BY_ID = "filters"
_ROUTE_MAPS = "routeMaps"
AGGREGATION = "aggregation"
_V6_BGP = (
    "networks",
    "connectedRoutes",
    "defaultRoute",
    "overlayPrefix",
    "disableASPathCarryOver",
    "propagateUplink",
    "ospf",
)


def _by_id(mine: Value, theirs: Value, here: Here) -> Value:
    if not is_list(mine) and not is_list(theirs):
        return here.either(mine, theirs)
    found: dict[str, tuple[Json, Origin]] = {}
    layered: tuple[tuple[Value, Origin], ...] = ((theirs, "profile"), (mine, "edge"))
    for items, origin in layered:
        for item in items if is_list(items) else []:
            name = text(item.get("id", ABSENT)) if is_dict(item) else text(item)
            found[name] = (item, origin)
    out: list[Json] = []
    for item, origin in found.values():
        here.child(len(out)).mark(origin)
        out.append(copy_json(item))
    return out


def _owned(whole: dict[str, Json], key: str, owner: Origin, here: Here) -> Json:
    found = here.take(whole.get(key, ABSENT), owner)
    if isinstance(found, Absent):
        here.mark("default")
        return []
    return found


def _v6_bgp(
    mine: dict[str, Json], theirs: dict[str, Json], owner: Origin, at: Here
) -> dict[str, Json]:
    own, held = mine.get(V6), theirs.get(V6)
    own = own if is_dict(own) else {}
    held = held if is_dict(held) else {}
    whole = own if owner == "edge" else held
    out: dict[str, Json] = {
        key: at.child(key).pick(own.get(key, ABSENT), held.get(key, ABSENT), None)
        for key in _V6_BGP
    }
    found = whole.get("neighbors", ABSENT)
    put(out, "neighbors", at.child("neighbors").take(found, owner))
    out[AGGREGATION] = _owned(whole, AGGREGATION, owner, at.child(AGGREGATION))
    return out


def _bgp_fields(
    mine: dict[str, Json], theirs: dict[str, Json], owner: Origin, at: Here
) -> dict[str, Json]:
    out: dict[str, Json] = {}
    whole = mine if owner == "edge" else theirs
    for key in dict.fromkeys((*theirs, *mine)):
        here = at.child(key)
        own, held = mine.get(key, ABSENT), theirs.get(key, ABSENT)
        if key == V6:
            continue
        if key in _BGP_OWNED:
            put(out, key, here.take(whole.get(key, ABSENT), owner))
        elif key == _BGP_BY_ID:
            put(out, key, _by_id(own, held, here))
        else:
            put(out, key, here.either(own, held))
    out[AGGREGATION] = _owned(whole, AGGREGATION, owner, at.child(AGGREGATION))
    out[V6] = _v6_bgp(mine, theirs, owner, at.child(V6))
    return out


def bgp(_node: Node | None, mine: Value, theirs: Value, at: Here) -> Value:
    if not is_dict(theirs):
        return at.either(mine, theirs)
    owner: Origin = "profile" if mine is None or isinstance(mine, Absent) else "edge"
    at.mark(owner)
    return _bgp_fields(mine if is_dict(mine) else {}, theirs, owner, at)


def route_maps(out: dict[str, Json], theirs: dict[str, Json], at: Here) -> None:
    if is_dict(theirs.get(BGP)):
        here = at.child(_ROUTE_MAPS)
        here.forget()
        here.mark("default")
        out[_ROUTE_MAPS] = []
