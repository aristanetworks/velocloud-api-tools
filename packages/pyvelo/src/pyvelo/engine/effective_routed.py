from collections.abc import Mapping

from pyvelo.client.models.configuration.device_settings import families
from pyvelo.engine import layers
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
_ADDRESSING = "addressing"
_DHCP = "dhcpServer"
_STATIC = "STATIC"
SUBS = "subinterfaces"
_SUB_KEY = "subinterfaceId"
V6 = "v6Detail"
_V4_SLOTS = ("cidrPrefix", "cidrIp", "netmask", "gateway", "username", "password")
_V4_STATIC = ("netmask", "cidrIp", "cidrPrefix", "gateway")
_V6_SLOTS = ("cidrPrefix", "cidrIp", "netmask", "gateway")
_PPPOE = ("username", "password")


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


def _address(
    ran: dict[str, Json],
    mine: dict[str, Json],
    slots: tuple[str, ...],
    kinds: Mapping[str, tuple[str, ...]],
    at: Here,
) -> None:
    held, own = ran.get(_ADDRESSING), mine.get(_ADDRESSING)
    if not is_dict(held):
        return
    for slot in slots:
        held[slot] = None
    kind = held.get("type")
    taken = kinds.get(kind) if isinstance(kind, str) else None
    for slot in taken or ():
        if is_dict(own) and slot in own:
            held[slot] = copy_json(own[slot])
            at.below((_ADDRESSING, slot)).mark("edge")
    if kind == _STATIC:
        _ = ran.pop(_DHCP, None)
        if _DHCP in mine:
            ran[_DHCP] = copy_json(mine[_DHCP])
            at.child(_DHCP).mark("edge")


def _parent(
    node: List, mine: dict[str, Json], theirs: dict[str, Json], at: Here
) -> Json:
    ran = copy_json(theirs)
    at.mark("profile")
    _address(ran, mine, _V4_SLOTS, {_STATIC: _V4_STATIC, "PPPOE": _PPPOE}, at)
    own, held = mine.get(V6), ran.get(V6)
    if is_dict(own) and is_dict(held):
        _address(held, own, _V6_SLOTS, {_STATIC: _V6_SLOTS}, at.child(V6))
    obj = item_object(node, theirs)
    field = None if obj is None else obj.by_key(SUBS)
    subs = None if field is None else field.node
    own, held = mine.get(SUBS), theirs.get(SUBS)
    ran[SUBS] = _subinterfaces(
        subs if isinstance(subs, List) else None,
        own if is_list(own) else [],
        held if is_list(held) else [],
        at.child(SUBS),
    )
    return ran


def _subinterface(
    obj: Object | None, mine: dict[str, Json], theirs: dict[str, Json], at: Here
) -> Json:
    ran = copy_json(mine)
    at.mark("edge")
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
            at.below(path).mark("profile")
    return ran


def _subinterfaces(
    node: List | None, mine: list[Json], theirs: list[Json], at: Here
) -> list[Json]:
    key = (None if node is None else _key_wire(node)) or _SUB_KEY
    out: list[Json] = []
    for item in mine:
        here = at.child(len(out))
        if not is_dict(item) or selected(item.get(_OVERRIDE, ABSENT)):
            out.append(copy_json(item))
            here.mark("edge")
        elif is_dict(paired := _first(theirs, key, item)):
            obj = None if node is None else item_object(node, item)
            out.append(_subinterface(obj, item, paired, here))
    held = [item.get(key, ABSENT) for item in mine if is_dict(item)]
    for item in theirs:
        wanted = item.get(key, ABSENT) if is_dict(item) else ABSENT
        if not any(same_json(wanted, h) for h in held):
            at.child(len(out)).mark("profile")
            out.append(copy_json(item))
    return out


def routed(node: Node | None, mine: Value, theirs: Value, at: Here) -> Value:
    if not is_list(mine) or isinstance(theirs, Absent) or not isinstance(node, List):
        return at.either(mine, theirs)
    at.mark("edge")
    pool = theirs if is_list(theirs) else []
    key = _key_wire(node) or "name"
    out: list[Json] = []
    for item in mine:
        here = at.child(len(out))
        if not is_dict(item):
            out.append(copy_json(item))
            here.mark("edge")
        elif selected(item.get(_OVERRIDE, ABSENT)):
            out.append(without(item, _OVERRIDE))
            here.mark("edge")
        elif is_dict(paired := _first(pool, key, item)):
            out.append(_parent(node, item, paired, here))
    return out


def matched_block(profile: dict[str, Json], model: str | None) -> Value:
    held = profile.get(MODELS)
    if not model or not is_dict(held):
        return ABSENT
    return held.get(families.block_key(model, held.keys()), ABSENT)
