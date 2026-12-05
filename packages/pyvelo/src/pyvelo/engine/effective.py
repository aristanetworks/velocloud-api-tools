import ipaddress
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Literal, Self

from pyvelo.engine import layers
from pyvelo.engine.inventory import LAN, MODELS, ROUTED, block_view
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
from pyvelo.engine.paths import AtStep, FieldStep, Path, Step
from pyvelo.engine.places import Place, Scope, variant
from pyvelo.engine.schema import Field, Keyed, List, Node, Object, node_objects

type Origin = Literal["edge", "profile", "default"]

_SCOPE = Scope("edge", "deviceSettings")
_VPN = "vpn"
_BGP = "bgp"
_BGP_OWNED = ("neighbors", "aggregation")
_BGP_BY_ID = "filters"
_BGP_V6 = "v6Detail"


@dataclass(frozen=True)
class Effective:
    value: Json
    origins: Mapping[Path, Origin]

    def origin(self, path: Path) -> Origin:
        """The layer the value at *path* comes from; the longest prefix wins."""
        for end in range(len(path.steps), -1, -1):
            found = self.origins.get(Path(path.steps[:end]))
            if found is not None:
                return found
        return "edge"


@dataclass(frozen=True, slots=True)
class _Here:
    path: Path
    origins: dict[Path, Origin]

    def child(self, step: Step | str | int) -> Self:
        match step:
            case str():
                step = FieldStep(step)
            case int():
                step = AtStep(step)
            case _:
                pass
        return type(self)(self.path.child(step), self.origins)

    def below(self, wires: tuple[str, ...]) -> Self:
        steps = (*self.path.steps, *(FieldStep(w) for w in wires))
        return type(self)(Path(steps), self.origins)

    def mark(self, origin: Origin) -> None:
        self.origins[self.path] = origin

    def take(self, value: Value, origin: Origin) -> Value:
        if isinstance(value, Absent):
            return ABSENT
        self.mark(origin)
        return copy_json(value)

    def either(self, mine: Value, theirs: Value) -> Value:
        if not isinstance(mine, Absent):
            return self.take(mine, "edge")
        return self.take(theirs, "profile")


type _Merge = Callable[[Node | None, Value, Value, _Here], Value]


def _descends(field: Field) -> bool:
    node = field.node
    return isinstance(node, Object) and any(
        layers.inherits_here(f, _SCOPE) for f in node.fields
    )


def _inherited(field: Field, edge: Value, profile: Value, here: _Here) -> Value:
    runs = layers.runs_source(field, edge, profile, _SCOPE)
    if isinstance(runs, Absent):
        return ABSENT
    if layers.runs_local(field, edge):
        here.mark("edge")
    else:
        here.mark("profile" if not isinstance(profile, Absent) else "default")
    return runs


def _put(out: dict[str, Json], key: str, value: Value) -> None:
    if not isinstance(value, Absent):
        out[key] = value


def _walk(
    node: Node,
    edge: dict[str, Json],
    profile: dict[str, Json],
    at: _Here,
    merges: Mapping[str, _Merge],
) -> dict[str, Json]:
    out: dict[str, Json] = {}
    fields = node.fields if isinstance(node, Object) else ()
    seen: set[str] = set()
    for field in fields:
        mine, theirs = field.held_value(edge), field.held_value(profile)
        seen.update(k for k in (field.wire, *field.keys) if k in edge or k in profile)
        if isinstance(mine, Absent) and isinstance(theirs, Absent):
            continue
        key = field.held_key(edge) or field.held_key(profile) or field.wire
        here = at.child(key)
        merge = merges.get(field.wire)
        if merge is not None:
            _put(out, key, merge(field.node, mine, theirs, here))
        elif layers.inherits_here(field, _SCOPE):
            _put(out, key, _inherited(field, mine, theirs, here))
        elif _descends(field) and is_dict(mine):
            held = theirs if is_dict(theirs) else {}
            out[key] = _walk(field.node, mine, held, here, {})
        else:
            _put(out, key, here.either(mine, theirs))
    for key in dict.fromkeys((*edge, *profile)):
        if key not in seen:
            mine, theirs = edge.get(key, ABSENT), profile.get(key, ABSENT)
            merge = merges.get(key)
            if merge is not None:
                _put(out, key, merge(None, mine, theirs, at.child(key)))
            else:
                _put(out, key, at.child(key).either(mine, theirs))
    return out


def _text(value: Value) -> str:
    match value:
        case Absent():
            return "undefined"
        case None:
            return "null"
        case bool():
            return "true" if value else "false"
        case str():
            return value
        case _:
            return str(value)


def _interfaces(mine: Value, theirs: Value, here: _Here) -> Value:
    if not is_list(mine) or not mine:
        return here.take(theirs, "profile")
    if not is_list(theirs) or not theirs:
        return here.take(mine, "edge")
    out = [here.child(i).take(item, "edge") for i, item in enumerate(mine)]
    held = {_text(i["name"]) for i in mine if is_dict(i) and "name" in i}
    last = {_text(i["name"]): i for i in theirs if is_dict(i) and "name" in i}
    for name, item in last.items():
        if name not in held:
            out.append(here.child(len(out)).take(item, "profile"))
    return [item for item in out if not isinstance(item, Absent)]


def _networks(mine: Value, theirs: Value, here: _Here) -> Value:
    if mine is None or isinstance(mine, Absent):
        return here.take(theirs, "profile")
    return here.take(mine, "edge")


def _ipv4(value: Value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        _ = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def _management(mine: Value, theirs: Value, here: _Here) -> Value:
    if is_dict(mine) and _ipv4(mine.get("cidrIp", ABSENT)):
        return here.take(mine, "edge")
    return ABSENT if theirs is None else here.take(theirs, "profile")


def _traffic(mine: Value, _theirs: Value, here: _Here) -> Value:
    return ABSENT if mine is None else here.take(mine, "edge")


type _Part = Callable[[Value, Value, _Here], Value]

_LAN_PARTS: tuple[tuple[str, _Part], ...] = (
    ("interfaces", _interfaces),
    ("networks", _networks),
    ("management", _management),
    ("managementTraffic", _traffic),
)


def _lan(node: Node | None, mine: Value, theirs: Value, at: _Here) -> Value:
    if not is_dict(mine):
        return at.either(mine, theirs)
    held = theirs if is_dict(theirs) else {}
    out: dict[str, Json] = {}
    for key, part in _LAN_PARTS:
        _put(
            out, key, part(mine.get(key, ABSENT), held.get(key, ABSENT), at.child(key))
        )
    visibility = node.by_key("visibility") if isinstance(node, Object) else None
    if visibility is not None:
        own, other = visibility.held_value(mine), visibility.held_value(held)
        here = at.child(visibility.wire)
        _put(out, visibility.wire, _inherited(visibility, own, other, here))
    return out


def _item_object(node: List, item: Json) -> Object | None:
    chosen = variant(Place(Path(), node.item, None), item)
    found = None if chosen is None else chosen.node
    return found if isinstance(found, Object) else None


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


def _leaves(value: Json, at: tuple[str, ...] = ()) -> Iterator[tuple[str, ...]]:
    if not is_dict(value) or not value:
        yield at
        return
    for key, child in value.items():
        yield from _leaves(child, (*at, key))


def _below(path: tuple[str, ...], roots: set[tuple[str, ...]]) -> bool:
    return any(path[:end] in roots for end in range(1, len(path) + 1))


def _selects(obj: Object) -> bool:
    return any(not layers.is_marker(f) for f in layers.flag_fields(obj))


def _selector_lists(obj: Object) -> Iterator[tuple[Field, List]]:
    for field in obj.fields:
        node = field.node
        if isinstance(node, List) and any(map(_selects, node_objects(node.item))):
            yield field, node


def _items(
    node: List, mine: list[Json], theirs: list[Json], here: _Here, *, imports: bool
) -> list[Json]:
    """Edge items, an inheriting one run with its profile pair or dropped without."""
    key = _key_wire(node)
    out: list[Json] = []
    for item in mine:
        at = here.child(len(out))
        obj = _item_object(node, item)
        if key is None or obj is None or not layers.inherits_item(obj, item):
            out.append(copy_json(item))
            at.mark("edge")
        elif is_dict(item) and is_dict(paired := _first(theirs, key, item)):
            out.append(_inheriting(obj, item, paired, at, record=imports))
    if not imports or key is None:
        return out
    held = {_text(item.get(key, ABSENT)) for item in mine if is_dict(item)}
    for item in theirs:
        if not is_dict(item) or _text(item.get(key, ABSENT)) not in held:
            here.child(len(out)).mark("profile")
            out.append(copy_json(item))
    return out


def _inheriting(
    obj: Object,
    mine: dict[str, Json],
    theirs: dict[str, Json],
    at: _Here,
    *,
    record: bool,
) -> Json:
    ran = layers.item_runs_with(obj, mine, theirs)
    taken = set(layers.taken_from_profile(obj, ran)) if is_dict(ran) else set()
    if record or not is_dict(ran):
        at.mark("edge")
        for path in taken:
            at.below(path).mark("profile")
        return ran
    at.mark("profile")
    for path in _leaves(ran):
        if path and not _below(path, taken):
            at.below(path).mark("edge")
    for field, node in _selector_lists(obj):
        key = field.held_key(ran) or field.held_key(theirs)
        if key is not None:
            own, held = field.held_value(mine), field.held_value(theirs)
            ran[key] = _items(
                node,
                own if is_list(own) else [],
                held if is_list(held) else [],
                at.child(key),
                imports=True,
            )
    return ran


def _routed(node: Node | None, mine: Value, theirs: Value, at: _Here) -> Value:
    if not is_list(mine) or isinstance(theirs, Absent) or not isinstance(node, List):
        return at.either(mine, theirs)
    at.mark("edge")
    pool = theirs if is_list(theirs) else []
    return _items(node, mine, pool, at, imports=False)


def _by_id(mine: Value, theirs: Value, here: _Here) -> Value:
    if not is_list(mine) and not is_list(theirs):
        return here.either(mine, theirs)
    found: dict[str, tuple[Json, Origin]] = {}
    layered: tuple[tuple[Value, Origin], ...] = ((theirs, "profile"), (mine, "edge"))
    for items, origin in layered:
        for item in items if is_list(items) else []:
            name = _text(item.get("id", ABSENT)) if is_dict(item) else _text(item)
            found[name] = (item, origin)
    out: list[Json] = []
    for item, origin in found.values():
        here.child(len(out)).mark(origin)
        out.append(copy_json(item))
    return out


def _bgp_fields(
    mine: dict[str, Json],
    theirs: dict[str, Json],
    owner: Origin,
    at: _Here,
    *,
    top: bool,
) -> dict[str, Json]:
    out: dict[str, Json] = {}
    whole = mine if owner == "edge" else theirs
    for key in dict.fromkeys((*theirs, *mine)):
        here = at.child(key)
        own, held = mine.get(key, ABSENT), theirs.get(key, ABSENT)
        if key in _BGP_OWNED:
            _put(out, key, here.take(whole.get(key, ABSENT), owner))
        elif top and key == _BGP_BY_ID:
            _put(out, key, _by_id(own, held, here))
        elif top and key == _BGP_V6 and (is_dict(own) or is_dict(held)):
            own = own if is_dict(own) else {}
            held = held if is_dict(held) else {}
            out[key] = _bgp_fields(own, held, owner, here, top=False)
        else:
            _put(out, key, here.either(own, held))
    return out


def _bgp(_node: Node | None, mine: Value, theirs: Value, at: _Here) -> Value:
    if not is_dict(theirs) or not (mine is None or is_dict(mine)):
        return at.either(mine, theirs)
    owner: Origin = "edge" if is_dict(mine) else "profile"
    at.mark(owner)
    return _bgp_fields(mine if is_dict(mine) else {}, theirs, owner, at, top=True)


_MERGES: Mapping[str, _Merge] = {LAN: _lan, ROUTED: _routed, _BGP: _bgp}


def _without(value: dict[str, Json], *keys: str) -> dict[str, Json]:
    return {k: v for k, v in value.items() if k not in keys}


def effective(
    root: Node, edge: Json, profile: Json | None, model: str | None
) -> Effective:
    """An edge's device settings as the VCO runs them; follows 7.0.1.1."""
    origins: dict[Path, Origin] = {Path(): "edge"}
    if profile is None or not is_dict(edge):
        return Effective(copy_json(edge), origins)
    seen = block_view(profile, model)
    if not is_dict(seen):
        return Effective(copy_json(edge), origins)
    edge, seen = _without(edge, MODELS), _without(seen, MODELS, _VPN)
    value = _walk(root, edge, seen, _Here(Path(), origins), _MERGES)
    return Effective(value, origins)
