import ipaddress
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Literal, Self

from pyvelo.client.models.configuration.device_settings import families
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
_SEGMENTS = "segments"
_SEGMENT = "segment"
_SEGMENT_ID = "segmentId"
_OSPF = "ospf"
_ENABLED = "enabled"
_AGGREGATION = "aggregation"
_BGP = "bgp"
_BGP_OWNED = ("neighbors", "aggregation")
_BGP_BY_ID = "filters"
_ROUTE_MAPS = "routeMaps"
_V6 = "v6Detail"
_V6_BGP = (
    "networks",
    "connectedRoutes",
    "defaultRoute",
    "overlayPrefix",
    "disableASPathCarryOver",
    "propagateUplink",
    "ospf",
)
_OSPF_FIELDS: tuple[tuple[str, Json], ...] = (
    (_ENABLED, False),
    ("areas", None),
    ("defaultRoutes", "NONE"),
    ("defaultPrefixes", False),
    ("defaultRouteAdvertise", "ALWAYS"),
    (_AGGREGATION, []),
)
_OSPF_FLAGS = (_ENABLED, "defaultPrefixes")
_CSS = "css"
_NAT = "nat"
_NAT_FIELDS: tuple[tuple[str, str, Json], ...] = (
    ("natRules", "rules", []),
    ("dualNatRules", "dualRules", []),
    ("lanSideNat", "lanSideNat", {"lanToLanEnabled": False}),
)
_EDGE_DIRECT = "edgeDirect"
_DISABLED = "disabled"
_LOOPBACKS = "loopbackInterfaces"
_UNASSIGNED = -1
_INDEX_LIMIT = 2**32 - 1
_OVERRIDE = "override"
_ADDRESSING = "addressing"
_DHCP = "dhcpServer"
_STATIC = "STATIC"
_SUBS = "subinterfaces"
_SUB_KEY = "subinterfaceId"
_V4_SLOTS = ("cidrPrefix", "cidrIp", "netmask", "gateway", "username", "password")
_V4_STATIC = ("netmask", "cidrIp", "cidrPrefix", "gateway")
_V6_SLOTS = ("cidrPrefix", "cidrIp", "netmask", "gateway")
_PPPOE = ("username", "password")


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

    def pick(self, mine: Value, theirs: Value, default: Json) -> Json:
        found = self.either(mine, theirs)
        if isinstance(found, Absent):
            self.mark("default")
            return copy_json(default)
        return found

    def forget(self) -> None:
        size = len(self.path.steps)
        for path in [p for p in self.origins if p.steps[:size] == self.path.steps]:
            del self.origins[path]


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
    if not is_dict(mine) or isinstance(theirs, Absent):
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


def _selected(value: Value) -> bool:
    """The VCO's reading of a selector flag: true, 1, "1" or any-case "true"."""
    match value:
        case bool():
            return value
        case int() | float():
            return value == 1
        case str():
            return value == "1" or value.lower() == "true"
        case _:
            return False


def _address(
    ran: dict[str, Json],
    mine: dict[str, Json],
    slots: tuple[str, ...],
    kinds: Mapping[str, tuple[str, ...]],
    at: _Here,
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
    node: List, mine: dict[str, Json], theirs: dict[str, Json], at: _Here
) -> Json:
    ran = copy_json(theirs)
    at.mark("profile")
    _address(ran, mine, _V4_SLOTS, {_STATIC: _V4_STATIC, "PPPOE": _PPPOE}, at)
    own, held = mine.get(_V6), ran.get(_V6)
    if is_dict(own) and is_dict(held):
        _address(held, own, _V6_SLOTS, {_STATIC: _V6_SLOTS}, at.child(_V6))
    obj = _item_object(node, theirs)
    field = None if obj is None else obj.by_key(_SUBS)
    subs = None if field is None else field.node
    own, held = mine.get(_SUBS), theirs.get(_SUBS)
    ran[_SUBS] = _subinterfaces(
        subs if isinstance(subs, List) else None,
        own if is_list(own) else [],
        held if is_list(held) else [],
        at.child(_SUBS),
    )
    return ran


def _subinterface(
    obj: Object | None, mine: dict[str, Json], theirs: dict[str, Json], at: _Here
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
    node: List | None, mine: list[Json], theirs: list[Json], at: _Here
) -> list[Json]:
    key = (None if node is None else _key_wire(node)) or _SUB_KEY
    out: list[Json] = []
    for item in mine:
        here = at.child(len(out))
        if not is_dict(item) or _selected(item.get(_OVERRIDE, ABSENT)):
            out.append(copy_json(item))
            here.mark("edge")
        elif is_dict(paired := _first(theirs, key, item)):
            obj = None if node is None else _item_object(node, item)
            out.append(_subinterface(obj, item, paired, here))
    held = [item.get(key, ABSENT) for item in mine if is_dict(item)]
    for item in theirs:
        wanted = item.get(key, ABSENT) if is_dict(item) else ABSENT
        if not any(same_json(wanted, h) for h in held):
            at.child(len(out)).mark("profile")
            out.append(copy_json(item))
    return out


def _routed(node: Node | None, mine: Value, theirs: Value, at: _Here) -> Value:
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
        elif _selected(item.get(_OVERRIDE, ABSENT)):
            out.append(_without(item, _OVERRIDE))
            here.mark("edge")
        elif is_dict(paired := _first(pool, key, item)):
            out.append(_parent(node, item, paired, here))
    return out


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


def _owned(whole: dict[str, Json], key: str, owner: Origin, here: _Here) -> Json:
    found = here.take(whole.get(key, ABSENT), owner)
    if isinstance(found, Absent):
        here.mark("default")
        return []
    return found


def _v6_bgp(
    mine: dict[str, Json], theirs: dict[str, Json], owner: Origin, at: _Here
) -> dict[str, Json]:
    own, held = mine.get(_V6), theirs.get(_V6)
    own = own if is_dict(own) else {}
    held = held if is_dict(held) else {}
    whole = own if owner == "edge" else held
    out: dict[str, Json] = {
        key: at.child(key).pick(own.get(key, ABSENT), held.get(key, ABSENT), None)
        for key in _V6_BGP
    }
    found = whole.get("neighbors", ABSENT)
    _put(out, "neighbors", at.child("neighbors").take(found, owner))
    out[_AGGREGATION] = _owned(whole, _AGGREGATION, owner, at.child(_AGGREGATION))
    return out


def _bgp_fields(
    mine: dict[str, Json], theirs: dict[str, Json], owner: Origin, at: _Here
) -> dict[str, Json]:
    out: dict[str, Json] = {}
    whole = mine if owner == "edge" else theirs
    for key in dict.fromkeys((*theirs, *mine)):
        here = at.child(key)
        own, held = mine.get(key, ABSENT), theirs.get(key, ABSENT)
        if key == _V6:
            continue
        if key in _BGP_OWNED:
            _put(out, key, here.take(whole.get(key, ABSENT), owner))
        elif key == _BGP_BY_ID:
            _put(out, key, _by_id(own, held, here))
        else:
            _put(out, key, here.either(own, held))
    out[_AGGREGATION] = _owned(whole, _AGGREGATION, owner, at.child(_AGGREGATION))
    out[_V6] = _v6_bgp(mine, theirs, owner, at.child(_V6))
    return out


def _rebuilds_bgp(mine: Value, theirs: Value) -> bool:
    return is_dict(theirs) and (
        mine is None or isinstance(mine, Absent) or is_dict(mine)
    )


def _bgp(_node: Node | None, mine: Value, theirs: Value, at: _Here) -> Value:
    if not is_dict(theirs) or not _rebuilds_bgp(mine, theirs):
        return at.either(mine, theirs)
    owner: Origin = "edge" if is_dict(mine) else "profile"
    at.mark(owner)
    return _bgp_fields(mine if is_dict(mine) else {}, theirs, owner, at)


def _route_maps(
    out: dict[str, Json], mine: dict[str, Json], theirs: dict[str, Json], at: _Here
) -> None:
    if _rebuilds_bgp(mine.get(_BGP, ABSENT), theirs.get(_BGP, ABSENT)):
        here = at.child(_ROUTE_MAPS)
        here.forget()
        here.mark("default")
        out[_ROUTE_MAPS] = []


def _flag(value: Json) -> Json:
    return None if value is None else _selected(value)


def _ospf(_node: Node | None, mine: Value, theirs: Value, at: _Here) -> Value:
    if isinstance(mine, Absent):
        return at.take(theirs, "profile")
    held = dict(theirs) if is_dict(theirs) else {}
    if held.get(_AGGREGATION) is None:
        _ = held.pop(_AGGREGATION, None)
    if mine is None:
        ensured = {**held, _AGGREGATION: held.get(_AGGREGATION, [])}
        return at.take(ensured if is_dict(theirs) else theirs, "profile")
    own = mine if is_dict(mine) else {}
    at.mark("edge")
    out: dict[str, Json] = {}
    for key, default in _OSPF_FIELDS:
        found = at.child(key).pick(own.get(key, ABSENT), held.get(key, ABSENT), default)
        out[key] = _flag(found) if key in _OSPF_FLAGS else found
    return out


def _css(_node: Node | None, mine: Value, theirs: Value, here: _Here) -> Value:
    return here.take(mine, "edge") if isinstance(theirs, Absent) else ABSENT


def _kept(_node: Node | None, mine: Value, _theirs: Value, here: _Here) -> Value:
    return here.take(mine, "edge")


_SEGMENT_MERGES: Mapping[str, _Merge] = {
    _BGP: _bgp,
    _VPN: _kept,
    _SEGMENT: _kept,
    _CSS: _css,
    _OSPF: _ospf,
}


def _segment_id(item: Json) -> Value:
    held = item.get(_SEGMENT, ABSENT) if is_dict(item) else ABSENT
    return held.get(_SEGMENT_ID, ABSENT) if is_dict(held) else ABSENT


def _unaggregated(ran: dict[str, Json], at: _Here) -> dict[str, Json]:
    ospf = ran.get(_OSPF)
    if is_dict(ospf) and ospf.get(_ENABLED) is False:
        ospf[_AGGREGATION] = []
        at.below((_OSPF, _AGGREGATION)).mark("default")
    return ran


def _hoist_nat(
    ran: dict[str, Json], mine: dict[str, Json], theirs: dict[str, Json], at: _Here
) -> None:
    if _NAT not in theirs:
        return
    _ = ran.pop(_NAT, None)
    at.child(_NAT).forget()
    own, held = mine.get(_NAT), theirs.get(_NAT)
    own = own if is_dict(own) else {}
    held = held if is_dict(held) else {}
    for target, source, default in _NAT_FIELDS:
        here = at.child(target)
        here.forget()
        ran[target] = here.pick(
            own.get(source, ABSENT), held.get(source, ABSENT), default
        )


def _segments(node: Node | None, mine: Value, theirs: Value, at: _Here) -> Value:
    if not is_list(mine) or not mine or not is_list(theirs) or not theirs:
        return at.take(mine, "edge")
    at.mark("edge")
    out: list[Json] = []
    for own in mine:
        here = at.child(len(out))
        paired = next(
            (p for p in theirs if same_json(_segment_id(p), _segment_id(own))), ABSENT
        )
        obj = _item_object(node, own) if isinstance(node, List) else None
        here.mark("edge")
        if not is_dict(own):
            out.append(copy_json(own))
        elif not is_dict(paired) or obj is None:
            out.append(_unaggregated(copy_json(own), here))
        else:
            ran = _walk(obj, own, paired, here, _SEGMENT_MERGES)
            _hoist_nat(ran, own, paired, here)
            _route_maps(ran, own, paired, here)
            out.append(_unaggregated(ran, here))
    return out


def _key(value: Value) -> str:
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return _text(value)


def _index_like(key: str) -> bool:
    numeric = key.isascii() and key.isdigit()
    return numeric and str(int(key)) == key and int(key) < _INDEX_LIMIT


def _assigned(value: Value) -> bool:
    if value is None or isinstance(value, Absent):
        return False
    return not (isinstance(value, int | float) and value == _UNASSIGNED)


def _rows(value: Value) -> list[dict[str, Json]]:
    found = value if is_list(value) else []
    return [row for row in found if is_dict(row)]


def _marks(value: dict[str, Json]) -> Iterator[Value]:
    lan = value.get(LAN)
    for net in _rows(lan.get("networks") if is_dict(lan) else None):
        faces = net.get("interfaces")
        if (
            not _selected(net.get(_DISABLED, ABSENT))
            and net.get("vlanId") is not None
            and _assigned(net.get(_SEGMENT_ID, ABSENT))
            and is_list(faces)
            and faces
        ):
            yield net[_SEGMENT_ID]
    for parent in _rows(value.get(ROUTED)):
        if not _selected(parent.get(_DISABLED, ABSENT)):
            yield parent.get(_SEGMENT_ID, ABSENT)
            for sub in _rows(parent.get(_SUBS)):
                if not _selected(sub.get(_DISABLED, ABSENT)):
                    yield sub.get(_SEGMENT_ID, ABSENT)
    loops = value.get(_LOOPBACKS)
    for loop in _rows(list(loops.values()) if is_dict(loops) else loops):
        if _assigned(found := loop.get(_SEGMENT_ID, ABSENT)):
            yield found
    yield 0


def _in_use(value: dict[str, Json], at: _Here) -> None:
    """Only segments the edge's interfaces use, in segment-number order."""
    held = value.get(_SEGMENTS)
    if not is_list(held):
        return
    for item in _rows(held):
        _ = item.pop(_EDGE_DIRECT, None)
    if not held:
        return
    index = {_key(_segment_id(item)): i for i, item in enumerate(held)}
    used: dict[str, int] = {}
    for mark in _marks(value):
        key = _key(mark)
        if key in index:
            _ = used.setdefault(key, index[key])
    numbered = sorted((k for k in used if _index_like(k)), key=int)
    order = [*numbered, *(k for k in used if not _index_like(k))]
    moved = {used[k]: j for j, k in enumerate(order)}
    value[_SEGMENTS] = [held[used[k]] for k in order]
    size = len(at.path.steps)
    kept: dict[Path, Origin] = {}
    for path in [p for p in at.origins if p.steps[:size] == at.path.steps]:
        origin = at.origins.pop(path)
        step, *below = path.steps[size:] or (None,)
        if step is None:
            kept[path] = origin
        elif below[:1] == [FieldStep(_EDGE_DIRECT)]:
            continue
        elif isinstance(step, AtStep) and step.index in moved:
            kept[Path((*at.path.steps, AtStep(moved[step.index]), *below))] = origin
    at.origins.update(kept)


_MERGES: Mapping[str, _Merge] = {
    LAN: _lan,
    ROUTED: _routed,
    _BGP: _bgp,
    _SEGMENTS: _segments,
}


def _without(value: dict[str, Json], *keys: str) -> dict[str, Json]:
    return {k: copy_json(v) for k, v in value.items() if k not in keys}


def _matched_block(profile: dict[str, Json], model: str | None) -> Value:
    held = profile.get(MODELS)
    if not model or not is_dict(held):
        return ABSENT
    return held.get(families.block_key(model, held.keys()), ABSENT)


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
    edge, seen = _without(edge, MODELS, _VPN), _without(seen, _VPN)
    block = _matched_block(profile, model) if is_dict(profile) else ABSENT
    if not isinstance(block, Absent):
        _ = seen.setdefault(LAN, {})
        if not (is_dict(block) and ROUTED in block):
            seen[ROUTED] = []
    top = _Here(Path(), origins)
    value = _walk(root, edge, seen, top, _MERGES)
    _route_maps(value, edge, seen, top)
    _in_use(value, top.child(_SEGMENTS))
    clean = layers.without_markers(Place(Path(), root, None), value)
    return Effective(clean, origins)
