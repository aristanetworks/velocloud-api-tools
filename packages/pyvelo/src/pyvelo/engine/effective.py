import ipaddress
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Final

from pyvelo.engine import layers
from pyvelo.engine.diff import Edit, diff_at
from pyvelo.engine.effective_base import (
    Here,
    Origin,
    enumerated,
    flag,
    item_object,
    key_text,
    put,
    selected,
    text,
    without,
)
from pyvelo.engine.effective_bgp import AGGREGATION, BGP, bgp, route_maps
from pyvelo.engine.effective_comparison import project
from pyvelo.engine.effective_routed import SUBS, matched_block, routed
from pyvelo.engine.inventory import LAN, MODELS, ROUTED, block_view, interface_segments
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
from pyvelo.engine.paths import AtStep, FieldStep, Path
from pyvelo.engine.places import Place, Scope
from pyvelo.engine.schema import Field, List, Node, Object
from pyvelo.engine.validate import Located, Member, SetKey, Sets, located, provided

_SCOPE = Scope("edge", "deviceSettings")
_PROFILE = Scope("profile", "deviceSettings")
VIEWED: Final = frozenset(
    {"interface", "source_interface", "vlan", "loopback", "lag_member"}
)
_VPN = "vpn"
_SEGMENTS = "segments"
_SEGMENT = "segment"
_SEGMENT_ID = "segmentId"
_OSPF = "ospf"
_ENABLED = "enabled"
_OSPF_FIELDS: tuple[tuple[str, Json], ...] = (
    (_ENABLED, False),
    ("areas", None),
    ("defaultRoutes", "NONE"),
    ("defaultPrefixes", False),
    ("defaultRouteAdvertise", "ALWAYS"),
    (AGGREGATION, []),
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


type _Merge = Callable[[Node | None, Value, Value, Here], Value]


def _descends(field: Field) -> bool:
    node = field.node
    return isinstance(node, Object) and any(
        layers.inherits_here(f, _SCOPE) for f in node.fields
    )


def _inherited(field: Field, edge: Value, profile: Value, here: Here) -> Value:
    kept: list[Path] = []
    runs = layers.runs_source(field, edge, profile, _SCOPE, kept=kept)
    if isinstance(runs, Absent):
        return ABSENT
    if layers.runs_local(field, edge):
        here.mark("edge")
    else:
        here.mark("profile" if not isinstance(profile, Absent) else "default")
        for path in kept:
            here.origins[Path((*here.path.steps, *path.steps))] = "edge"
    return runs


def _walk(
    node: Node,
    edge: dict[str, Json],
    profile: dict[str, Json],
    at: Here,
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
            put(out, key, merge(field.node, mine, theirs, here))
        elif layers.inherits_here(field, _SCOPE):
            put(out, key, _inherited(field, mine, theirs, here))
        elif _descends(field) and is_dict(mine):
            held = theirs if is_dict(theirs) else {}
            out[key] = _walk(field.node, mine, held, here, {})
        else:
            put(out, key, here.either(mine, theirs))
    for key in dict.fromkeys((*edge, *profile)):
        if key not in seen:
            mine, theirs = edge.get(key, ABSENT), profile.get(key, ABSENT)
            merge = merges.get(key)
            if merge is not None:
                put(out, key, merge(None, mine, theirs, at.child(key)))
            else:
                put(out, key, at.child(key).either(mine, theirs))
    return out


def _interfaces(mine: Value, theirs: Value, here: Here) -> Value:
    if not is_list(mine) or not mine:
        return here.take(theirs, "profile")
    if not is_list(theirs) or not theirs:
        return here.take(mine, "edge")
    out = [here.child(i).take(item, "edge") for i, item in enumerate(mine)]
    held = {text(i["name"]) for i in mine if is_dict(i) and "name" in i}
    last = {text(i["name"]): i for i in theirs if is_dict(i) and "name" in i}
    for name, item in last.items():
        if name not in held:
            out.append(here.child(len(out)).take(item, "profile"))
    return [item for item in out if not isinstance(item, Absent)]


def _networks(mine: Value, theirs: Value, here: Here) -> Value:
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


def _management(mine: Value, theirs: Value, here: Here) -> Value:
    if is_dict(mine) and _ipv4(mine.get("cidrIp", mine.get("cidr_ip", ABSENT))):
        return here.take(mine, "edge")
    return ABSENT if theirs is None else here.take(theirs, "profile")


def _traffic(mine: Value, _theirs: Value, here: Here) -> Value:
    return ABSENT if mine is None else here.take(mine, "edge")


type _Part = Callable[[Value, Value, Here], Value]

_LAN_PARTS: tuple[tuple[str, _Part], ...] = (
    ("interfaces", _interfaces),
    ("networks", _networks),
    ("management", _management),
    ("managementTraffic", _traffic),
)


def _lan(node: Node | None, mine: Value, theirs: Value, at: Here) -> Value:
    if not is_dict(mine) or isinstance(theirs, Absent):
        return at.either(mine, theirs)
    held = theirs if is_dict(theirs) else {}
    out: dict[str, Json] = {}
    for key, part in _LAN_PARTS:
        put(out, key, part(mine.get(key, ABSENT), held.get(key, ABSENT), at.child(key)))
    visibility = node.by_key("visibility") if isinstance(node, Object) else None
    if visibility is not None:
        own, other = visibility.held_value(mine), visibility.held_value(held)
        here = at.child(visibility.wire)
        put(out, visibility.wire, _inherited(visibility, own, other, here))
    return out


def _ospf(_node: Node | None, mine: Value, theirs: Value, at: Here) -> Value:
    if isinstance(mine, Absent):
        return at.take(theirs, "profile")
    if isinstance(theirs, Absent):
        return at.take(mine, "edge")
    held = dict(theirs) if is_dict(theirs) else {}
    if held.get(AGGREGATION) is None:
        held[AGGREGATION] = []
    if mine is None:
        return at.take(held if is_dict(theirs) else theirs, "profile")
    own = mine if is_dict(mine) else {}
    at.mark("edge")
    out: dict[str, Json] = {}
    for key, default in _OSPF_FIELDS:
        found = at.child(key).pick(own.get(key, ABSENT), held.get(key, ABSENT), default)
        out[key] = flag(found) if key in _OSPF_FLAGS else found
    return out


def _css(_node: Node | None, mine: Value, theirs: Value, here: Here) -> Value:
    return here.take(mine, "edge") if isinstance(theirs, Absent) else ABSENT


def _kept(_node: Node | None, mine: Value, _theirs: Value, here: Here) -> Value:
    return here.take(mine, "edge")


_SEGMENT_MERGES: Mapping[str, _Merge] = {
    BGP: bgp,
    _VPN: _kept,
    _SEGMENT: _kept,
    _CSS: _css,
    _OSPF: _ospf,
}


def _segment_id(item: Json) -> Value:
    held = item.get(_SEGMENT, ABSENT) if is_dict(item) else ABSENT
    return held.get(_SEGMENT_ID, ABSENT) if is_dict(held) else ABSENT


def _unaggregated(ran: dict[str, Json], at: Here) -> dict[str, Json]:
    ospf = ran.get(_OSPF)
    if is_dict(ospf) and ospf.get(_ENABLED) is False:
        ospf[AGGREGATION] = []
        at.below((_OSPF, AGGREGATION)).mark("default")
    return ran


def _hoist_nat(
    ran: dict[str, Json], mine: dict[str, Json], theirs: dict[str, Json], at: Here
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


def _segments(node: Node | None, mine: Value, theirs: Value, at: Here) -> Value:
    if not is_list(mine) or not mine or not is_list(theirs) or not theirs:
        return at.take(mine, "edge")
    at.mark("edge")
    out: list[Json] = []
    for own in mine:
        here = at.child(len(out))
        paired = next(
            (p for p in theirs if same_json(_segment_id(p), _segment_id(own))), ABSENT
        )
        obj = item_object(node, own) if isinstance(node, List) else None
        here.mark("edge")
        if not is_dict(own):
            out.append(copy_json(own))
        elif not is_dict(paired) or obj is None:
            out.append(_unaggregated(copy_json(own), here))
        else:
            ran = _walk(obj, own, paired, here, _SEGMENT_MERGES)
            _hoist_nat(ran, own, paired, here)
            route_maps(ran, own, paired, here)
            out.append(_unaggregated(ran, here))
    return out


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
            not selected(net.get(_DISABLED, ABSENT))
            and net.get("vlanId") is not None
            and _assigned(net.get(_SEGMENT_ID, ABSENT))
            and is_list(faces)
            and faces
        ):
            yield net[_SEGMENT_ID]
    for parent in _rows(value.get(ROUTED)):
        if not selected(parent.get(_DISABLED, ABSENT)):
            yield parent.get(_SEGMENT_ID, ABSENT)
            for sub in _rows(parent.get(SUBS)):
                if not selected(sub.get(_DISABLED, ABSENT)):
                    yield sub.get(_SEGMENT_ID, ABSENT)
    loops = value.get(_LOOPBACKS)
    for loop in _rows(list(loops.values()) if is_dict(loops) else loops):
        if _assigned(found := loop.get(_SEGMENT_ID, ABSENT)):
            yield found
    yield 0


def _in_use(value: dict[str, Json], at: Here) -> None:
    """Only segments the edge's interfaces use, in segment-number order."""
    held = value.get(_SEGMENTS)
    if not is_list(held):
        return
    for item in _rows(held):
        _ = item.pop(_EDGE_DIRECT, None)
    if not held:
        return
    index = {key_text(_segment_id(item)): i for i, item in enumerate(held)}
    used: dict[str, int] = {}
    for mark in _marks(value):
        key = key_text(mark)
        if key in index:
            _ = used.setdefault(key, index[key])
    order = enumerated(used)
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
    ROUTED: routed,
    BGP: bgp,
    _SEGMENTS: _segments,
}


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
    edge, seen = without(edge, MODELS, _VPN), without(seen, _VPN)
    block = matched_block(profile, model) if is_dict(profile) else ABSENT
    if not isinstance(block, Absent):
        _ = seen.setdefault(LAN, {})
        if not (is_dict(block) and ROUTED in block):
            seen[ROUTED] = []
    top = Here(Path(), origins)
    value = _walk(root, edge, seen, top, _MERGES)
    route_maps(value, edge, seen, top)
    _in_use(value, top.child(_SEGMENTS))
    clean = layers.without_markers(Place(Path(), root, None), value)
    return Effective(clean, origins)


def compare_effective(  # noqa: PLR0913 (optional reference context for each layer)
    root: Node,
    edge: Json,
    profile: Json | None,
    composed: Json,
    model: str | None,
    *,
    edge_refs: Mapping[str, Json] | None = None,
    profile_refs: Mapping[str, Json] | None = None,
    country: str | None = None,
) -> tuple[Edit, ...]:
    """Compare locally composed settings with the VCO response."""
    place = Place(Path(), root, None)
    seen = effective(root, edge, profile, model).value
    project(
        seen,
        edge,
        model,
        edge_refs,
        profile_refs,
        merged=is_dict(profile),
        country=country,
    )
    return diff_at(
        place,
        layers.without_markers(place, seen),
        layers.without_markers(place, composed),
        _SCOPE,
    )


def _union(*found: Sets) -> Sets:
    out: dict[SetKey, frozenset[Member]] = {}
    for sets in found:
        for key, members in sets.items():
            out[key] = out.get(key, frozenset()) | members
    return out


def edge_sets(
    root: Object, edge: Json, profile: Json | None, model: str | None
) -> Sets:
    """The sets an edge of *model* runs; interfaces and networks from its view."""
    view = effective(root, edge, profile, model).value
    seen = provided(root, view, _SCOPE)
    stored = provided(root, edge, _SCOPE)
    if profile is not None:
        stored = _union(stored, provided(root, block_view(profile, model), _PROFILE))
    if (
        is_dict(profile)
        and is_dict(held := profile.get(MODELS))
        and isinstance(matched_block(profile, model), Absent)
    ):
        seen = _union(seen, provided(root, {MODELS: held}, _PROFILE))
    kept = {k: v for k, v in stored.items() if k[0] not in VIEWED}
    by_segment: dict[SetKey, set[Member]] = {}
    interfaces = seen.get(("interface", None), frozenset())
    for name, segments in interface_segments(view).items():
        if name in interfaces:
            for segment in segments:
                by_segment.setdefault(("interface", segment), set()).add(name)
    return {
        **kept,
        **{k: v for k, v in seen.items() if k[0] in VIEWED},
        **{k: frozenset(v) for k, v in by_segment.items()},
    }


def running_providers(
    root: Object, edge: Json, profile: Json, model: str | None
) -> tuple[Located, ...] | None:
    """Where the edge's view provides its interfaces and networks; None if unknown."""
    if (
        is_dict(profile)
        and is_dict(profile.get(MODELS))
        and isinstance(matched_block(profile, model), Absent)
    ):
        return None
    view = effective(root, edge, profile, model).value
    return tuple(at for at in located(root, view, _SCOPE)[0] if at.set[0] in VIEWED)
