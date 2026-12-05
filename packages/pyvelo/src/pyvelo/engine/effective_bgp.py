import hashlib
import math
from dataclasses import dataclass, field
from typing import Literal

from pyvelo.engine.effective_base import Here, Origin, enumerated, flag, key_text
from pyvelo.engine.effective_routed import V6
from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict, is_list
from pyvelo.engine.schema import Node

type _Family = Literal["v4", "v6"]

BGP = "bgp"
AGGREGATION = "aggregation"
_NEIGHBORS = "neighbors"
_ENABLED = "enabled"
_RESTART_FLAG = "enableGracefulRestart"
_COMMUNITY = "uplinkCommunity"
_DEFAULT_ROUTE = "defaultRoute"
_ROUTE_MAPS = "routeMaps"
_ROUTE_MAPS_VERSION = "routeMapsVersion"
_FIELDS: tuple[tuple[str, Json], ...] = (
    (_ENABLED, False),
    ("ASN", None),
    ("routerId", None),
    ("networks", None),
    ("holdtime", None),
    ("keepalive", None),
    (_RESTART_FLAG, False),
    ("connectedRoutes", None),
    ("overlayPrefix", None),
    ("propagateUplink", None),
    (_COMMUNITY, None),
    ("disableASPathCarryOver", None),
    ("ospf", None),
    (_DEFAULT_ROUTE, None),
)
_RESTART: tuple[tuple[str, Json], ...] = (
    ("restarttime", "120"),
    ("stalepathtime", "300"),
)
_V6_BGP = (
    "networks",
    "connectedRoutes",
    _DEFAULT_ROUTE,
    "overlayPrefix",
    "disableASPathCarryOver",
    "propagateUplink",
    "ospf",
)
_INBOUND = "inboundFilter"
_OUTBOUND = "outboundFilter"
_IDS = "ids"
_RULES = "rules"
_NAMES = "filterNames"
_HASH = "filterNamesHash"
_ROUTE_IDS = "defaultRouteFilterIds"
_ROUTE_HASH = "defaultRouteFilterNamesHash"
_SAME = "sameAsOutbound"
_NEWER_MATCHES = frozenset({"AS_PATH", "METRIC", "LOCAL_PREFERENCE"})
_NEWER_ACTION = "AS_PATH_EXCLUDE"
_PAIR = 2
_HALF = 16
_LOW = 0xFFFF
_PERMIT_ALL: dict[_Family, tuple[str, str]] = {
    "v4": ("PREFIX", "0.0.0.0/0"),
    "v6": ("PREFIXV6", "::/0"),
}


def _truthy(value: Value) -> bool:
    match value:
        case Absent() | None:
            return False
        case float():
            return not math.isnan(value) and bool(value)
        case bool() | int() | str():
            return bool(value)
        case _:
            return True


def _number(value: Value) -> float | None:
    """A value as JavaScript's Number reads it; None where that is NaN."""
    match value:
        case bool() | int() | float():
            return float(value)
        case str():
            found = value.strip()
            if not found:
                return 0.0
            if found.lower().lstrip("+-") in ("inf", "infinity", "nan"):
                return None
            try:
                return float(found)
            except ValueError:
                return None
        case _:
            return None


def _plain(number: float) -> Json:
    return int(number) if number.is_integer() else number


def _int32(number: float) -> int:
    whole = int(number) % 2**32 if math.isfinite(number) else 0
    return whole - 2**32 if whole >= 2**31 else whole


def _community(value: Json) -> Json:
    match value:
        case None:
            return None
        case bool():
            return 0
        case int() | float():
            return value
        case str():
            parts = [_number(p) for p in value.split(":")]
            if len(parts) == _PAIR:
                high, low = parts
                if high is not None and low is not None:
                    return _plain(_int32(_int32(high) << _HALF) + low)
            found = _number(value)
            return 0 if found is None else _plain(found)
        case _:
            return 0


def _halves(value: Json) -> Json:
    found = None if isinstance(value, bool) else _number(value)
    if found is None or not math.isfinite(found) or found <= _LOW:
        return value
    whole = int(found)
    return f"{whole >> _HALF}:{whole & _LOW}"


def _normal(rule: Json) -> Json:
    if not is_dict(rule):
        return rule
    match = rule.get("match")
    if is_dict(match) and match.get("type") == "COMMUNITY" and "value" in match:
        match["value"] = _halves(match["value"])
    action = rule.get("action")
    values = action.get("values") if is_dict(action) else None
    for item in values if is_list(values) else []:
        if is_dict(item) and item.get("type") == "COMMUNITY" and "value" in item:
            item["value"] = _halves(item["value"])
    return rule


def _index(*lists: Value) -> dict[str, dict[str, Json]]:
    found: dict[str, dict[str, Json]] = {}
    for items in lists:
        for item in items if is_list(items) else []:
            if is_dict(item):
                found[key_text(item.get("id", ABSENT))] = item
    return found


def _expanded(rule: Json, prefixes: dict[str, dict[str, Json]]) -> Json:
    rule = copy_json(rule)
    match = rule.get("match") if is_dict(rule) else None
    if is_dict(match) and _truthy(match.get("id", ABSENT)):
        listed = prefixes.get(key_text(match["id"]))
        if listed is not None:
            for key in ("name", "value"):
                if key in listed:
                    match[key] = copy_json(listed[key])
                else:
                    _ = match.pop(key, None)
    return _normal(rule)


@dataclass(frozen=True)
class _Filter:
    held: dict[str, Json]
    rules: list[Json]


def _filters(theirs: dict[str, Json], mine: dict[str, Json]) -> dict[str, _Filter]:
    prefixes = _index(theirs.get("prefixLists"), mine.get("prefixLists"))
    found: dict[str, _Filter] = {}
    for key, item in _index(theirs.get("filters"), mine.get("filters")).items():
        rules = item.get(_RULES)
        expanded = [_expanded(r, prefixes) for r in rules] if is_list(rules) else []
        found[key] = _Filter(item, expanded)
    return found


def _newer(rule: Json) -> bool:
    if not is_dict(rule):
        return False
    match, action = rule.get("match"), rule.get("action")
    if is_dict(match) and match.get("type") in _NEWER_MATCHES:
        return True
    values = action.get("values") if is_dict(action) else None
    return any(
        is_dict(v) and v.get("type") == _NEWER_ACTION
        for v in (values if is_list(values) else [])
    )


def _greater(a: Json, b: Json) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a > b
    left, right = _number(a), _number(b)
    return left is not None and right is not None and left > right


def _highest(values: list[Json]) -> Json:
    best = values[0]
    for value in values[1:]:
        if _greater(value, best):
            best = value
    return copy_json(best)


def _joined(name: Json) -> str:
    return "" if name is None else key_text(name)


@dataclass
class _Maps:
    owner: dict[str, Json]
    filters: dict[str, _Filter]
    family: _Family = "v4"
    maps: list[Json] = field(default_factory=list[Json])

    def resolve(self, ids: list[Json]) -> tuple[list[Json], list[Json], str | None]:
        names: list[Json] = []
        rules: list[Json] = []
        versions: list[Json] = []
        for ident in ids:
            found = self.filters.get(key_text(ident))
            if found is None:
                continue
            rules.extend(copy_json(r) for r in found.rules)
            if "name" in found.held:
                names.append(copy_json(found.held["name"]))
            if "version" in found.held:
                versions.append(found.held["version"])
        if not names:
            return names, rules, None
        joined = ":".join(_joined(n) for n in names).encode()
        hashed = hashlib.sha1(joined).hexdigest()  # noqa: S324 (the VCO's own name hash)
        if not any(is_dict(m) and m.get(_HASH) == hashed for m in self.maps):
            self._add(hashed, rules, versions)
        return names, rules, hashed

    def _add(self, hashed: str, rules: list[Json], versions: list[Json]) -> None:
        older: list[Json] = []
        newer: list[Json] = []
        for i, rule in enumerate(rules):
            placed = {**copy_json(rule), "index": i} if is_dict(rule) else rule
            (newer if _newer(rule) else older).append(placed)
        kind, prefix = _PERMIT_ALL[self.family]
        ignored = not older
        if ignored:
            match: dict[str, Json] = {
                "type": kind,
                "value": prefix,
                "exactMatch": False,
            }
            older = [{"match": match, "action": {"type": "PERMIT", "values": []}}]
        self.maps.append(
            {
                _HASH: hashed,
                _RULES: older,
                "rulesV2": newer,
                "ignoreRules": ignored,
                "version": _highest(versions) if versions else "0",
            }
        )
        held = self.owner.get(_ROUTE_MAPS_VERSION, ABSENT)
        seen = [*([] if isinstance(held, Absent) else [held]), *versions]
        if seen:
            self.owner[_ROUTE_MAPS_VERSION] = _highest(seen)

    def filter(self, found: dict[str, Json]) -> str | None:
        rules = found.get(_RULES)
        kept = [_normal(r) for r in rules] if is_list(rules) else []
        found[_RULES] = kept
        if not _truthy(found.get(_NAMES, ABSENT)):
            found[_NAMES] = []
        ids = found.get(_IDS)
        if not is_list(ids) or not ids or _SAME in ids:
            held = found.get(_HASH)
            return held if isinstance(held, str) else None
        names, added, hashed = self.resolve(ids)
        found[_RULES] = [r for r in [*kept, *added] if not _newer(r)]
        listed = found[_NAMES]
        if is_list(listed):
            listed.extend(names)
        found[_HASH] = hashed
        _ = found.pop(_IDS, None)
        return hashed

    def default_route(self, found: dict[str, Json], outbound: str | None) -> None:
        ids = found.get(_ROUTE_IDS, ABSENT)
        hashed: str | None
        if isinstance(ids, Absent) or (is_list(ids) and _SAME in ids):
            hashed = outbound or ""
        else:
            hashed = self.resolve(ids)[2] if is_list(ids) else None
        found[_ROUTE_HASH] = hashed
        _ = found.pop(_ROUTE_IDS, None)

    def neighbour(self, found: dict[str, Json]) -> None:
        outbound: str | None = None
        for key in (_INBOUND, _OUTBOUND):
            held = found.get(key)
            if is_dict(held):
                hashed = self.filter(held)
                outbound = hashed if key == _OUTBOUND else outbound
        if _truthy(found.get(_DEFAULT_ROUTE, ABSENT)):
            self.default_route(found, outbound)
        else:
            _ = found.pop(_ROUTE_IDS, None)
            _ = found.pop(_ROUTE_HASH, None)

    def global_route(self, found: Json) -> None:
        if not is_dict(found):
            return
        if _truthy(found.get(_ENABLED, ABSENT)):
            _ = found.setdefault(_ROUTE_IDS, [_SAME])
            self.default_route(found, None)
        else:
            _ = found.pop(_ROUTE_IDS, None)
            _ = found.pop("filter", None)

    def side(self, family: _Family, held: Json) -> None:
        if not is_dict(held):
            return
        self.family = family
        neighbours = held.get(_NEIGHBORS)
        for item in neighbours if is_list(neighbours) else []:
            if is_dict(item):
                self.neighbour(item)
        self.global_route(held.get(_DEFAULT_ROUTE))


def _neighbours(found: Value, owner: Origin, here: Here) -> Json:
    if not is_list(found):
        here.mark("default")
        return []
    here.mark(owner)
    index: dict[str, Json] = {}
    for item in found:
        index[key_text(item.get("neighborIp", ABSENT) if is_dict(item) else ABSENT)] = (
            item
        )
    return [copy_json(index[k]) for k in enumerated(index)]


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
    out[_NEIGHBORS] = _neighbours(whole.get(_NEIGHBORS), owner, at.child(_NEIGHBORS))
    out[AGGREGATION] = _owned(whole, AGGREGATION, owner, at.child(AGGREGATION))
    return out


def _bgp_fields(
    mine: dict[str, Json], theirs: dict[str, Json], owner: Origin, at: Here
) -> dict[str, Json]:
    whole = mine if owner == "edge" else theirs

    def pick(key: str, default: Json) -> Json:
        own, held = mine.get(key, ABSENT), theirs.get(key, ABSENT)
        return at.child(key).pick(own, held, default)

    out: dict[str, Json] = {}
    for key, default in _FIELDS:
        found = pick(key, default)
        if key == _ENABLED:
            found = flag(found)
        elif key == _COMMUNITY:
            found = _community(found)
        out[key] = found
        if key == _RESTART_FLAG and _truthy(found):
            out.update({k: pick(k, d) for k, d in _RESTART})
    out[_NEIGHBORS] = _neighbours(whole.get(_NEIGHBORS), owner, at.child(_NEIGHBORS))
    out[V6] = _v6_bgp(mine, theirs, owner, at.child(V6))
    out[AGGREGATION] = _owned(whole, AGGREGATION, owner, at.child(AGGREGATION))
    return out


def bgp(_node: Node | None, mine: Value, theirs: Value, at: Here) -> Value:
    if not is_dict(theirs):
        return at.either(mine, theirs)
    owner: Origin = "profile" if mine is None or isinstance(mine, Absent) else "edge"
    at.mark(owner)
    return _bgp_fields(mine if is_dict(mine) else {}, theirs, owner, at)


def route_maps(
    out: dict[str, Json], mine: dict[str, Json], theirs: dict[str, Json], at: Here
) -> None:
    """The parent's route maps, built from the filters its BGP neighbours use."""
    held = theirs.get(BGP)
    if not is_dict(held):
        return
    here = at.child(_ROUTE_MAPS)
    here.forget()
    here.mark("default")
    own = mine.get(BGP)
    maps = _Maps(out, _filters(held, own if is_dict(own) else {}))
    out[_ROUTE_MAPS] = maps.maps
    composed = out.get(BGP)
    if is_dict(composed):
        maps.side("v4", composed)
        maps.side("v6", composed.get(V6))
    if _ROUTE_MAPS_VERSION in out:
        version = at.child(_ROUTE_MAPS_VERSION)
        version.forget()
        version.mark("default")
