from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Final, NamedTuple, Self, cast

from pyvelo.engine import layers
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
from pyvelo.engine.layers import copies_default
from pyvelo.engine.normalize import default_of, fixed_record
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import (
    Field,
    Keyed,
    List,
    Map,
    Node,
    Object,
    Scalar,
    Tuple,
    Union,
    Whole,
)

from .chooser import Chooser, chance
from .conform import (
    Where,
    admits,
    conforms,
    find_at,
    item_object,
    key_parts,
    put_at,
    variant_of,
)
from .document_support import is_qos_rule
from .ds_typical import (
    addressing_breaks,
    allowed_addressing,
    free_ports,
    members_shaped,
    populated_lags,
)
from .generate import (
    ATTEMPTS,
    NULL,
    RULE_ID,
    Gen,
    NoVariantError,
    Want,
    capped,
    holds,
    most_items,
    opaque,
    other_scalar,
    shapes,
)
from .rows import apply_row
from .schema_support import editable_wires, fixed_list

type Tags = tuple[tuple[Where, Union, int], ...]
type Mutation = Callable[[Object, Json, Chooser], Value]
_FRESH_DEPTH = 3


@dataclass(slots=True)
class _ListSite:
    where: Where
    node: List
    items: list[Json]
    tags: Tags


class _ScalarSite(NamedTuple):
    where: Where
    node: Scalar
    value: Json
    tags: Tags


class _DropSite(NamedTuple):
    where: Where
    wire: str
    tags: Tags


class _AddSite(NamedTuple):
    where: Where
    field: Field
    tags: Tags


class _MapSite(NamedTuple):
    where: Where
    node: Map
    value: dict[str, Json]
    tags: Tags


class _UnionSite(NamedTuple):
    where: Where
    node: Union
    variant: int | None
    tags: Tags
    parent: _ListSite | None


@dataclass(slots=True)
class _Sites:
    scalars: list[_ScalarSite] = field(default_factory=list[_ScalarSite])
    drops: list[_DropSite] = field(default_factory=list[_DropSite])
    adds: list[_AddSite] = field(default_factory=list[_AddSite])
    lists: list[_ListSite] = field(default_factory=list[_ListSite])
    maps: list[_MapSite] = field(default_factory=list[_MapSite])
    unions: list[_UnionSite] = field(default_factory=list[_UnionSite])
    protected: set[Where] = field(default_factory=set[Where])
    most: dict[Where, int] = field(default_factory=dict[Where, int])
    fixed: dict[Where, frozenset[str]] = field(
        default_factory=dict[Where, frozenset[str]]
    )

    def frozen(self, where: Where) -> bool:
        return any(
            where[: len(held)] == held
            and len(where) > len(held)
            and (len(where) == len(held) + 1 or where[len(held) + 1] not in open_)
            for held, open_ in self.fixed.items()
        )

    def holds_fixed(self, where: Where) -> bool:
        return any(
            held[: len(where)] == where
            and not any(isinstance(step, int) for step in held[len(where) :])
            for held in self.fixed
        )


def _protect(sites: _Sites, site: _ListSite) -> None:
    identity = cast("Keyed", site.node.identity)
    attrs = [*identity.key, *([identity.alt] if identity.alt else [])]
    for i, item in enumerate(site.items):
        obj = item_object(site.node.item, item)
        for wires, _ in [] if obj is None else key_parts(attrs, obj):
            sites.protected.update(
                (*site.where, i, *wires[:k]) for k in range(1, len(wires) + 1)
            )


@dataclass(frozen=True, slots=True)
class _At:
    where: Where
    tags: Tags

    def child(self, step: str | int) -> Self:
        return replace(self, where=(*self.where, step))


def _visit_object(sites: _Sites, node: Object, value: dict[str, Json], at: _At) -> None:
    for f in node.fields:
        if f.wire == "slave" or layers.is_marker(f):
            continue
        if (most := most_items(f)) is not None:
            sites.most[(*at.where, f.wire)] = most
        if fixed_list(f):
            sites.fixed[(*at.where, f.wire)] = editable_wires(f)
        if f.wire in value:
            if not f.required:
                sites.drops.append(_DropSite(at.where, f.wire, at.tags))
            _visit(sites, f.node, value[f.wire], at.child(f.wire), None)
        elif not any(key in value for key in f.keys):
            sites.adds.append(_AddSite(at.where, f, at.tags))


def _visit_list(sites: _Sites, node: List, items: list[Json], at: _At) -> None:
    if isinstance(node.identity, Whole):
        return
    site = _ListSite(at.where, node, items, at.tags)
    sites.lists.append(site)
    if isinstance(node.identity, Keyed):
        _protect(sites, site)
    for i, item in enumerate(items):
        _visit(sites, node.item, item, at.child(i), site)


def _visit_union(
    sites: _Sites, node: Union, value: Json, at: _At, parent: _ListSite | None
) -> None:
    variant = variant_of(node, value)
    sites.unions.append(_UnionSite(at.where, node, variant, at.tags, parent))
    if variant is not None:
        tags = (*at.tags, (at.where, node, variant)) if node.tag else at.tags
        _visit(sites, node.variants[variant], value, _At(at.where, tags), None)


def _visit_tuple(sites: _Sites, node: Tuple, value: list[Json], at: _At) -> None:
    if len(value) == len(node.items):
        for i, (item_node, item) in enumerate(zip(node.items, value, strict=True)):
            _visit(sites, item_node, item, at.child(i), None)


def _visit_map(sites: _Sites, node: Map, value: dict[str, Json], at: _At) -> None:
    sites.maps.append(_MapSite(at.where, node, value, at.tags))
    for key, item in value.items():
        _visit(sites, node.value, item, at.child(key), None)


def _visit(
    sites: _Sites, node: Node, value: Json, at: _At, parent: _ListSite | None
) -> None:
    if value is None:
        return
    match node:
        case Scalar() if node.types and not is_list(value) and not is_dict(value):
            sites.scalars.append(_ScalarSite(at.where, node, value, at.tags))
        case Object() if is_dict(value):
            _visit_object(sites, node, value, at)
        case List() if is_list(value):
            _visit_list(sites, node, value, at)
        case Tuple() if is_list(value):
            _visit_tuple(sites, node, value, at)
        case Map() if is_dict(value):
            _visit_map(sites, node, value, at)
        case Union():
            _visit_union(sites, node, value, at, parent)
        case _:
            pass


def _walk(root: Object, doc: Json) -> _Sites:
    sites = _Sites()
    _visit(sites, root, doc, _At((), ()), None)

    def barred(where: Where) -> bool:
        return where in sites.protected or sites.frozen(where)

    sites.scalars = [s for s in sites.scalars if not barred(s.where)]
    sites.drops = [
        s
        for s in sites.drops
        if not barred((*s.where, s.wire)) and not sites.holds_fixed((*s.where, s.wire))
    ]
    sites.adds = [
        s
        for s in sites.adds
        if not barred(at := (*s.where, s.field.wire)) and at not in sites.fixed
    ]
    sites.maps = [s for s in sites.maps if not sites.frozen(s.where)]
    sites.unions = [s for s in sites.unions if not sites.frozen(s.where)]
    sites.lists = [
        s
        for s in sites.lists
        if s.where not in sites.fixed and not sites.frozen(s.where)
    ]
    return sites


def fixed_lists(root: Object, doc: Json) -> dict[Where, frozenset[str]]:
    return _walk(root, doc).fixed


def _intact(doc: Json, tags: Tags) -> bool:
    for where, node, index in tags:
        found = find_at(doc, where)
        if isinstance(found, Absent) or variant_of(node, found) != index:
            return False
    return True


def _barred(value: Json) -> int:
    if is_list(value):
        return sum(_barred(item) for item in value)
    if not is_dict(value):
        return 0
    count = 0
    config = value.get("routeCfg")
    if is_dict(config):
        policy = value.get("routePolicy")
        count += policy == "direct" and config.get("bypassGateway") is False
    return count + sum(_barred(item) for item in value.values())


_OFF_CLOUD: Final = ("edge2DataCenterRouteAction", "edge2EdgeRouteAction")


def _backhauled_off_cloud(value: Json) -> int:
    if is_list(value):
        return sum(_backhauled_off_cloud(item) for item in value)
    if not is_dict(value):
        return 0
    count = 0
    for route in _OFF_CLOUD:
        action = value.get(route)
        config = action.get("routeCfg") if is_dict(action) else None
        count += is_dict(config) and "backhaulEdges" in config
    return count + sum(_backhauled_off_cloud(item) for item in value.values())


def _globals(doc: Json) -> int:
    held = doc.get("segments") if is_dict(doc) else None
    entries = held if is_list(held) else []
    return sum(
        is_dict(segment := entry.get("segment"))
        and (segment.get("segmentId") == 0 or segment.get("name") == "Global Segment")
        for entry in entries
        if is_dict(entry)
    )


def _checked(doc: Json, new: Json, tags: Tags) -> Value:
    new = members_shaped(new, doc)
    if same_json(doc, new) or not _intact(new, tags):
        return ABSENT
    if _barred(new) > _barred(doc) or _globals(new) < _globals(doc):
        return ABSENT
    if _backhauled_off_cloud(new) > _backhauled_off_cloud(doc):
        return ABSENT
    if addressing_breaks(new) > addressing_breaks(doc):
        return ABSENT
    if _profile_ntp_sourced(new) > _profile_ntp_sourced(doc):
        return ABSENT
    return new


def _profile_ntp_sourced(doc: Value) -> bool:
    if not is_dict(doc) or "models" not in doc:
        return False
    ntp = doc.get("ntp")
    return is_dict(ntp) and ntp.get("sourceInterface") not in (None, "")


def _first[T](rng: Chooser, pool: Sequence[T], build: Callable[[T], Value]) -> Value:
    rest = list(pool)
    for _ in range(ATTEMPTS):
        if not rest:
            break
        found = build(rest.pop(rng.randrange(len(rest))))
        if not isinstance(found, Absent):
            return found
    return ABSENT


def _fresh_gen(rng: Chooser) -> Gen:
    return Gen(rng, _FRESH_DEPTH, extras=False)


_ADDRESSED: Final = ("routedInterfaces", "subinterfaces")


def _addressing_choices(doc: Json, where: Where) -> tuple[str, ...] | None:
    if len(where) < 4 or where[-2:] != ("addressing", "type"):
        return None
    if where[-4] not in _ADDRESSED or not isinstance(where[-3], int):
        return None
    row = find_at(doc, where[:-2])
    port = row if where[-4] == _ADDRESSED[0] else find_at(doc, where[:-4])
    if not is_dict(row) or not is_dict(port):
        return None
    kind = row.get("subinterfaceType") if where[-4] == _ADDRESSED[1] else None
    return allowed_addressing(
        str(port.get("name")), kind if isinstance(kind, str) else None
    )


def _scalar(doc: Json, site: _ScalarSite, rng: Chooser) -> Value:
    choices = _addressing_choices(doc, site.where)
    if choices is None:
        return other_scalar(site.node, site.value, rng, named=site.where[-1] == RULE_ID)
    others = [c for c in choices if c != site.value]
    return rng.choice(others) if others else ABSENT


def change_scalar(root: Object, doc: Json, rng: Chooser) -> Value:
    sites = _walk(root, doc)
    plain = {s.where: s.items for s in sites.lists if isinstance(s.node.item, Scalar)}

    def build(site: _ScalarSite) -> Value:
        new = _scalar(doc, site, rng)
        if (
            isinstance(new, Absent)
            or not conforms(site.node, new)
            or holds(plain.get(site.where[:-1], []), new)
        ):
            return ABSENT
        return _checked(doc, put_at(doc, site.where, new), site.tags)

    return _first(rng, sites.scalars, build)


def drop_optional(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _DropSite) -> Value:
        found = find_at(doc, site.where)
        if not is_dict(found):
            return ABSENT
        kept = {k: v for k, v in found.items() if k != site.wire}
        return _checked(doc, put_at(doc, site.where, kept), site.tags)

    return _first(rng, _walk(root, doc).drops, build)


def add_missing(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _AddSite) -> Value:
        found = find_at(doc, site.where)
        if not is_dict(found):
            return ABSENT
        new = (
            None
            if site.field.nullable and chance(rng, NULL)
            else capped(
                most_items(site.field), _fresh_gen(rng).value(site.field.node, 0)
            )
        )
        grown = {**found, site.field.wire: _whole(site.field, new)}
        return _checked(doc, put_at(doc, site.where, grown), site.tags)

    return _first(rng, _walk(root, doc).adds, build)


def _over(base: Json, drawn: Json) -> Json:
    if not is_dict(base) or not is_dict(drawn):
        return copy_json(drawn)
    laid = copy_json(base)
    assert is_dict(laid)
    for key, value in drawn.items():
        laid[key] = _over(laid[key], value) if key in laid else copy_json(value)
    return laid


def _whole(field: Field, drawn: Json) -> Json:
    if not is_dict(drawn) or not copies_default(field):
        return drawn
    found = default_of(field, Scope("profile"))
    return drawn if isinstance(found, Absent) else _over(found, drawn)


def remove_item(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _ListSite) -> Value:
        i = rng.randrange(len(site.items))
        kept = [*site.items[:i], *site.items[i + 1 :]]
        return _checked(doc, put_at(doc, site.where, kept), site.tags)

    return _first(rng, [s for s in _walk(root, doc).lists if s.items], build)


def _as_member(doc: Json, where: Where, item: Json, rng: Chooser) -> Value:
    if not where or where[-1] != "slaveInterfaces" or not is_dict(item):
        return item
    rows = find_at(doc, where[:-2])
    free = free_ports(rows) if is_list(rows) else []
    return {**item, "name": rng.choice(free)} if free else ABSENT


def add_item(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _ListSite) -> Value:
        gen = _fresh_gen(rng)
        item = (
            gen.fresh(site.node, site.items, 0)
            if isinstance(site.node.identity, Keyed)
            else gen.element(site.node, 0)
        )
        if isinstance(item, Absent) or (
            isinstance(site.node.item, Scalar) and holds(site.items, item)
        ):
            return ABSENT
        item = _as_member(doc, site.where, item, rng)
        if isinstance(item, Absent):
            return ABSENT
        i = rng.randrange(len(site.items) + 1)
        grown = [*site.items[:i], item, *site.items[i:]]
        return _checked(doc, put_at(doc, site.where, grown), site.tags)

    sites = _walk(root, doc)
    room = [
        s
        for s in sites.lists
        if (most := sites.most.get(s.where)) is None or len(s.items) < most
    ]
    return _first(rng, room, build)


def disable_lag(_root: Object, doc: Json, rng: Chooser) -> Value:
    if not is_dict(doc):
        return ABSENT
    found = copy_json(doc)
    lags = populated_lags(cast("dict[str, Any]", found))
    if not lags:
        return ABSENT
    lags[rng.randrange(len(lags))]["disabled"] = True
    return _checked(doc, found, ())


def move_item(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _ListSite) -> Value:
        i = rng.randrange(len(site.items))
        j = rng.randrange(len(site.items) - 1)
        moved = [*site.items[:i], *site.items[i + 1 :]]
        moved.insert(j + int(j >= i), site.items[i])
        return _checked(doc, put_at(doc, site.where, moved), site.tags)

    return _first(rng, [s for s in _walk(root, doc).lists if len(s.items) > 1], build)


def _entry_value(node: Map, rng: Chooser) -> Json:
    if node.value_nullable and chance(rng, NULL):
        return None
    return _fresh_gen(rng).value(node.value, 0)


def add_entry(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _MapSite) -> Value:
        keys = _fresh_gen(rng).map_keys(site.node.key, 3)
        key = next((k for k in keys if k not in site.value), None)
        if key is None:
            return ABSENT
        grown = {**site.value, key: _entry_value(site.node, rng)}
        return _checked(doc, put_at(doc, site.where, grown), site.tags)

    return _first(rng, _walk(root, doc).maps, build)


def remove_entry(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _MapSite) -> Value:
        key = rng.choice(list(site.value))
        kept = {k: v for k, v in site.value.items() if k != key}
        return _checked(doc, put_at(doc, site.where, kept), site.tags)

    return _first(rng, [s for s in _walk(root, doc).maps if s.value], build)


def change_entry(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _MapSite) -> Value:
        key = rng.choice(list(site.value))
        changed = {**site.value, key: _entry_value(site.node, rng)}
        return _checked(doc, put_at(doc, site.where, changed), site.tags)

    return _first(rng, [s for s in _walk(root, doc).maps if s.value], build)


class _KeySite(NamedTuple):
    site: _ListSite
    at: int
    wires: Where
    node: Scalar
    parts: list[Where]


def _fixed(obj: Object, dotted: str) -> bool:
    node: Node = obj
    for attr in dotted.split("."):
        found = (
            next((f for f in node.fields if f.attr == attr), None)
            if isinstance(node, Object)
            else None
        )
        if found is None:
            return False
        if fixed_record(found) is not None:
            return True
        node = found.node
    return False


def _key_sites(root: Object, doc: Json, *, alt: bool) -> list[_KeySite]:
    found: list[_KeySite] = []
    for site in _walk(root, doc).lists:
        identity = site.node.identity
        if not isinstance(identity, Keyed) or (alt and not identity.alt):
            continue
        for i, item in enumerate(site.items):
            obj = item_object(site.node.item, item)
            if obj is None:
                continue
            key = key_parts(identity.key, obj)
            attrs = [identity.alt] if alt and identity.alt else identity.key
            chosen = key_parts([a for a in attrs if not _fixed(obj, a)], obj)
            found.extend(
                _KeySite(site, i, wires, node, [w for w, _ in key])
                for wires, node in chosen
                if find_at(item, wires) is not ABSENT
            )
    return found


def _rekey(root: Object, doc: Json, rng: Chooser, *, alt: bool) -> Value:
    def build(key: _KeySite) -> Value:
        site = key.site
        item = site.items[key.at]
        current = find_at(item, key.wires)
        if isinstance(current, Absent) or current is None:
            return ABSENT
        new = other_scalar(key.node, current, rng, named=True)
        if isinstance(new, Absent):
            return ABSENT
        siblings = [x for n, x in enumerate(site.items) if n != key.at]
        reshaped = [] if alt else key.parts
        for candidate in shapes(put_at(item, key.wires, new), reshaped, rng):
            if not admits(site.node, siblings, candidate):
                continue
            if _item_variant(site.node, item) != _item_variant(site.node, candidate):
                continue
            changed = put_at(doc, (*site.where, key.at), candidate)
            return _checked(doc, changed, site.tags)
        return ABSENT

    return _first(rng, _key_sites(root, doc, alt=alt), build)


def _item_variant(node: List, item: Json) -> int | None:
    if not isinstance(node.item, Union):
        return None
    return variant_of(node.item, item)


def change_key(root: Object, doc: Json, rng: Chooser) -> Value:
    return _rekey(root, doc, rng, alt=False)


def change_alt(root: Object, doc: Json, rng: Chooser) -> Value:
    return _rekey(root, doc, rng, alt=True)


def switch_union(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _UnionSite) -> Value:
        gen = _fresh_gen(rng)
        parent = site.parent
        try:
            if parent is not None and isinstance(parent.node.identity, Keyed):
                siblings = [
                    x for n, x in enumerate(parent.items) if n != site.where[-1]
                ]
                new = gen.fresh(parent.node, siblings, 0, site.variant)
            else:
                new = gen.union(site.node, 0, Want(avoid=site.variant))
        except NoVariantError:
            return ABSENT
        if isinstance(new, Absent):
            return ABSENT
        new = capped(sites.most.get(site.where), new)
        return _checked(doc, put_at(doc, site.where, new), site.tags)

    sites = _walk(root, doc)
    return _first(rng, sites.unions, build)


def choose_row(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _ListSite) -> Value:
        i = rng.randrange(len(site.items))
        item = site.items[i]
        if not is_dict(item):
            return ABSENT
        kept: list[Json] = [
            *site.items[:i],
            apply_row(item, rng),
            *site.items[i + 1 :],
        ]
        return _checked(doc, put_at(doc, site.where, kept), site.tags)

    rules = [s for s in _walk(root, doc).lists if is_qos_rule(s.node.item) and s.items]
    return _first(rng, rules, build)


MUTATIONS: tuple[Mutation, ...] = (
    change_scalar,
    drop_optional,
    add_missing,
    remove_item,
    add_item,
    disable_lag,
    move_item,
    add_entry,
    remove_entry,
    change_entry,
    change_key,
    change_alt,
    switch_union,
    choose_row,
)


def _apply(root: Object, doc: Json, rng: Chooser) -> Json:
    changed = _first(rng, MUTATIONS, lambda mutation: mutation(root, doc, rng))
    return doc if isinstance(changed, Absent) else changed


def edit(root: Object, doc: Json, rng: Chooser) -> Json:
    current = doc
    for _ in range(rng.randrange(1, 6)):
        current = _apply(root, current, rng)
    for _ in range(ATTEMPTS):
        if not same_json(current, doc):
            break
        current = _apply(root, current, rng)
    if same_json(current, doc):
        if not is_dict(doc):
            raise ValueError("no edit applies to this document")
        n = next(n for n in range(len(doc) + 1) if f"added_{n}" not in doc)
        current = {**doc, f"added_{n}": opaque(rng, 3)}
    return copy_json(current)
