import json
import math
import re
import uuid
from collections.abc import Callable, Hashable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from functools import cache
from typing import Literal, NamedTuple, Protocol, Self, cast, get_args, get_origin

from hypothesis import event
from hypothesis import strategies as st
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
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.schema import (
    ByValue,
    Field,
    Keyed,
    List,
    Map,
    Node,
    Object,
    Opaque,
    Scalar,
    Tuple,
    Union,
    Whole,
)
from pyvelo.engine.text import KeyScalar

type Option = st.SearchStrategy[tuple[Step, Node]]

_POSITIONS = st.integers(min_value=0, max_value=6)


def key_scalars() -> st.SearchStrategy[KeyScalar]:
    return st.one_of(
        st.text(),
        st.integers(),
        st.floats(allow_nan=False, allow_infinity=False),
        st.booleans(),
    )


def _keys(parts: int) -> st.SearchStrategy[KeyScalar | tuple[KeyScalar, ...]]:
    if parts == 1:
        return key_scalars()
    return st.tuples(*[key_scalars() for _ in range(parts)])


def _entry_keys(node: Map) -> st.SearchStrategy[str | int]:
    literals = [arg for t in node.key.types for arg in get_args(t)]
    if literals:
        return st.sampled_from(literals)
    if all(t is int for t in node.key.types):
        return st.integers()
    return st.text()


def _leaf(node: Node) -> bool:
    return isinstance(node, Scalar | Opaque) or (
        isinstance(node, List) and isinstance(node.identity, Whole)
    )


def _fields(fields: list[Field]) -> list[Option]:
    pairs = [(FieldStep(f.wire), f.node) for f in fields]
    deep = [pair for pair in pairs if not _leaf(pair[1])]
    if not pairs:
        return []
    return [st.sampled_from(pairs), *([st.sampled_from(deep)] * 6 if deep else [])]


def _positions(node: List | Tuple) -> list[Option]:
    if isinstance(node, Tuple):
        return [
            st.sampled_from([(AtStep(i), item) for i, item in enumerate(node.items)])
        ]
    if isinstance(node.identity, Whole):
        return []
    return [st.builds(lambda i: (AtStep(i), node.item), _POSITIONS)]


def _keyed(node: List) -> list[Option]:
    match node.identity:
        case Keyed(key=parts):
            keys = _keys(len(parts))
        case ByValue():
            keys = _keys(1)
        case _:
            return []
    return [st.builds(lambda k: (ItemStep(k), node.item), keys)]


def _list_options(node: List) -> list[Option]:
    return [*_keyed(node), *_positions(node)]


def _union_options(node: Union) -> list[Option]:
    fields: list[Field] = []
    seen: set[str] = set()
    for variant in node.variants:
        if isinstance(variant, Object):
            for field in variant.fields:
                if field.wire not in seen:
                    seen.add(field.wire)
                    fields.append(field)
    first = next((v for v in node.variants if isinstance(v, List | Tuple)), None)
    keyed = next(
        (
            v
            for v in node.variants
            if isinstance(v, List) and isinstance(v.identity, Keyed | ByValue)
        ),
        None,
    )
    return [
        *_fields(fields),
        *([] if first is None else _positions(first)),
        *([] if keyed is None else _keyed(keyed)),
    ]


def _options(node: Node) -> list[Option]:
    match node:
        case Object():
            return _fields(list(node.fields))
        case Union():
            return _union_options(node)
        case List():
            return _list_options(node)
        case Tuple():
            return _positions(node)
        case Map():
            return [st.builds(lambda k: (EntryStep(k), node.value), _entry_keys(node))]
        case Scalar() | Opaque():
            return []


@st.composite
def paths(draw: st.DrawFn, root: Object, max_depth: int = 8) -> Path:
    node: Node = root
    path = Path()
    for _ in range(max_depth):
        options = _options(node)
        if not options or draw(st.integers(min_value=0, max_value=15)) == 0:
            break
        step, node = draw(st.one_of(options))
        path = path.child(step)
    event(f"path depth {len(path.steps)}")
    return path


OPTIONAL = 0.3
NULL = 0.1
_ATTEMPTS = 20
_FRESH_DEPTH = 3
_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789 _-./:,'\"\\é中"
_PREFIXES = ("WLAN", "LAG", "SFP", "CELL", "USB", "")

type Where = tuple[str | int, ...]
type Tags = tuple[tuple[Where, Union, int], ...]
type Mutation = Callable[[Object, Json, Chooser], Value]


class Chooser(Protocol):
    def choice[T](self, seq: Sequence[T], /) -> T: ...

    def randrange(self, start: int, stop: int | None = None, /) -> int: ...

    def random(self) -> float: ...


class NoVariantError(LookupError):
    pass


def _text(rng: Chooser) -> str:
    return "".join(rng.choice(_ALPHABET) for _ in range(rng.randrange(0, 9)))


def _integer(rng: Chooser) -> int:
    if rng.random() < 0.8:
        return rng.randrange(-5, 100)
    return rng.randrange(-(2**31), 2**31)


def _fixed(tp: object) -> list[Json] | None:
    if tp is bool:
        return [False, True]
    if get_origin(tp) is Literal:
        return list(cast("tuple[Json, ...]", get_args(tp)))
    if isinstance(tp, type) and issubclass(tp, Enum):
        return [cast("Json", member.value) for member in tp]
    return None


def _finite(node: Scalar) -> list[Json] | None:
    pool: list[Json] = []
    for tp in node.types:
        found = _fixed(tp)
        if found is None:
            return None
        pool.extend(found)
    return pool


def _scalar(node: Scalar, rng: Chooser) -> Json:
    if not node.types:
        return None
    tp = rng.choice(node.types)
    fixed = _fixed(tp)
    if fixed is not None:
        return rng.choice(fixed)
    if tp is int:
        return _integer(rng)
    if tp is float:
        return rng.randrange(-100_000, 100_000) / 100
    if tp is uuid.UUID:
        return str(uuid.UUID(int=rng.randrange(2**128)))
    return _text(rng)


def _other(node: Scalar, current: Json, rng: Chooser) -> Value:
    if not node.types:
        return ABSENT
    pool = _finite(node)
    if pool is not None:
        options = [v for v in pool if not same_json(v, current)]
        return rng.choice(options) if options else ABSENT
    for _ in range(_ATTEMPTS):
        found = _scalar(node, rng)
        if not same_json(found, current):
            return found
    return ABSENT


def _json_leaf(rng: Chooser, kind: int) -> Json:
    match kind:
        case 0:
            return None
        case 1:
            return rng.random() < 0.5
        case 2:
            return _integer(rng)
        case 3:
            return rng.randrange(-100_000, 100_000) / 100
        case _:
            return _text(rng)


def _opaque(rng: Chooser, depth: int) -> Json:
    kind = rng.randrange(7 if depth else 5)
    size = rng.randrange(0, 4)
    if kind == 5:
        return [_opaque(rng, depth - 1) for _ in range(size)]
    if kind == 6:
        return {_text(rng): _opaque(rng, depth - 1) for _ in range(size)}
    return _json_leaf(rng, kind)


def _child(value: Json, step: str | int) -> Value:
    if is_dict(value) and isinstance(step, str):
        return value.get(step, ABSENT)
    if is_list(value) and isinstance(step, int) and 0 <= step < len(value):
        return value[step]
    return ABSENT


def _find(value: Json, where: Where) -> Value:
    found = value
    for step in where:
        child = _child(found, step)
        if isinstance(child, Absent):
            return ABSENT
        found = child
    return found


def _put(value: Json, where: Where, new: Json) -> Json:
    if not where:
        return new
    head, rest = where[0], where[1:]
    if is_list(value) and isinstance(head, int):
        return [*value[:head], _put(value[head], rest, new), *value[head + 1 :]]
    if is_dict(value) and isinstance(head, str):
        return {**value, head: _put(value[head], rest, new)}
    raise KeyError(where)


def _variant(node: Union, value: Json) -> int | None:
    if node.tag is not None:
        return node.tag.read(value) if is_dict(value) else None
    return next((i for i, v in enumerate(node.variants) if conforms(v, value)), None)


def _item_object(node: Node, item: Json) -> Object | None:
    if isinstance(node, Union):
        index = _variant(node, item)
        node = node.variants[index] if index is not None else node
    return node if isinstance(node, Object) else None


def _resolve(obj: Object, dotted: str) -> tuple[Where, Scalar] | None:
    wires: list[str] = []
    node: Node = obj
    for attr in dotted.split("."):
        if not isinstance(node, Object):
            return None
        found = next((f for f in node.fields if f.attr == attr), None)
        if found is None:
            return None
        wires.append(found.wire)
        node = found.node
    return (tuple(wires), node) if isinstance(node, Scalar) else None


def _parts(attrs: Sequence[str], obj: Object) -> list[tuple[Where, Scalar]]:
    return [found for a in attrs if (found := _resolve(obj, a)) is not None]


def _attr_paths(identity: Keyed) -> tuple[tuple[str, ...], ...]:
    return tuple(tuple(p.split(".")) for p in identity.key)


def _canon(value: Value, *, fold: bool) -> Hashable:
    if isinstance(value, Absent):
        return ("absent",)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int | float):
        return ("number", float(value))
    if isinstance(value, str):
        return ("text", value.lower() if fold else value)
    return ("json", json.dumps(value, sort_keys=True))


def _identity_of(node: List, item: Json) -> tuple[Hashable, Hashable | None]:
    identity = cast("Keyed", node.identity)
    obj = _item_object(node.item, item)
    if obj is None:
        return (), None
    key = tuple(
        _canon(_find(item, wires), fold=identity.fold_case)
        for wires, _ in _parts(identity.key, obj)
    )
    alt = _parts([identity.alt], obj) if identity.alt else []
    found = _find(item, alt[0][0]) if alt else ABSENT
    return key, None if isinstance(found, Absent) else _canon(found, fold=False)


def _admits(node: List, siblings: Sequence[Json], item: Json) -> bool:
    key, alt = _identity_of(node, item)
    for sibling in siblings:
        other_key, other_alt = _identity_of(node, sibling)
        if other_key == key or (alt is not None and other_alt == alt):
            return False
    return True


def _shapes(value: Json, parts: Sequence[Where], rng: Chooser) -> Iterator[Json]:
    yield value
    for wires in parts:
        if isinstance(_find(value, wires), str):
            for prefix in _PREFIXES:
                yield _put(value, wires, f"{prefix}{rng.randrange(100)}")


@dataclass(frozen=True, slots=True)
class _Want:
    force: tuple[tuple[str, ...], ...] = ()
    shape: Keyed | None = None
    avoid: int | None = None


_ANY = _Want()


@dataclass(frozen=True, slots=True)
class _Gen:
    rng: Chooser
    max_depth: int
    extras: bool

    def value(self, node: Node, depth: int, want: _Want = _ANY) -> Json:
        found: Json
        match node:
            case Scalar():
                found = _scalar(node, self.rng)
            case Opaque():
                found = _opaque(self.rng, 3)
            case Object():
                found = self.record(node, depth, want.force)
            case List():
                found = self.array(node, depth)
            case Tuple():
                found = [self.value(item, depth + 1) for item in node.items]
            case Map():
                found = self.mapping(node, depth)
            case Union():
                found = self.union(node, depth, want)
        return found

    def wanted(self, f: Field, depth: int, below: tuple[tuple[str, ...], ...]) -> bool:
        return (
            bool(below)
            or f.required
            or (depth < self.max_depth and self.rng.random() < OPTIONAL)
        )

    def record(
        self, node: Object, depth: int, force: tuple[tuple[str, ...], ...]
    ) -> Json:
        out: dict[str, Json] = {}
        for f in node.fields:
            below = tuple(p[1:] for p in force if p and p[0] == f.attr)
            if not self.wanted(f, depth, below):
                continue
            if f.nullable and not below and self.rng.random() < NULL:
                out[f.wire] = None
            else:
                rest = _Want(force=tuple(p for p in below if p))
                out[f.wire] = self.value(f.node, depth + 1, rest)
        if self.extras:
            for n in range(self.rng.randrange(0, 3)):
                out[f"__extra_{n}"] = _opaque(self.rng, 3)
        return out

    def element(self, node: List, depth: int) -> Json:
        if node.item_nullable and self.rng.random() < NULL:
            return None
        return self.value(node.item, depth + 1)

    def array(self, node: List, depth: int) -> Json:
        if depth >= self.max_depth:
            return []
        size = self.rng.randrange(0, 5)
        if not isinstance(node.identity, Keyed):
            return [self.element(node, depth) for _ in range(size)]
        items: list[Json] = []
        for _ in range(size):
            item = self.fresh(node, items, depth)
            if not isinstance(item, Absent):
                items.append(item)
        return items

    def fresh(
        self, node: List, siblings: Sequence[Json], depth: int, avoid: int | None = None
    ) -> Value:
        identity = cast("Keyed", node.identity)
        want = _Want(_attr_paths(identity), identity, avoid)
        for _ in range(_ATTEMPTS):
            item = self.value(node.item, depth + 1, want)
            if _admits(node, siblings, item):
                return item
        return ABSENT

    def mapping(self, node: Map, depth: int) -> Json:
        if depth >= self.max_depth:
            return {}
        out: dict[str, Json] = {}
        for key in self.map_keys(node.key, self.rng.randrange(0, 4)):
            if node.value_nullable and self.rng.random() < NULL:
                out[key] = None
            else:
                out[key] = self.value(node.value, depth + 1)
        return out

    def map_keys(self, key: Scalar, size: int) -> list[str]:
        pool = _finite(key)
        if pool is not None:
            options = [str(v) for v in pool]
            return [
                options.pop(self.rng.randrange(len(options)))
                for _ in range(min(size, len(options)))
            ]
        make = _integer if int in key.types else _text
        return list(dict.fromkeys(str(make(self.rng)) for _ in range(size)))

    def union(self, node: Union, depth: int, want: _Want) -> Json:
        order = [i for i in range(len(node.variants)) if i != want.avoid]
        while order:
            i = order.pop(self.rng.randrange(len(order)))
            found = self.variant(node, i, depth, want)
            if not isinstance(found, Absent):
                return found
        raise NoVariantError(node)

    def variant(self, node: Union, i: int, depth: int, want: _Want) -> Value:
        variant = node.variants[i]
        tag = node.tag
        if tag is None:
            return self.value(variant, depth, replace(want, avoid=None))
        for fill in (False, True):
            every = (
                tuple((f.attr,) for f in variant.fields)
                if fill and isinstance(variant, Object)
                else ()
            )
            value = self.value(variant, depth, _Want(want.force + every))
            for candidate in self.tagged(node, i, value, want.shape):
                if is_dict(candidate) and tag.read(candidate) == i:
                    return candidate
        return ABSENT

    def tagged(
        self, node: Union, i: int, value: Json, shape: Keyed | None
    ) -> Iterator[Json]:
        variant = node.variants[i]
        if not (isinstance(variant, Object) and is_dict(value)):
            yield value
            return
        tag = node.tag
        named = variant.by_key(tag.field) if tag and tag.field else None
        if named is not None and isinstance(named.node, Scalar):
            value = {**value, named.wire: _scalar(named.node, self.rng)}
        parts = [] if shape is None else [w for w, _ in _parts(shape.key, variant)]
        yield from _shapes(value, parts, self.rng)


def generate(
    node: Node, rng: Chooser, *, max_depth: int = 6, extras: bool = False
) -> Json:
    return _Gen(rng, max_depth, extras).value(node, 0)


def opaque_json() -> st.SearchStrategy[Json]:
    return st.randoms(use_true_random=False).map(lambda rng: _opaque(rng, 3))


def values(node: Node, *, max_depth: int = 6) -> st.SearchStrategy[Json]:
    return st.randoms(use_true_random=False).map(
        lambda rng: generate(node, rng, max_depth=max_depth)
    )


def documents(root: Object) -> st.SearchStrategy[Json]:
    return st.randoms(use_true_random=False).map(
        lambda rng: generate(root, rng, extras=True)
    )


def _is_json(value: object) -> bool:
    if value is None or isinstance(value, bool | int | str):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    if is_list(value):
        return all(map(_is_json, value))
    if is_dict(value):
        return all(map(_is_json, value.values()))
    return False


def _fits(tp: object, value: Json) -> bool:
    fixed = _fixed(tp)
    if fixed is not None:
        return any(same_json(value, v) for v in fixed)
    if tp is int:
        return isinstance(value, int) and not isinstance(value, bool)
    if tp is float:
        return (
            isinstance(value, int | float)
            and not isinstance(value, bool)
            and math.isfinite(value)
        )
    if tp is uuid.UUID:
        return isinstance(value, str) and _is_uuid(value)
    return isinstance(value, str)


def _is_uuid(text: str) -> bool:
    try:
        _ = uuid.UUID(text)
    except ValueError:
        return False
    return True


@cache
def _wires(node: Object) -> dict[str, Field]:
    return {f.wire: f for f in node.fields}


def _conforms_object(node: Object, value: Json) -> bool:
    if not is_dict(value):
        return False
    wires = _wires(node)
    for key, item in value.items():
        if key.startswith("__extra_"):
            continue
        f = wires.get(key)
        if f is None or not ((item is None and f.nullable) or conforms(f.node, item)):
            return False
    return all(f.wire in value for f in node.fields if f.required)


def _conforms_key(node: Scalar, key: str) -> bool:
    for tp in node.types:
        pool = _fixed(tp)
        if pool is not None:
            if key in map(str, pool):
                return True
        elif tp is not int or re.fullmatch(r"-?\d+", key):
            return True
    return False


def _conforms_scalar(node: Scalar, value: Json) -> bool:
    if not node.types:
        return value is None
    return any(_fits(tp, value) for tp in node.types)


def _conforms_list(node: List, value: Json) -> bool:
    return is_list(value) and all(
        (item is None and node.item_nullable) or conforms(node.item, item)
        for item in value
    )


def _conforms_tuple(node: Tuple, value: Json) -> bool:
    return (
        is_list(value)
        and len(value) == len(node.items)
        and all(conforms(n, v) for n, v in zip(node.items, value, strict=True))
    )


def _conforms_map(node: Map, value: Json) -> bool:
    return is_dict(value) and all(
        _conforms_key(node.key, k)
        and ((v is None and node.value_nullable) or conforms(node.value, v))
        for k, v in value.items()
    )


def _conforms_union(node: Union, value: Json) -> bool:
    index = _variant(node, value)
    return index is not None and conforms(node.variants[index], value)


def conforms(node: Node, value: Json) -> bool:
    found: bool
    match node:
        case Scalar():
            found = _conforms_scalar(node, value)
        case Opaque():
            found = _is_json(value)
        case Object():
            found = _conforms_object(node, value)
        case List():
            found = _conforms_list(node, value)
        case Tuple():
            found = _conforms_tuple(node, value)
        case Map():
            found = _conforms_map(node, value)
        case Union():
            found = _conforms_union(node, value)
    return found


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
    unions: list[_UnionSite] = field(default_factory=list[_UnionSite])
    protected: set[Where] = field(default_factory=set[Where])


def _protect(sites: _Sites, site: _ListSite) -> None:
    identity = cast("Keyed", site.node.identity)
    attrs = [*identity.key, *([identity.alt] if identity.alt else [])]
    for i, item in enumerate(site.items):
        obj = _item_object(site.node.item, item)
        for wires, _ in [] if obj is None else _parts(attrs, obj):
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
    variant = _variant(node, value)
    sites.unions.append(_UnionSite(at.where, node, variant, at.tags, parent))
    if variant is not None:
        tags = (*at.tags, (at.where, node, variant)) if node.tag else at.tags
        _visit(sites, node.variants[variant], value, _At(at.where, tags), None)


def _visit_tuple(sites: _Sites, node: Tuple, value: list[Json], at: _At) -> None:
    if len(value) == len(node.items):
        for i, (item_node, item) in enumerate(zip(node.items, value, strict=True)):
            _visit(sites, item_node, item, at.child(i), None)


def _visit_map(sites: _Sites, node: Map, value: dict[str, Json], at: _At) -> None:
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
    protected = sites.protected
    sites.scalars = [s for s in sites.scalars if s.where not in protected]
    sites.drops = [s for s in sites.drops if (*s.where, s.wire) not in protected]
    sites.adds = [s for s in sites.adds if (*s.where, s.field.wire) not in protected]
    return sites


def _intact(doc: Json, tags: Tags) -> bool:
    for where, node, index in tags:
        found = _find(doc, where)
        if isinstance(found, Absent) or _variant(node, found) != index:
            return False
    return True


def _checked(doc: Json, new: Json, tags: Tags) -> Value:
    if same_json(doc, new) or not _intact(new, tags):
        return ABSENT
    return new


def _first[T](rng: Chooser, pool: Sequence[T], build: Callable[[T], Value]) -> Value:
    rest = list(pool)
    for _ in range(_ATTEMPTS):
        if not rest:
            break
        found = build(rest.pop(rng.randrange(len(rest))))
        if not isinstance(found, Absent):
            return found
    return ABSENT


def _fresh_gen(rng: Chooser) -> _Gen:
    return _Gen(rng, _FRESH_DEPTH, extras=False)


def change_scalar(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _ScalarSite) -> Value:
        new = _other(site.node, site.value, rng)
        if isinstance(new, Absent):
            return ABSENT
        return _checked(doc, _put(doc, site.where, new), site.tags)

    return _first(rng, _walk(root, doc).scalars, build)


def drop_optional(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _DropSite) -> Value:
        found = _find(doc, site.where)
        if not is_dict(found):
            return ABSENT
        kept = {k: v for k, v in found.items() if k != site.wire}
        return _checked(doc, _put(doc, site.where, kept), site.tags)

    return _first(rng, _walk(root, doc).drops, build)


def add_missing(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _AddSite) -> Value:
        found = _find(doc, site.where)
        if not is_dict(found):
            return ABSENT
        new = (
            None
            if site.field.nullable and rng.random() < NULL
            else _fresh_gen(rng).value(site.field.node, 0)
        )
        grown = {**found, site.field.wire: new}
        return _checked(doc, _put(doc, site.where, grown), site.tags)

    return _first(rng, _walk(root, doc).adds, build)


def remove_item(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _ListSite) -> Value:
        i = rng.randrange(len(site.items))
        kept = [*site.items[:i], *site.items[i + 1 :]]
        return _checked(doc, _put(doc, site.where, kept), site.tags)

    return _first(rng, [s for s in _walk(root, doc).lists if s.items], build)


def add_item(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _ListSite) -> Value:
        gen = _fresh_gen(rng)
        item = (
            gen.fresh(site.node, site.items, 0)
            if isinstance(site.node.identity, Keyed)
            else gen.element(site.node, 0)
        )
        if isinstance(item, Absent):
            return ABSENT
        i = rng.randrange(len(site.items) + 1)
        grown = [*site.items[:i], item, *site.items[i:]]
        return _checked(doc, _put(doc, site.where, grown), site.tags)

    return _first(rng, _walk(root, doc).lists, build)


def move_item(root: Object, doc: Json, rng: Chooser) -> Value:
    def build(site: _ListSite) -> Value:
        i = rng.randrange(len(site.items))
        j = rng.randrange(len(site.items) - 1)
        moved = [*site.items[:i], *site.items[i + 1 :]]
        moved.insert(j + int(j >= i), site.items[i])
        return _checked(doc, _put(doc, site.where, moved), site.tags)

    return _first(rng, [s for s in _walk(root, doc).lists if len(s.items) > 1], build)


class _KeySite(NamedTuple):
    site: _ListSite
    at: int
    wires: Where
    node: Scalar
    parts: list[Where]


def _key_sites(root: Object, doc: Json, *, alt: bool) -> list[_KeySite]:
    found: list[_KeySite] = []
    for site in _walk(root, doc).lists:
        identity = site.node.identity
        if not isinstance(identity, Keyed) or (alt and not identity.alt):
            continue
        for i, item in enumerate(site.items):
            obj = _item_object(site.node.item, item)
            if obj is None:
                continue
            key = _parts(identity.key, obj)
            chosen = _parts([identity.alt], obj) if alt and identity.alt else key
            found.extend(
                _KeySite(site, i, wires, node, [w for w, _ in key])
                for wires, node in chosen
                if _find(item, wires) is not ABSENT
            )
    return found


def _rekey(root: Object, doc: Json, rng: Chooser, *, alt: bool) -> Value:
    def build(key: _KeySite) -> Value:
        site = key.site
        item = site.items[key.at]
        current = _find(item, key.wires)
        if isinstance(current, Absent) or current is None:
            return ABSENT
        new = _other(key.node, current, rng)
        if isinstance(new, Absent):
            return ABSENT
        siblings = [x for n, x in enumerate(site.items) if n != key.at]
        shapes = [] if alt else key.parts
        for candidate in _shapes(_put(item, key.wires, new), shapes, rng):
            if not _admits(site.node, siblings, candidate):
                continue
            if _item_variant(site.node, item) != _item_variant(site.node, candidate):
                continue
            changed = _put(doc, (*site.where, key.at), candidate)
            return _checked(doc, changed, site.tags)
        return ABSENT

    return _first(rng, _key_sites(root, doc, alt=alt), build)


def _item_variant(node: List, item: Json) -> int | None:
    if not isinstance(node.item, Union):
        return None
    return _variant(node.item, item)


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
                new = gen.union(site.node, 0, _Want(avoid=site.variant))
        except NoVariantError:
            return ABSENT
        if isinstance(new, Absent):
            return ABSENT
        return _checked(doc, _put(doc, site.where, new), site.tags)

    return _first(rng, _walk(root, doc).unions, build)


MUTATIONS: tuple[Mutation, ...] = (
    change_scalar,
    drop_optional,
    add_missing,
    remove_item,
    add_item,
    move_item,
    change_key,
    change_alt,
    switch_union,
)


def _apply(root: Object, doc: Json, rng: Chooser) -> Json:
    for _ in range(_ATTEMPTS):
        changed = rng.choice(MUTATIONS)(root, doc, rng)
        if not isinstance(changed, Absent):
            return changed
    return doc


def edit(root: Object, doc: Json, rng: Chooser) -> Json:
    current = doc
    for _ in range(rng.randrange(1, 6)):
        current = _apply(root, current, rng)
    for _ in range(_ATTEMPTS):
        if not same_json(current, doc):
            break
        current = _apply(root, current, rng)
    if same_json(current, doc):
        if not is_dict(doc):
            raise ValueError("no edit applies to this document")
        n = next(n for n in range(len(doc) + 1) if f"__extra_{n}" not in doc)
        current = {**doc, f"__extra_{n}": _opaque(rng, 3)}
    return cast("Json", copy_json(current))


def edited(root: Object, doc: Json) -> st.SearchStrategy[Json]:
    return st.randoms(use_true_random=False).map(lambda rng: edit(root, doc, rng))
