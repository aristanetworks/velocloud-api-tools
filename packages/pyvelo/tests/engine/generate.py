import uuid
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, replace
from typing import cast

from pyvelo.engine import layers, legacy
from pyvelo.engine.annotations import (
    Check,
    FixedList,
    MostItems,
    OnlyOnGlobalSegment,
    Provides,
    RefersTo,
    Related,
    Unique,
    UsedOnlyWhen,
)
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.normalize import default_of
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import (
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
    fields_reaching,
)

from .chooser import Chooser, chance
from .conform import (
    Where,
    admits,
    attr_paths,
    find_at,
    finite_values,
    fixed_values,
    key_parts,
    put_at,
)
from .document_support import is_qos_rule
from .rows import apply_row

OPTIONAL = 0.3
NULL = 0.1
EXTRAS = 0.1
ROW = 0.25
ATTEMPTS = 20
_WORDS = (
    "",
    "a",
    "b",
    "A",
    "Ab",
    "x y",
    "a/b",
    "a.b",
    "it's",
    'q"t',
    "c\\d",
    "é",
    "中",
    "0",
    "-1",
)
_NAMED = tuple(word for word in _WORDS if word)
_PREFIXES = ("WLAN", "LAG", "SFP", "CELL", "USB", "")
RULE_ID = "ruleLogicalId"
BUILT: tuple[type, ...] = (
    RefersTo,
    Provides,
    FixedList,
    Check,
    Related,
    Unique,
    OnlyOnGlobalSegment,
)


class NoVariantError(LookupError):
    pass


def text(rng: Chooser, *, named: bool = False) -> str:
    number = rng.randrange(0, 100)
    return rng.choice(_NAMED if named else _WORDS) + (str(number) if number else "")


def integer(rng: Chooser) -> int:
    if chance(rng, 0.2):
        return rng.randrange(-(2**31), 2**31)
    return rng.randrange(-5, 100)


def most_items(f: Field) -> int | None:
    found = f.annotation(MostItems)
    return None if found is None else found.count


def capped(most: int | None, value: Json) -> Json:
    if most is None or not is_list(value):
        return value
    return value[:most]


def distinct(values: Iterator[Json]) -> list[Json]:
    kept: list[Json] = []
    for value in values:
        if not holds(kept, value):
            kept.append(value)
    return kept


def holds(items: Sequence[Json], value: Json) -> bool:
    return any(same_json(item, value) for item in items)


def scalar(node: Scalar, rng: Chooser, *, named: bool = False) -> Json:
    if not node.types:
        return None
    tp = rng.choice(node.types)
    fixed = fixed_values(tp)
    if fixed is not None:
        return rng.choice(fixed)
    if tp is int:
        return integer(rng)
    if tp is float:
        return rng.randrange(-100_000, 100_000) / 100
    if tp is uuid.UUID:
        return str(uuid.UUID(int=rng.randrange(2**128)))
    return text(rng, named=named)


def other_scalar(
    node: Scalar, current: Json, rng: Chooser, *, named: bool = False
) -> Value:
    if not node.types:
        return ABSENT
    pool = finite_values(node)
    if pool is not None:
        options = [v for v in pool if not same_json(v, current)]
        return rng.choice(options) if options else ABSENT
    for _ in range(ATTEMPTS):
        found = scalar(node, rng, named=named)
        if not same_json(found, current):
            return found
    return ABSENT


def _json_leaf(rng: Chooser, kind: int) -> Json:
    match kind:
        case 0:
            return None
        case 1:
            return chance(rng, 0.5)
        case 2:
            return integer(rng)
        case 3:
            return rng.randrange(-100_000, 100_000) / 100
        case _:
            return text(rng)


def opaque(rng: Chooser, depth: int) -> Json:
    kind = rng.randrange(7 if depth else 5)
    size = rng.randrange(0, 4)
    if kind == 5:
        return [opaque(rng, depth - 1) for _ in range(size)]
    if kind == 6:
        return {text(rng): opaque(rng, depth - 1) for _ in range(size)}
    return _json_leaf(rng, kind)


def shapes(value: Json, parts: Sequence[Where], rng: Chooser) -> Iterator[Json]:
    yield value
    for wires in parts:
        if isinstance(find_at(value, wires), str):
            for prefix in _PREFIXES:
                yield put_at(value, wires, f"{prefix}{rng.randrange(100)}")


@dataclass(frozen=True, slots=True)
class Want:
    force: tuple[tuple[str, ...], ...] = ()
    shape: Keyed | None = None
    avoid: int | None = None


ANY = Want()


@dataclass(frozen=True, slots=True)
class Gen:
    rng: Chooser
    max_depth: int
    extras: bool
    scope: Scope | None = None

    def value(self, node: Node, depth: int, want: Want = ANY) -> Json:
        found: Json
        match node:
            case Scalar():
                found = scalar(node, self.rng)
            case Opaque():
                found = opaque(self.rng, 3)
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
            or (depth < self.max_depth and chance(self.rng, OPTIONAL))
        )

    def record(
        self, node: Object, depth: int, force: tuple[tuple[str, ...], ...]
    ) -> Json:
        out: dict[str, Json] = {}
        later: list[Field] = []
        for f in node.fields:
            below = tuple(p[1:] for p in force if p and p[0] == f.attr)
            if self.scope is not None and not below and self.deferred(node, f, out):
                later.extend(() if self.left(node, f) else (f,))
                continue
            found = self.field(f, depth, below)
            if not isinstance(found, Absent):
                out[f.wire] = found
        for f in later:
            self.conditional(node, out, f, depth)
        if is_qos_rule(node) and chance(self.rng, ROW):
            out = apply_row(out, self.rng)
        if self.extras and chance(self.rng, EXTRAS):
            for n in range(self.rng.randrange(1, 3)):
                out[f"__extra_{n}"] = opaque(self.rng, 3)
        return out

    def misplaced(self, f: Field) -> bool:
        layer = None if self.scope is None else self.scope.layer
        if layer == "profile" and legacy.is_edge_local(f):
            return True
        return layer is not None and layers.misplaced(f, layer)

    def field(self, f: Field, depth: int, below: tuple[tuple[str, ...], ...]) -> Value:
        if not self.wanted(f, depth, below):
            return ABSENT
        if f.nullable and not below and chance(self.rng, NULL):
            return None
        rest = Want(force=tuple(p for p in below if p))
        found = self.counted(f, self.value(f.node, depth + 1, rest), depth)
        if found == "" and (f.wire == RULE_ID or any(not p for p in below)):
            return text(self.rng, named=True)
        return found

    def deferred(self, node: Object, f: Field, out: dict[str, Json]) -> bool:
        if not self.left(node, f):
            return f.annotation(UsedOnlyWhen) is not None
        if f.required and not self.misplaced(f):
            out[f.wire] = bare(f.node, self.rng)
        return True

    def left(self, node: Object, f: Field) -> bool:
        return self.misplaced(f) or any(
            f.attr == b.attr for b in fields_reaching(node, BUILT)
        )

    def counted(self, f: Field, found: Json, depth: int) -> Json:
        found = capped(most_items(f), found)
        most, node = f.annotation(MostItems), f.node
        if self.scope is None or most is None or not is_list(found):
            return found
        if not isinstance(node, List):
            return found
        held = list(found)
        for _ in range(ATTEMPTS):
            if len(held) >= most.least:
                break
            if isinstance(node.identity, Keyed):
                item = self.fresh(node, held, depth + 1)
            else:
                item = self.element(node, depth + 1)
            if not isinstance(item, Absent) and not (
                isinstance(node.item, Scalar) and holds(held, item)
            ):
                held.append(item)
        return held

    def active(self, node: Object, out: dict[str, Json], used: UsedOnlyWhen) -> bool:
        assert self.scope is not None
        named = node.by_wire_or_key.get(used.field)
        now = out.get(used.field, ABSENT) if named is None else named.held_value(out)
        if isinstance(now, Absent) and named is not None:
            now = default_of(named, self.scope)

        def among(values: tuple[Json, ...]) -> bool:
            held = not isinstance(now, Absent)
            return held and any(same_json(now, v) for v in values)

        return not ((used.values and not among(used.values)) or among(used.unless))

    def conditional(
        self, node: Object, out: dict[str, Json], f: Field, depth: int
    ) -> None:
        used = f.annotation(UsedOnlyWhen)
        assert used is not None
        if not self.active(node, out, used):
            return
        if not used.required:
            if self.wanted(f, depth, ()):
                out[f.wire] = self.counted(f, self.value(f.node, depth + 1), depth)
            return
        for _ in range(ATTEMPTS):
            if isinstance(f.node, Scalar):
                found = scalar(f.node, self.rng, named=True)
            else:
                found = self.counted(f, self.value(f.node, depth + 1), depth)
            if found not in (None, ""):
                out[f.wire] = found
                return

    def element(self, node: List, depth: int) -> Json:
        if node.item_nullable and chance(self.rng, NULL):
            return None
        return self.value(node.item, depth + 1)

    def array(self, node: List, depth: int) -> Json:
        if depth >= self.max_depth:
            return []
        size = self.rng.randrange(0, 5)
        if isinstance(node.item, Scalar):
            return distinct(self.element(node, depth) for _ in range(size))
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
        want = Want(attr_paths(identity), identity, avoid)
        for _ in range(ATTEMPTS):
            item = self.value(node.item, depth + 1, want)
            if admits(node, siblings, item):
                return item
        return ABSENT

    def mapping(self, node: Map, depth: int) -> Json:
        if depth >= self.max_depth:
            return {}
        out: dict[str, Json] = {}
        for key in self.map_keys(node.key, self.rng.randrange(0, 4)):
            if node.value_nullable and chance(self.rng, NULL):
                out[key] = None
            else:
                out[key] = self.value(node.value, depth + 1)
        return out

    def map_keys(self, key: Scalar, size: int) -> list[str]:
        pool = finite_values(key)
        if pool is not None:
            options = [str(v) for v in pool]
            return [
                options.pop(self.rng.randrange(len(options)))
                for _ in range(min(size, len(options)))
            ]
        make = integer if int in key.types else text
        return list(dict.fromkeys(str(make(self.rng)) for _ in range(size)))

    def union(self, node: Union, depth: int, want: Want) -> Json:
        order = [i for i in range(len(node.variants)) if i != want.avoid]
        while order:
            i = order.pop(self.rng.randrange(len(order)))
            found = self.variant(node, i, depth, want)
            if not isinstance(found, Absent):
                return found
        raise NoVariantError(node)

    def variant(self, node: Union, i: int, depth: int, want: Want) -> Value:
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
            value = self.value(variant, depth, Want(want.force + every))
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
            value = {**value, named.wire: scalar(named.node, self.rng)}
        parts = [] if shape is None else [w for w, _ in key_parts(shape.key, variant)]
        yield from shapes(value, parts, self.rng)


def bare(node: Node, rng: Chooser) -> Json:
    match node:
        case Object():
            return {f.wire: bare(f.node, rng) for f in node.fields if f.required}
        case Map():
            return {}
        case List() | Tuple():
            return []
        case Scalar():
            return scalar(node, rng, named=True)
        case Union():
            return bare(node.variants[0], rng)
        case Opaque():
            return None


def generate(
    node: Node, rng: Chooser, *, max_depth: int = 6, extras: bool = False
) -> Json:
    return Gen(rng, max_depth, extras).value(node, 0)
