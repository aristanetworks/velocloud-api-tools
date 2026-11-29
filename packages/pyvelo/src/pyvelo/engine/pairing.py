# pyright: reportImportCycles=false
import re
from collections import Counter
from collections.abc import Callable, Hashable, Iterator, Sequence
from dataclasses import dataclass

from pyvelo.engine.json import Absent, Json, is_dict, is_list, same_json
from pyvelo.engine.normalize import canon, new_item_id_field, normalize
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import (
    Place,
    Scope,
    field_place,
    item_place,
    value_at,
    variant,
)
from pyvelo.engine.schema import ByValue, Identity, Keyed, List, Object, Positional
from pyvelo.engine.text import KeyScalar, KeyValue, key_text, parse_key_text

_POSITION = re.compile(r"#([0-9]+)")


@dataclass(frozen=True, slots=True)
class Matching:
    pairs: tuple[tuple[int, int], ...]
    only_a: tuple[int, ...]
    only_b: tuple[int, ...]
    whole: bool


def _identity(place: Place) -> Identity | None:
    return place.node.identity if isinstance(place.node, List) else None


def _item(place: Place) -> Place:
    return item_place(place, AtStep(0))


def _read(place: Place, item: Json, dotted: str) -> tuple[Place, Json] | None:
    here, value = place, item
    for attr in dotted.split("."):
        chosen = variant(here, value)
        if chosen is None or not isinstance(chosen.node, Object):
            return None
        field = next((f for f in chosen.node.fields if f.attr == attr), None)
        if field is None or not is_dict(value):
            return None
        found = value_at(chosen.node, value, Path((FieldStep(field.wire),)))
        if isinstance(found, Absent):
            return None
        here, value = field_place(chosen, field), found
    return here, value


def _scalar(
    place: Place, value: Json, scope: Scope, *, fold: bool = False
) -> KeyScalar | None:
    if not isinstance(value, str | int | float | bool):
        return None
    found = canon(place, value, scope)
    if not isinstance(found, str | int | float | bool):
        return None
    return found.casefold() if fold and isinstance(found, str) else found


def _part(
    place: Place, item: Json, dotted: str, scope: Scope, *, fold: bool = False
) -> KeyScalar | None:
    found = _read(place, item, dotted)
    return None if found is None else _scalar(*found, scope, fold=fold)


def _key(parts: Sequence[KeyScalar | None]) -> KeyValue | None:
    known = [part for part in parts if part is not None]
    if len(known) < len(parts):
        return None
    return known[0] if len(known) == 1 else tuple(known)


def key_of(place: Place, item: Json, scope: Scope) -> KeyValue | None:
    match _identity(place):
        case Keyed(key=paths, fold_case=fold):
            item_at = _item(place)
            return _key([_part(item_at, item, p, scope, fold=fold) for p in paths])
        case ByValue():
            return _scalar(_item(place), item, scope)
        case _:
            return None


def _alt_path(place: Place, item: Json) -> str | None:
    chosen = variant(place, item)
    if chosen is None or not isinstance(chosen.node, Object):
        return None
    field = new_item_id_field(chosen.node)
    return None if field is None else field.attr


def alt_of(place: Place, item: Json, scope: Scope) -> KeyScalar | None:
    identity = _identity(place)
    if identity is None:
        return None
    item_at = _item(place)
    if isinstance(identity, Keyed) and identity.alt is not None:
        found = _part(item_at, item, identity.alt, scope)
        if found is not None:
            return found
    path = _alt_path(item_at, item)
    return None if path is None else _part(item_at, item, path, scope)


def _probe(place: Place, item: Json, key: KeyValue, scope: Scope) -> KeyValue | None:
    match _identity(place):
        case Keyed(key=paths, fold_case=fold):
            parts = key if isinstance(key, tuple) else (key,)
            if len(parts) != len(paths):
                return None
            item_at = _item(place)
            reads = [_read(item_at, item, p) for p in paths]
            return _key(
                [
                    None if read is None else _scalar(read[0], part, scope, fold=fold)
                    for read, part in zip(reads, parts, strict=True)
                ]
            )
        case ByValue() if not isinstance(key, tuple):
            return _scalar(_item(place), key, scope)
        case _:
            return None


def _scalar_token(value: KeyScalar) -> Hashable:
    if isinstance(value, bool):
        return (0, value)
    if isinstance(value, str):
        return (2, value)
    return (1, value)


def _key_token(value: KeyValue | None) -> Hashable | None:
    if value is None:
        return None
    if isinstance(value, tuple):
        return tuple(_scalar_token(part) for part in value)
    return _scalar_token(value)


def _json_token(value: Json) -> Hashable:
    if value is None:
        return (3,)
    if is_list(value):
        return (4, tuple(_json_token(item) for item in value))
    if is_dict(value):
        return (5, frozenset((k, _json_token(v)) for k, v in value.items()))
    return _scalar_token(value)


def _matches(
    place: Place, items: Sequence[Json], key: KeyValue, scope: Scope
) -> list[int]:
    found: list[int] = []
    for index, item in enumerate(items):
        own = _key_token(key_of(place, item, scope))
        if own is not None and own == _key_token(_probe(place, item, key, scope)):
            found.append(index)
    return found


def index_of(
    place: Place, items: Sequence[Json], key: KeyValue, scope: Scope
) -> int | None:
    found = _matches(place, items, key, scope)
    return found[0] if len(found) == 1 else None


@dataclass(frozen=True, slots=True)
class _Id:
    key: Hashable | None
    alt: Hashable | None


def _id(place: Place, item: Json, scope: Scope) -> _Id:
    return _Id(
        _key_token(key_of(place, item, scope)),
        _key_token(alt_of(place, item, scope)),
    )


def _apart(a: _Id, b: _Id) -> bool:
    if a.alt is not None and b.alt is not None:
        return a.alt != b.alt
    return a.key is not None and b.key is not None and a.key != b.key


def _normal(place: Place, item: Json, scope: Scope) -> Hashable:
    chosen = variant(_item(place), item)
    if chosen is not None and isinstance(chosen.node, Object) and is_dict(item):
        return _json_token(normalize(chosen.node, item, scope))
    return _json_token(canon(_item(place), item, scope))


@dataclass(slots=True)
class _Pairing:
    ids_a: list[_Id]
    ids_b: list[_Id]
    rest_a: list[int]
    rest_b: list[int]
    pairs: list[tuple[int, int]]

    def pair(self, i: int, j: int) -> None:
        self.rest_a.remove(i)
        self.rest_b.remove(j)
        self.pairs.append((i, j))

    def unique(
        self,
        token_a: Callable[[int], Hashable | None],
        token_b: Callable[[int], Hashable | None],
    ) -> None:
        tokens_a = {i: token_a(i) for i in self.rest_a}
        tokens_b = {j: token_b(j) for j in self.rest_b}
        count_a = Counter(t for t in tokens_a.values() if t is not None)
        count_b = Counter(t for t in tokens_b.values() if t is not None)
        by_token = {t: j for j, t in tokens_b.items() if t is not None}
        for i, token in tokens_a.items():
            if token is None or count_a[token] != 1 or count_b[token] != 1:
                continue
            j = by_token[token]
            if not _apart(self.ids_a[i], self.ids_b[j]):
                self.pair(i, j)

    def in_order(self) -> None:
        for i, j in list(zip(self.rest_a, self.rest_b, strict=False)):
            if not _apart(self.ids_a[i], self.ids_b[j]):
                self.pair(i, j)

    def by_value(self) -> None:
        waiting: dict[Hashable, list[int]] = {}
        for j in self.rest_b:
            key = self.ids_b[j].key
            if key is not None:
                waiting.setdefault(key, []).append(j)
        for i in list(self.rest_a):
            key = self.ids_a[i].key
            queue = None if key is None else waiting.get(key)
            if queue:
                self.pair(i, queue.pop(0))

    def told_apart(self) -> bool:
        for i in self.rest_a:
            x = self.ids_a[i]
            if x.key is None and x.alt is None:
                return False
            for j in self.rest_b:
                y = self.ids_b[j]
                shared = x.key is not None and x.key == y.key
                if shared and (x.alt is None or y.alt is None):
                    return False
        return True

    def matching(self, *, whole: bool) -> Matching:
        return Matching(
            tuple(sorted(self.pairs, key=lambda pair: pair[1])),
            tuple(sorted(self.rest_a)),
            tuple(sorted(self.rest_b)),
            whole,
        )


def _whole(xs: Sequence[Json], ys: Sequence[Json]) -> Matching:
    if same_json(list(xs), list(ys)):
        return Matching(tuple((i, i) for i in range(len(xs))), (), (), whole=False)
    return Matching((), tuple(range(len(xs))), tuple(range(len(ys))), whole=True)


def pair_items(
    place: Place, xs: Sequence[Json], ys: Sequence[Json], scope: Scope
) -> Matching:
    identity = _identity(place)
    if not isinstance(identity, Keyed | Positional | ByValue):
        return _whole(xs, ys)
    ids_a = [_id(place, item, scope) for item in xs]
    ids_b = [_id(place, item, scope) for item in ys]
    run = _Pairing(ids_a, ids_b, list(range(len(xs))), list(range(len(ys))), [])
    run.unique(lambda i: ids_a[i].alt, lambda j: ids_b[j].alt)
    run.unique(lambda i: ids_a[i].key, lambda j: ids_b[j].key)
    run.unique(
        lambda i: _normal(place, xs[i], scope), lambda j: _normal(place, ys[j], scope)
    )
    if isinstance(identity, Positional):
        run.in_order()
    elif isinstance(identity, ByValue):
        run.by_value()
    whole = isinstance(identity, Keyed) and not run.told_apart()
    return run.matching(whole=whole)


def _label(place: Place, item: Json, scope: Scope) -> KeyScalar | None:
    identity = _identity(place)
    if not isinstance(identity, Keyed) or identity.label is None:
        return None
    return _part(_item(place), item, identity.label, scope)


def _parsed(selector: str) -> KeyValue | None:
    try:
        parts = parse_key_text(selector)
    except ValueError:
        return None
    return parts[0] if len(parts) == 1 else parts


def _by_position(items: Sequence[Json], selector: str) -> list[int]:
    found = _POSITION.fullmatch(selector)
    if found is None or int(found.group(1)) >= len(items):
        return []
    return [int(found.group(1))]


def _by_scalar(
    place: Place,
    items: Sequence[Json],
    wanted: KeyValue | None,
    read: Callable[[Place, Json, Scope], KeyScalar | None],
    scope: Scope,
) -> list[int]:
    if wanted is None or isinstance(wanted, tuple):
        return []
    token = _scalar_token(wanted)
    return [
        index
        for index, item in enumerate(items)
        if (found := read(place, item, scope)) is not None
        and _scalar_token(found) == token
    ]


def _readings(
    place: Place, items: Sequence[Json], selector: str, scope: Scope
) -> Iterator[list[int]]:
    wanted = _parsed(selector)
    if wanted is not None:
        yield _matches(place, items, wanted, scope)
    yield _by_position(items, selector)
    yield _by_scalar(place, items, wanted, alt_of, scope)
    yield _by_scalar(place, items, wanted, _label, scope)


def select(
    place: Place, items: Sequence[Json], selector: str, scope: Scope
) -> int | None:
    for found in _readings(place, items, selector, scope):
        if len(found) == 1:
            return found[0]
        if found:
            return None
    return None


def selector_of(place: Place, items: Sequence[Json], index: int, scope: Scope) -> str:
    item = items[index]
    for value in (
        key_of(place, item, scope),
        alt_of(place, item, scope),
        _label(place, item, scope),
    ):
        if value is None:
            continue
        text = key_text(value)
        if select(place, items, text, scope) == index:
            return text
    return f"#{index}"


def item_step(
    place: Place, items: Sequence[Json], index: int, scope: Scope
) -> ItemStep | AtStep:
    key = key_of(place, items[index], scope)
    if key is not None and index_of(place, items, key, scope) == index:
        return ItemStep(key)
    return AtStep(index)
