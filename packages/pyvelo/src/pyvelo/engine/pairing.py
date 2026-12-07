import json
import re
from bisect import insort
from collections import Counter
from collections.abc import Callable, Container, Hashable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Literal, final

from pyvelo.engine.annotations import PairedBy
from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict, is_list, same_json
from pyvelo.engine.normalize import (
    canon,
    field_names,
    fixed_record,
    identity_id_field,
    normalize,
)
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    opaque_place,
    root_place,
    tuple_place,
    variant,
)
from pyvelo.engine.schema import (
    ByValue,
    Field,
    Identity,
    Keyed,
    List,
    Map,
    Node,
    Object,
    Opaque,
    Positional,
    Scalar,
    Tuple,
    Union,
)
from pyvelo.engine.text import KeyScalar, KeyValue, key_text, parse_key_text

_POSITION = re.compile(r"#([0-9]+)")
_UNSCOPED = Scope()
_CLOSE_LENGTH = 4
_CLOSE_DISTANCE = 2
_CLOSE_INDEX_LIMIT = 400_000
_CLOSE_SCAN_PER_DELETION = 16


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


def read_attr(place: Place, item: Json, dotted: str) -> tuple[Place, Json] | None:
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
    found = read_attr(place, item, dotted)
    return None if found is None else _scalar(*found, scope, fold=fold)


def _key(
    parts: Sequence[KeyScalar | None],
    paths: Sequence[str],
    optional: Sequence[str],
) -> KeyValue | None:
    free = [path in optional for path in paths] if paths else [False] * len(parts)
    if any(part is None and not ok for part, ok in zip(parts, free, strict=True)):
        return None
    if len(parts) == 1:
        return parts[0]
    return tuple(parts)


def key_of(place: Place, item: Json, scope: Scope) -> KeyValue | None:
    match _identity(place):
        case Keyed(key=paths, fold_case=fold, optional=optional):
            item_at = _item(place)
            return _key(
                [_part(item_at, item, p, scope, fold=fold) for p in paths],
                paths,
                optional,
            )
        case ByValue():
            return _scalar(_item(place), item, scope)
        case _:
            return None


def held_key(place: Place, item: Json) -> KeyValue | None:
    """An item's key as its fields hold it, before the key's canonical form."""
    match _identity(place):
        case Keyed(key=paths, optional=optional):
            item_at = _item(place)
            parts: list[KeyScalar | None] = []
            for path in paths:
                found = read_attr(item_at, item, path)
                value = None if found is None else found[1]
                parts.append(
                    value if isinstance(value, str | int | float | bool) else None
                )
            return _key(parts, paths, optional)
        case _:
            return None


def _alt_path(place: Place, item: Json) -> str | None:
    chosen = variant(place, item)
    if chosen is None or not isinstance(chosen.node, Object):
        return None
    field = identity_id_field(chosen.node)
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


def _as_held(part: KeyScalar | None, held: Json) -> KeyScalar | None:
    if (
        isinstance(part, str)
        and isinstance(held, int | float)
        and not isinstance(held, bool)
        and parsed_key(part) == held
    ):
        return held
    return part


def _probe(place: Place, item: Json, key: KeyValue, scope: Scope) -> KeyValue | None:
    match _identity(place):
        case Keyed(key=paths, fold_case=fold, optional=optional):
            parts = key if isinstance(key, tuple) else (key,)
            if len(parts) != len(paths):
                return None
            item_at = _item(place)
            reads = [read_attr(item_at, item, p) for p in paths]
            return _key(
                [
                    None
                    if read is None
                    else _scalar(read[0], _as_held(part, read[1]), scope, fold=fold)
                    for read, part in zip(reads, parts, strict=True)
                ],
                paths,
                optional,
            )
        case ByValue() if not isinstance(key, tuple):
            return _scalar(_item(place), key, scope)
        case _:
            return None


def _scalar_token(value: KeyScalar | None) -> Hashable:
    if value is None:
        return (3, 0)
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


def _apart(a: _Id, b: _Id, *, keyed: bool) -> bool:
    if a.alt is not None and b.alt is not None:
        return a.alt != b.alt
    if not keyed and (a.alt is not None or b.alt is not None):
        return True
    return a.key is not None and b.key is not None and a.key != b.key


_NORMALS: dict[
    tuple[int, int, tuple[str | None, ...], Scope, str],
    tuple[Node, Field | None, Hashable],
] = {}
_NORMALS_TEXT = [0]
_NORMALS_HELD = 24_000_000
_NORMALS_ENTRY = 800


def _normal(place: Place, item: Json, scope: Scope) -> Hashable:
    at = _item(place)
    text = json.dumps(item, sort_keys=True)
    key = (id(at.node), id(at.field), field_names(at.path), scope, text)
    found = _NORMALS.get(key)
    if found is not None:
        return found[2]
    chosen = variant(at, item)
    if chosen is not None and isinstance(chosen.node, Object) and is_dict(item):
        token = _json_token(normalize(chosen.node, item, scope))
    else:
        token = _json_token(canon(at, item, scope))
    charge = len(text) + _NORMALS_ENTRY
    if _NORMALS_TEXT[0] + charge > _NORMALS_HELD:
        _NORMALS.clear()
        _NORMALS_TEXT[0] = 0
    _NORMALS[key] = (at.node, at.field, token)
    _NORMALS_TEXT[0] += charge
    return token


@dataclass(slots=True)
class _Pairing:
    ids_a: list[_Id]
    ids_b: list[_Id]
    keyed: bool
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
            if not _apart(self.ids_a[i], self.ids_b[j], keyed=self.keyed):
                self.pair(i, j)

    def alike(
        self,
        token_a: Callable[[int], Hashable],
        token_b: Callable[[int], Hashable],
    ) -> None:
        waiting: dict[tuple[_Id, Hashable], list[int]] = {}
        for j in self.rest_b:
            waiting.setdefault((self.ids_b[j], token_b(j)), []).append(j)
        for i in list(self.rest_a):
            queue = waiting.get((self.ids_a[i], token_a(i)))
            if queue:
                self.pair(i, queue.pop(0))

    def in_order(self, open_b: Sequence[int] | None = None) -> None:
        bare_a = [i for i in self.rest_a if self._bare(self.ids_a[i])]
        bare_b = [
            j
            for j in (self.rest_b if open_b is None else open_b)
            if self._bare(self.ids_b[j])
        ]
        for i, j in zip(bare_a, bare_b, strict=False):
            self.pair(i, j)

    def _bare(self, identity: _Id) -> bool:
        return identity.alt is None and (not self.keyed or identity.key is None)

    def by_document_alt(self) -> set[int]:
        by_alt: dict[Hashable, list[int]] = {}
        for i in self.rest_a:
            if (alt := self.ids_a[i].alt) is not None:
                by_alt.setdefault(alt, []).append(i)
        unknown: set[int] = set()
        for j in list(self.rest_b):
            alt = self.ids_b[j].alt
            if alt is None:
                continue
            if queue := by_alt.get(alt):
                self.pair(queue.pop(0), j)
            else:
                unknown.add(j)
        return unknown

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

    def told_apart(
        self, normal_a: dict[int, Hashable], normal_b: dict[int, Hashable]
    ) -> bool:
        for i in self.rest_a:
            x = self.ids_a[i]
            if x.key is None and x.alt is None:
                return False
            for j in self.rest_b:
                y = self.ids_b[j]
                shared = x.key is not None and x.key == y.key
                if shared and (x.alt is None or y.alt is None):
                    return False
                if normal_a[i] == normal_b[j] and not _apart(x, y, keyed=True):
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
    keyed = isinstance(identity, Keyed)
    run = _Pairing(ids_a, ids_b, keyed, list(range(len(xs))), list(range(len(ys))), [])
    run.unique(lambda i: ids_a[i].alt, lambda j: ids_b[j].alt)
    run.unique(lambda i: ids_a[i].key, lambda j: ids_b[j].key)
    normal_a: dict[int, Hashable] = {}
    normal_b: dict[int, Hashable] = {}
    if run.rest_a and run.rest_b:
        normal_a = {i: _normal(place, xs[i], scope) for i in run.rest_a}
        normal_b = {j: _normal(place, ys[j], scope) for j in run.rest_b}
        run.unique(normal_a.__getitem__, normal_b.__getitem__)
        run.alike(normal_a.__getitem__, normal_b.__getitem__)
    if isinstance(identity, Positional) or (keyed and identity.positional_fallback):
        run.in_order()
    elif isinstance(identity, ByValue):
        run.by_value()
    whole = keyed and not run.told_apart(normal_a, normal_b)
    return run.matching(whole=whole)


def pair_document(
    place: Place, stored: Sequence[Json], given: Sequence[Json], scope: Scope
) -> Matching:
    identity = _identity(place)
    if not isinstance(identity, Keyed | Positional | ByValue):
        return Matching(
            (), tuple(range(len(stored))), tuple(range(len(given))), whole=True
        )
    ids_a = [_id(place, item, scope) for item in stored]
    ids_b = [_id(place, item, scope) for item in given]
    run = _Pairing(
        ids_a,
        ids_b,
        isinstance(identity, Keyed),
        list(range(len(stored))),
        list(range(len(given))),
        [],
    )
    unknown = run.by_document_alt()
    open_b = [j for j in run.rest_b if j not in unknown]
    if isinstance(identity, Keyed):
        _pair_by(run, open_b, lambda i: ids_a[i].key, lambda j: ids_b[j].key)
        _pair_named(run, _NamedBy(place, stored, scope), given, open_b)
        if identity.positional_fallback:
            run.in_order([j for j in run.rest_b if j not in unknown])
    elif isinstance(identity, Positional):
        for i, j in zip(list(run.rest_a), open_b, strict=False):
            run.pair(i, j)
    else:
        _pair_by(
            run,
            open_b,
            lambda i: _normal(place, stored[i], scope),
            lambda j: _normal(place, given[j], scope),
        )
    return run.matching(whole=False)


@final
class _NamedBy:
    """The stored items of a ``PairedBy`` list an item names by its stated fields."""

    def __init__(self, place: Place, stored: Sequence[Json], scope: Scope) -> None:
        identity = _identity(place)
        declared = None if place.field is None else place.field.annotation(PairedBy)
        self.place = place
        self.scope = scope
        self.paths: tuple[str, ...] = () if declared is None else declared.paths
        self.renamed = None if declared is None else declared.renamed
        self.keys: tuple[str, ...] = (
            identity.key if isinstance(identity, Keyed) and self.paths else ()
        )
        self.stored = [
            self.stated(item, (*self.paths, *self.keys))
            for item in stored
            if self.paths
        ]

    def stated(self, item: Json, paths: Sequence[str]) -> dict[str, Hashable]:
        at = _item(self.place)
        found: dict[str, Hashable] = {}
        for path in paths:
            read = read_attr(at, item, path)
            if read is not None:
                found[path] = _json_token(canon(*read, self.scope))
        return found

    def named(self, item: Json) -> dict[str, Hashable]:
        wanted = self.stated(item, self.paths)
        return wanted | self.stated(item, self.keys) if wanted else {}

    def holding(self, item: Json) -> tuple[int, ...]:
        wanted = self.named(item)
        return self.matching(wanted) if wanted else ()

    def renaming(self, item: Json, taken: Container[int]) -> tuple[int, ...]:
        """The untaken stored items an item naming none would rename."""
        wanted = self.named(item)
        label = self.renamed
        if label is None or label not in wanted or self.matching(wanted):
            return ()
        rest = {path: token for path, token in wanted.items() if path != label}
        if not (set(self.paths) - {label}) & rest.keys():
            return ()
        if self.matching({label: wanted[label]}):
            return ()
        return tuple(i for i in self.matching(rest) if i not in taken)

    def matching(self, wanted: dict[str, Hashable]) -> tuple[int, ...]:
        return tuple(
            i
            for i, held in enumerate(self.stored)
            if all(held.get(path) == token for path, token in wanted.items())
        )


def _pair_named(
    run: _Pairing, named: _NamedBy, given: Sequence[Json], open_b: Sequence[int]
) -> None:
    if not named.paths:
        return
    waiting = [j for j in open_b if j in run.rest_b and run.ids_b[j].key is None]
    for j in waiting:
        found = [i for i in named.holding(given[j]) if i in run.rest_a]
        if len(found) == 1:
            run.pair(found[0], j)
    taken = set(range(len(named.stored))) - set(run.rest_a)
    claims = {
        j: found
        for j in waiting
        if j in run.rest_b and len(found := named.renaming(given[j], taken)) == 1
    }
    claimed = Counter(found[0] for found in claims.values())
    for j, found in claims.items():
        if claimed[found[0]] == 1:
            run.pair(found[0], j)


def named_by(
    place: Place, stored: Sequence[Json], item: Json, scope: Scope
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """The stored items an item without its key names, then those it would rename."""
    if key_of(place, item, scope) is not None:
        return (), ()
    named = _NamedBy(place, stored, scope)
    return named.holding(item), named.renaming(item, ())


def pairs_alone(place: Place, before: Json, after: Json, scope: Scope) -> bool:
    """Whether *before* and *after* pair, each the one item of its list."""
    matching = pair_items(place, [before], [after], scope)
    if matching.whole:
        matching = pair_document(place, [before], [after], scope)
    return bool(matching.pairs)


def _pair_by(
    run: _Pairing,
    open_b: Sequence[int],
    token_a: Callable[[int], Hashable | None],
    token_b: Callable[[int], Hashable | None],
) -> None:
    waiting: dict[Hashable, list[int]] = {}
    for i in run.rest_a:
        if (token := token_a(i)) is not None:
            waiting.setdefault(token, []).append(i)
    for j in open_b:
        token = token_b(j)
        if token is not None and (queue := waiting.get(token)):
            run.pair(queue.pop(0), j)


def _distance(a: str, b: str) -> int:
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        previous, row[0] = row[0], i
        for j, y in enumerate(b, 1):
            previous, row[j] = (
                row[j],
                min(row[j] + 1, row[j - 1] + 1, previous + (x != y)),
            )
    return row[-1]


def _fold(name: str) -> str:
    return "".join(char for char in name.casefold() if char.isalnum())


def close_names(name: str, names: Iterable[str]) -> tuple[str, ...]:
    wanted = _fold(name)
    return tuple(
        sorted(
            {
                other
                for other in names
                if other != name
                and (
                    (folded := _fold(other)) == wanted
                    or (
                        len(wanted) >= _CLOSE_LENGTH
                        and _distance(wanted, folded) <= _CLOSE_DISTANCE
                    )
                )
            }
        )
    )


def _deletions(text: str, depth: int) -> set[str]:
    found = {text}
    edge = {text}
    for _ in range(depth):
        edge = {word[:i] + word[i + 1 :] for word in edge for i in range(len(word))}
        found |= edge
    return found


def _deletion_count(length: int) -> int:
    return 1 + length + length * (length - 1) // 2


def _segments(length: int) -> Iterator[tuple[int, int]]:
    parts = _CLOSE_DISTANCE + 1
    start = 0
    for index in range(parts):
        size = length // parts + (index >= parts - length % parts)
        yield start, size
        start += size


@final
class CloseNames:
    """A list's names prepared once, answering as `close_names` does."""

    __slots__ = ("_by_fold", "_cost", "_near", "_parts", "_scanned", "_short")

    def __init__(self, names: Iterable[str]) -> None:
        self._by_fold: dict[str, set[str]] = {}
        for name in names:
            self._by_fold.setdefault(_fold(name), set()).add(name)
        self._short: dict[int, list[str]] = {}
        self._parts: dict[tuple[int, int, str], list[str]] = {}
        for folded in self._by_fold:
            size = len(folded)
            if size <= _CLOSE_DISTANCE:
                self._short.setdefault(size, []).append(folded)
                continue
            for index, (start, part) in enumerate(_segments(size)):
                key = (size, index, folded[start : start + part])
                self._parts.setdefault(key, []).append(folded)
        self._cost: int = sum(_deletion_count(len(f)) for f in self._by_fold)
        self._near: dict[str, list[str]] | None = None
        self._scanned: int = 0

    def _indexed(self) -> dict[str, list[str]] | None:
        if (
            self._near is None
            and self._cost <= _CLOSE_INDEX_LIMIT
            and self._scanned >= _CLOSE_SCAN_PER_DELETION * self._cost
        ):
            self._near = {}
            for folded in self._by_fold:
                for part in _deletions(folded, _CLOSE_DISTANCE):
                    self._near.setdefault(part, []).append(folded)
        return self._near

    def _by_parts(self, wanted: str) -> set[str]:
        found: set[str] = set()
        width = len(wanted)
        for size in range(width - _CLOSE_DISTANCE, width + _CLOSE_DISTANCE + 1):
            if size <= _CLOSE_DISTANCE:
                found.update(self._short.get(size, ()))
                continue
            for index, (start, part) in enumerate(_segments(size)):
                low = max(0, start - _CLOSE_DISTANCE)
                high = min(width - part, start + _CLOSE_DISTANCE)
                for at in range(low, high + 1):
                    key = (size, index, wanted[at : at + part])
                    found.update(self._parts.get(key, ()))
        return found

    def _candidates(self, wanted: str) -> set[str]:
        near = self._indexed()
        if near is not None:
            return {
                f
                for part in _deletions(wanted, _CLOSE_DISTANCE)
                for f in near.get(part, ())
            }
        found = self._by_parts(wanted)
        self._scanned += sum(len(wanted) * len(f) for f in found) + len(found)
        return found

    def near(self, name: str) -> tuple[str, ...]:
        wanted = _fold(name)
        folds = {wanted} & self._by_fold.keys()
        if len(wanted) >= _CLOSE_LENGTH:
            folds |= {
                f
                for f in self._candidates(wanted)
                if _distance(wanted, f) <= _CLOSE_DISTANCE
            }
        return tuple(
            sorted(
                {other for f in folds for other in self._by_fold[f] if other != name}
            )
        )


def _label(place: Place, item: Json, scope: Scope) -> KeyScalar | None:
    identity = _identity(place)
    if not isinstance(identity, Keyed) or identity.label is None:
        return None
    return _part(_item(place), item, identity.label, scope)


def parsed_key(selector: str) -> KeyValue | None:
    try:
        parts = parse_key_text(selector)
    except ValueError:
        return None
    return parts[0] if len(parts) == 1 else parts


def position_of(selector: str) -> int | None:
    found = _POSITION.fullmatch(selector)
    return None if found is None else int(found.group(1))


def _by_position(items: Sequence[Json], selector: str) -> list[int]:
    index = position_of(selector)
    if index is None or index >= len(items):
        return []
    return [index]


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


def _variants(node: Node) -> tuple[Node, ...]:
    return node.variants if isinstance(node, Union) else (node,)


def _takes_text(node: Node) -> bool:
    return any(
        isinstance(v, Opaque) or (isinstance(v, Scalar) and str in v.types)
        for v in _variants(node)
    )


def typed_text(text: str, node: Node) -> KeyScalar:
    if _takes_text(node):
        return text
    parsed = parsed_key(text)
    return text if parsed is None or isinstance(parsed, tuple) else parsed


def _held_part(part: KeyScalar | None, node: Node) -> KeyScalar | None:
    if part is None:
        return None
    if isinstance(part, str):
        return typed_text(part, node)
    held = any(type(part) in v.types for v in _variants(node) if isinstance(v, Scalar))
    return key_text(part) if not held and _takes_text(node) else part


def written_key(place: Place, selector: str) -> KeyValue | None:
    places = _key_places(place)
    if places is None:
        return None
    nodes = [at.node for at in places]
    parsed = parsed_key(selector)
    parts = parsed if isinstance(parsed, tuple) else (parsed,)
    if parsed is not None and len(parts) == len(nodes):
        if not isinstance(parsed, tuple):
            return parsed if isinstance(parsed, str) else typed_text(selector, nodes[0])
        return tuple(_held_part(p, n) for p, n in zip(parsed, nodes, strict=True))
    texts = selector.split(",") if len(nodes) > 1 else [selector]
    if len(texts) != len(nodes):
        return None
    written = tuple(typed_text(t, n) for t, n in zip(texts, nodes, strict=True))
    return written[0] if len(written) == 1 else written


type MatchedBy = Literal[
    "key", "position", "alt", "label", "was", "stated_id", "name_and_id"
]


@dataclass(frozen=True, slots=True)
class Selection:
    positions: tuple[int, ...]
    by: MatchedBy | None = None
    by_id: tuple[int, ...] = ()
    by_label: tuple[int, ...] = ()


type _Read = Callable[[Place, Json, Scope], KeyScalar | None]


@dataclass(frozen=True, slots=True)
class _Held:
    keyed: Callable[[KeyValue], Sequence[int]]
    scalars: Callable[[KeyValue | None, _Read], Sequence[int]]


def _readings(
    place: Place,
    items: Sequence[Json],
    selector: str,
    scope: Scope,
    held: _Held | None = None,
) -> Iterator[tuple[MatchedBy, Sequence[int]]]:
    held = held or _Held(
        lambda key: _matches(place, items, key, scope),
        lambda wanted, read: _by_scalar(place, items, wanted, read, scope),
    )
    holders, by = held.keyed, held.scalars
    wanted = parsed_key(selector)
    scalar = selector if wanted is None else wanted
    if wanted is not None:
        yield "key", holders(wanted)
    written = (
        None if position_of(selector) is not None else written_key(place, selector)
    )
    if written is not None and _key_token(written) != _key_token(wanted):
        yield "key", holders(written)
    yield "position", _by_position(items, selector)
    yield "alt", by(scalar, alt_of)
    yield "label", by(scalar, _label)
    if scalar != selector:
        yield "label", by(selector, _label)


def lasting(place: Place) -> bool:
    identity = _identity(place)
    return isinstance(identity, Keyed) and identity.lasting


_UUID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE
)


def in_id_form(place: Place, text: str) -> bool:
    """Whether the text has the declared form of the list's alt IDs."""
    identity = _identity(place)
    if not isinstance(identity, Keyed) or identity.alt_form != "uuid":
        return False
    return _UUID.fullmatch(text) is not None


def by_lasting_id(
    place: Place, items: Sequence[Json], body: Json, scope: Scope
) -> tuple[int, ...] | None:
    """The items with the lasting ID a wire body states, or None if it states none."""
    if not lasting(place) or not is_dict(body):
        return None
    wanted = alt_of(place, body, scope)
    if wanted is None:
        return None
    return tuple(_by_scalar(place, items, wanted, alt_of, scope))


def _labelled(place: Place) -> bool:
    identity = _identity(place)
    return isinstance(identity, Keyed) and identity.label is not None


def by_former_name(
    place: Place, items: Sequence[Json], was: Sequence[str], scope: Scope
) -> tuple[tuple[str, int], ...]:
    """Each former name with an item it names by key, or by label in a labelled list."""
    names: set[MatchedBy] = {"key", "label"} if _labelled(place) else {"key"}
    found: list[tuple[str, int]] = []
    for text in was:
        hit = next(
            (f for by, f in _readings(place, items, text, scope) if by in names and f),
            [],
        )
        found.extend((text, index) for index in hit)
    return tuple(found)


def selection(
    place: Place,
    items: Sequence[Json],
    selector: str,
    scope: Scope,
    held: _Held | None = None,
) -> Selection:
    readings = _readings(place, items, selector, scope, held)
    for by, found in readings:
        if not found:
            continue
        by_id: tuple[int, ...] = ()
        if by == "key" and _has_alt(place):
            by_id = tuple(next((f for b, f in readings if b == "alt"), ()))
            other = tuple(i for i in by_id if i not in found)
            if other:
                return Selection((*found, *other), "name_and_id", other)
        if by == "key" and _labelled(place):
            named = (i for b, f in readings if b == "label" for i in f)
            labelled = tuple(dict.fromkeys(i for i in named if i not in found))
            return Selection(tuple(found), by, by_id, labelled)
        return Selection(tuple(found), by, by_id)
    return Selection(())


def _has_alt(place: Place) -> bool:
    identity = _identity(place)
    return isinstance(identity, Keyed) and identity.alt is not None


def select_all(
    place: Place, items: Sequence[Json], selector: str, scope: Scope
) -> tuple[int, ...]:
    return selection(place, items, selector, scope).positions


def select(
    place: Place, items: Sequence[Json], selector: str, scope: Scope
) -> int | None:
    found = select_all(place, items, selector, scope)
    return found[0] if len(found) == 1 else None


def holding(
    place: Place,
    items: Sequence[Json],
    key: KeyValue,
    scope: Scope,
    *,
    by_alt: bool = True,
) -> tuple[int, ...]:
    found = _matches(place, items, key, scope)
    if found or not by_alt:
        return tuple(found)
    return tuple(_by_scalar(place, items, key, alt_of, scope))


def selector_of(place: Place, items: Sequence[Json], index: int, scope: Scope) -> str:
    return _selector(
        place, items, index, scope, lambda text: selection(place, items, text, scope)
    )


def _selector(
    place: Place,
    items: Sequence[Json],
    index: int,
    scope: Scope,
    pick: Callable[[str], Selection],
) -> str:
    item = items[index]
    for value in (
        key_of(place, item, scope),
        alt_of(place, item, scope),
        _label(place, item, scope),
    ):
        if value is None:
            continue
        text = key_text(value)
        if pick(text).positions == (index,):
            return text
    return f"#{index}"


def item_step(
    place: Place, items: Sequence[Json], index: int, scope: Scope
) -> ItemStep | AtStep:
    key = key_of(place, items[index], scope)
    if key is not None and index_of(place, items, key, scope) == index:
        return ItemStep(key)
    return AtStep(index)


def _chain(start: Place, dotted: str) -> tuple[Field, ...] | None:
    here = start
    chain: list[Field] = []
    for attr in dotted.split("."):
        if not isinstance(here.node, Object):
            return None
        field = next((f for f in here.node.fields if f.attr == attr), None)
        if field is None:
            return None
        chain.append(field)
        here = field_place(here, field)
    return tuple(chain)


def label_fields(place: Place) -> tuple[Field, ...] | None:
    identity = _identity(place)
    if not isinstance(identity, Keyed) or identity.label is None:
        return None
    return _chain(_item(place), identity.label)


def key_fields(place: Place) -> tuple[tuple[Field, ...], ...] | None:
    identity = _identity(place)
    if not isinstance(identity, Keyed):
        return None
    chains: list[tuple[Field, ...]] = []
    for dotted in identity.key:
        chain = _chain(_item(place), dotted)
        if chain is None:
            return None
        chains.append(chain)
    return tuple(chains)


def selects_record(place: Place) -> bool:
    """Whether a list's items only select a record, by keys fixed once stored."""
    chains = key_fields(place)
    return bool(chains) and all(
        fixed_record(chain[-1], selector_only=True) is not None for chain in chains
    )


def selector_fields(place: Place) -> tuple[tuple[Field, ...], ...]:
    """The fields an item's selector states: its key, and its ID where it selects."""
    chains = list(key_fields(place) or ())
    identity = _identity(place)
    if (
        chains
        and isinstance(identity, Keyed)
        and identity.alt
        and selects_record(place)
    ):
        alt = _chain(_item(place), identity.alt)
        chains.extend([] if alt is None else [alt])
    return tuple(chains)


def alt_fields(place: Place, item: Json) -> tuple[tuple[Field, ...], ...]:
    """The fields that hold an item's stored IDs: its alt key and its new-item ID."""
    identity = _identity(place)
    start = variant(_item(place), item)
    if start is None:
        return ()
    paths = [identity.alt] if isinstance(identity, Keyed) and identity.alt else []
    own = _alt_path(_item(place), item)
    paths.extend([] if own is None else [own])
    found = (_chain(start, dotted) for dotted in dict.fromkeys(paths))
    return tuple(chain for chain in found if chain is not None)


def _key_places(place: Place) -> tuple[Place, ...] | None:
    if isinstance(_identity(place), ByValue):
        return (_item(place),)
    chains = key_fields(place)
    if chains is None:
        return None
    found: list[Place] = []
    for chain in chains:
        here = _item(place)
        for field in chain:
            here = field_place(here, field)
        found.append(here)
    return tuple(found)


def _holds_number(place: Place, item: Json) -> bool:
    identity = _identity(place)
    if not isinstance(identity, Keyed):
        return False
    item_at = _item(place)
    for dotted in identity.key:
        read = read_attr(item_at, item, dotted)
        if read is None:
            continue
        held = read[1]
        if isinstance(held, int | float) and not isinstance(held, bool):
            return True
    return False


def _numeric_text(key: KeyValue) -> bool:
    parts = key if isinstance(key, tuple) else (key,)
    return any(
        isinstance(part, str) and isinstance(parsed_key(part), int | float)
        for part in parts
    )


def _positions(held: Sequence[Hashable | None]) -> dict[Hashable, list[int]]:
    found: dict[Hashable, list[int]] = {}
    for index, token in enumerate(held):
        if token is not None:
            found.setdefault(token, []).append(index)
    return found


@final
class _ScalarIndex:
    __slots__ = ("_at", "_held")

    def __init__(self, held: list[Hashable | None]) -> None:
        self._held: list[Hashable | None] = held
        self._at: dict[Hashable, list[int]] = _positions(held)

    def get(self, token: Hashable) -> tuple[int, ...]:
        return tuple(self._at.get(token, ()))

    def set(self, index: int, token: Hashable | None) -> None:
        old = self._held[index]
        if old is not None:
            self._at[old].remove(index)
        self._held[index] = token
        if token is not None:
            insort(self._at.setdefault(token, []), index)

    def insert(self, index: int, token: Hashable | None) -> None:
        end = index == len(self._held)
        self._held.insert(index, None)
        if end:
            self.set(index, token)
            return
        self._held[index] = token
        self._at = _positions(self._held)

    def pop(self, index: int) -> None:
        del self._held[index]
        self._at = _positions(self._held)

    def move(self, source: int, target: int) -> None:
        self._held.insert(target, self._held.pop(source))
        self._at = _positions(self._held)


type _Group = tuple[tuple[Place | None, ...], dict[Hashable, list[int]]]


@final
class ListKeys:
    __slots__ = (
        "_at",
        "_counts",
        "_fold",
        "_groups",
        "_keys",
        "_numbers",
        "_numeric",
        "_optional",
        "_paths",
        "_place",
        "_places",
        "_scalars",
        "_scope",
        "_tokens",
    )

    def __init__(self, place: Place, items: Sequence[Json], scope: Scope) -> None:
        self._place: Place = place
        self._scope: Scope = scope
        self._places: tuple[Place, ...] | None = _key_places(place)
        identity = _identity(place)
        self._fold: bool = isinstance(identity, Keyed) and identity.fold_case
        keyed = identity if isinstance(identity, Keyed) else None
        self._paths: tuple[str, ...] = () if keyed is None else keyed.key
        self._optional: tuple[str, ...] = () if keyed is None else keyed.optional
        self._keys: list[KeyValue | None] = [key_of(place, i, scope) for i in items]
        self._tokens: list[Hashable | None] = [_key_token(k) for k in self._keys]
        self._numeric: list[bool] = [_holds_number(place, i) for i in items]
        self._numbers: int = sum(self._numeric)
        self._counts: Counter[Hashable] = Counter(
            t for t in self._tokens if t is not None
        )
        self._at: dict[Hashable, list[int]] | None = {}
        for index, token in enumerate(self._tokens):
            if token is not None:
                self._at.setdefault(token, []).append(index)
        self._scalars: dict[_Read, _ScalarIndex] = {}
        self._groups: dict[tuple[int, ...], _Group] | None = None

    def _probe(self, places: tuple[Place, ...], key: KeyValue) -> Hashable | None:
        parts = key if isinstance(key, tuple) else (key,)
        if len(parts) != len(places):
            return None
        return _key_token(
            _key(
                [
                    _scalar(at, part, self._scope, fold=self._fold)
                    for at, part in zip(places, parts, strict=True)
                ],
                self._paths,
                self._optional,
            )
        )

    def _token(self, key: KeyValue) -> Hashable | None:
        return None if self._places is None else self._probe(self._places, key)

    def _scanned(self, key: KeyValue) -> bool:
        return self._numbers > 0 and _numeric_text(key)

    def _grouped(self, items: Sequence[Json]) -> dict[tuple[int, ...], _Group]:
        if self._groups is None:
            self._groups = {}
            item_at = _item(self._place)
            for index, item in enumerate(items):
                token = self._tokens[index]
                if token is None:
                    continue
                reads = [read_attr(item_at, item, p) for p in self._paths]
                at = tuple(None if r is None else r[0] for r in reads)
                kind = tuple(0 if p is None else id(p.field) for p in at)
                group = self._groups.setdefault(kind, (at, {}))
                group[1].setdefault(token, []).append(index)
        return self._groups

    def _matching(self, items: Sequence[Json], key: KeyValue) -> tuple[int, ...]:
        if self._scanned(key):
            return tuple(_matches(self._place, items, key, self._scope))
        if self._places is not None:
            return self._holding_by_token(key)
        parts = key if isinstance(key, tuple) else (key,)
        if len(parts) != len(self._paths):
            return ()
        found: list[int] = []
        for at, positions in self._grouped(items).values():
            probed = _key_token(
                _key(
                    [
                        None
                        if place is None
                        else _scalar(place, part, self._scope, fold=self._fold)
                        for place, part in zip(at, parts, strict=True)
                    ],
                    self._paths,
                    self._optional,
                )
            )
            found.extend(positions.get(probed, ()))
        return tuple(sorted(found))

    def _holding_by_token(self, key: KeyValue) -> tuple[int, ...]:
        token = self._token(key)
        if token is None:
            return ()
        if self._at is not None:
            return tuple(self._at.get(token, ()))
        return tuple(i for i, held in enumerate(self._tokens) if held == token)

    def find(self, items: Sequence[Json], key: KeyValue) -> int | None:
        if self._places is None or self._scanned(key):
            found = self._matching(items, key)
            return found[0] if len(found) == 1 else None
        token = self._token(key)
        if token is None or self._counts[token] != 1:
            return None
        if self._at is not None:
            return self._at[token][0]
        return self._tokens.index(token)

    def holding(
        self, items: Sequence[Json], key: KeyValue, *, by_alt: bool = False
    ) -> tuple[int, ...]:
        """The items that hold a key, as a scan of the list finds them."""
        found = self._holding(items, key)
        if found or not by_alt:
            return found
        return tuple(self._held_scalars(items, key, alt_of))

    def _holding(self, items: Sequence[Json], key: KeyValue) -> tuple[int, ...]:
        return self._matching(items, key)

    def _held_scalars(
        self, items: Sequence[Json], wanted: KeyValue | None, read: _Read
    ) -> Sequence[int]:
        if wanted is None or isinstance(wanted, tuple):
            return []
        found = self._scalars.get(read)
        if found is None:
            found = self._scalars[read] = _ScalarIndex(
                [self._scalar(read, item) for item in items]
            )
        return found.get(_scalar_token(wanted))

    def _scalar(self, read: _Read, item: Json) -> Hashable | None:
        held = read(self._place, item, self._scope)
        return None if held is None else _scalar_token(held)

    def selection(self, items: Sequence[Json], selector: str) -> Selection:
        """The items a selector names, as a scan of the list finds them."""
        return selection(
            self._place,
            items,
            selector,
            self._scope,
            _Held(
                lambda key: self.holding(items, key),
                lambda wanted, read: self._held_scalars(items, wanted, read),
            ),
        )

    def selector(self, items: Sequence[Json], index: int) -> str:
        """The selector that names an item, as a scan of the list finds it."""
        return _selector(
            self._place,
            items,
            index,
            self._scope,
            lambda text: self.selection(items, text),
        )

    def step(self, items: Sequence[Json], index: int) -> ItemStep | AtStep:
        key = self._keys[index]
        if key is None:
            return AtStep(index)
        if self._places is None or self._scanned(key):
            return (
                ItemStep(key)
                if self._matching(items, key) == (index,)
                else AtStep(index)
            )
        token = self._token(key)
        if (
            token is not None
            and token == self._tokens[index]
            and self._counts[token] == 1
        ):
            return ItemStep(key)
        return AtStep(index)

    def _forget(self, index: int) -> None:
        self._numbers -= self._numeric[index]
        token = self._tokens[index]
        if token is not None:
            self._counts[token] -= 1
            if self._at is not None:
                self._at[token].remove(index)

    def refresh(self, items: Sequence[Json], index: int) -> None:
        for read, found in self._scalars.items():
            found.set(index, self._scalar(read, items[index]))
        self._rekey(items, index)

    def _rekey(self, items: Sequence[Json], index: int) -> None:
        self._groups = None
        self._forget(index)
        self._keys[index] = key_of(self._place, items[index], self._scope)
        token = self._tokens[index] = _key_token(self._keys[index])
        self._numeric[index] = _holds_number(self._place, items[index])
        self._numbers += self._numeric[index]
        if token is not None:
            self._counts[token] += 1
            if self._at is not None:
                insort(self._at.setdefault(token, []), index)

    def insert(self, items: Sequence[Json], index: int) -> None:
        """Take in a new item; one added at the end keeps every index."""
        if index != len(self._keys):
            self._at = None
        self._keys.insert(index, None)
        self._tokens.insert(index, None)
        self._numeric.insert(index, False)
        self._rekey(items, index)
        for read, found in self._scalars.items():
            found.insert(index, self._scalar(read, items[index]))

    def pop(self, index: int) -> None:
        self._forget(index)
        self._at = None
        self._groups = None
        for found in self._scalars.values():
            found.pop(index)
        del self._keys[index]
        del self._tokens[index]
        del self._numeric[index]

    def move(self, source: int, target: int) -> None:
        self._at = None
        self._groups = None
        for found in self._scalars.values():
            found.move(source, target)
        self._keys.insert(target, self._keys.pop(source))
        self._tokens.insert(target, self._tokens.pop(source))
        self._numeric.insert(target, self._numeric.pop(source))


type _Below = tuple[Place, Value] | None


def _below_object(
    place: Place, obj: Object, value: dict[str, Json], wire: str
) -> _Below:
    field = obj.by_wire_or_key.get(wire)
    if field is None:
        return _below_opaque(place, value, FieldStep(wire))
    return field_place(place, field), field.held_value(value)


def _below_opaque(
    place: Place, value: Json, step: FieldStep | AtStep | EntryStep
) -> _Below:
    below = opaque_place(place, step)
    match step, value:
        case FieldStep(key) | EntryStep(str() as key), dict() if key in value:
            return below, value[key]
        case EntryStep(int() as number), dict() if str(number) in value:
            return below, value[str(number)]
        case AtStep(index), list() if index < len(value):
            return below, value[index]
        case _:
            return None


def _below_map(place: Place, value: dict[str, Json], key: str | int) -> _Below:
    if str(key) not in value:
        return None
    return entry_place(place, key), value[str(key)]


def _below_position(place: Place, value: list[Json], index: int) -> _Below:
    if index >= len(value):
        return None
    match place.node:
        case List():
            return item_place(place, AtStep(index)), value[index]
        case Tuple(items) if index < len(items):
            return tuple_place(place, index), value[index]
        case _:
            return None


def _below(place: Place, value: Json, step: FieldStep | AtStep | EntryStep) -> _Below:
    match step, place.node, value:
        case _, Opaque(), _:
            return _below_opaque(place, value, step)
        case FieldStep(wire), Object() as obj, dict():
            return _below_object(place, obj, value, wire)
        case EntryStep(key), Map(), dict():
            return _below_map(place, value, key)
        case AtStep(index), List() | Tuple(), list():
            return _below_position(place, value, index)
        case _:
            return None


def _below_item(place: Place, value: Json, step: ItemStep, scope: Scope) -> _Below:
    if not isinstance(place.node, List) or not is_list(value):
        return None
    index = index_of(place, value, step.key, scope)
    return None if index is None else (item_place(place, step), value[index])


def place_at(
    root: Object,
    doc: Json,
    path: Path,
    *,
    scope: Scope = _UNSCOPED,
) -> tuple[Place, Value] | None:
    place = root_place(root)
    value: Value = doc
    for step in path.steps:
        if isinstance(value, Absent):
            return None
        chosen = variant(place, value)
        if chosen is None:
            return None
        found = (
            _below_item(chosen, value, step, scope)
            if isinstance(step, ItemStep)
            else _below(chosen, value, step)
        )
        if found is None:
            return None
        place, value = found
    return place, value


def value_at(
    root: Object,
    doc: Json,
    path: Path,
    *,
    scope: Scope = _UNSCOPED,
) -> Value:
    found = place_at(root, doc, path, scope=scope)
    return ABSENT if found is None else found[1]
