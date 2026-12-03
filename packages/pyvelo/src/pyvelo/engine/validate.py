import functools
import json
import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, final

from pyvelo.engine.annotations import Check, FixedList, Provides, RefersTo
from pyvelo.engine.findings import Finding, Severity
from pyvelo.engine.json import ABSENT, Absent, Json, is_dict, is_list, same_json
from pyvelo.engine.pairing import ListKeys, key_of, read_attr
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    root_place,
    tuple_place,
    variant,
)
from pyvelo.engine.schema import Field, List, Map, Node, Object, Tuple, Union
from pyvelo.engine.segments import SEGMENTS, TEMPLATE_KEYS, segment_id, template_entry
from pyvelo.engine.text import KeyValue, key_text

type Member = str | int
type SetKey = tuple[str, int | None]
type Sets = Mapping[SetKey, frozenset[Member]]

_NO_DATA: Mapping[str, Json] = MappingProxyType({})
_NO_SETS: Sets = MappingProxyType({})
_WHOLE_NUMBER: Final = re.compile(r"-?[0-9]+")
_MARKS: Final = (RefersTo, Provides, FixedList, Check)


@dataclass(frozen=True, slots=True)
class Located:
    path: Path
    set: SetKey
    member: Member


@dataclass(frozen=True, slots=True)
class Violation:
    path: Path
    rule: str
    data: Mapping[str, Json] = field(default=_NO_DATA)


def _marked(found: Field) -> bool:
    return any(isinstance(a, _MARKS) for a in found.annotations)


def _children(node: Node) -> tuple[Node, ...]:
    match node:
        case List():
            return (node.item,)
        case Map():
            return (node.value,)
        case Tuple():
            return node.items
        case Union():
            return node.variants
        case _:
            return ()


def _below(node: Node, seen: frozenset[type]) -> bool:
    if not isinstance(node, Object):
        return any(_below(n, seen) for n in _children(node))
    if node.cls in seen:
        return False
    inner = seen | {node.cls}
    return any(_marked(f) or _below(f.node, inner) for f in node.fields)


@functools.cache
def _reaches(node: Node) -> bool:
    return _below(node, frozenset())


@functools.cache
def _relevant(node: Object) -> tuple[Field, ...]:
    return tuple(f for f in node.fields if _marked(f) or _reaches(f.node))


def _member(value: Json) -> Member | None:
    match value:
        case bool():
            return None
        case int():
            return value
        case float() if value.is_integer():
            return int(value)
        case str() if _WHOLE_NUMBER.fullmatch(value):
            return int(value)
        case str():
            return value.lower()
        case _:
            return None


def _segment_number(entry: Json) -> int | None:
    found = segment_id(entry)
    return found if isinstance(found, int) and not isinstance(found, bool) else None


type _Key = KeyValue | int


def _keyed(
    place: Place, items: list[Json], scope: Scope
) -> tuple[dict[_Key, tuple[int, Json]], list[_Key]]:
    found: dict[_Key, tuple[int, Json]] = {}
    repeated: list[_Key] = []
    for index, item in enumerate(items):
        key = key_of(place, item, scope)
        held = index if key is None else key
        if held in found:
            repeated.append(held)
        else:
            found[held] = (index, item)
    return found, repeated


@functools.cache
def _template_items(module: str | None, wire: str) -> tuple[Json, ...]:
    if module is None or module not in TEMPLATE_KEYS:
        return ()
    entry = template_entry(module, {})
    held = entry.get(wire) if is_dict(entry) else None
    return tuple(held) if is_list(held) else ()


def _key_json(key: _Key) -> Json:
    return key_text(key) if isinstance(key, str | tuple) else key


def _changed(
    fixed: FixedList, place: Place, index: int, items: tuple[Json, Json]
) -> str | None:
    old, new = items
    if not is_dict(old) or not is_dict(new):
        return None if same_json(old, new) else ""
    chosen = variant(item_place(place, AtStep(index)), new)
    node = None if chosen is None else chosen.node
    fields = node.fields if isinstance(node, Object) else ()
    editable = {
        key for f in fields if f.attr in fixed.editable for key in (f.wire, *f.keys)
    }
    for key in {**old, **new}:
        if key in editable:
            continue
        if not same_json(old.get(key, ABSENT), new.get(key, ABSENT)):
            named = node.by_wire_or_key.get(key) if isinstance(node, Object) else None
            return key if named is None else named.attr
    return None


type _Trail = tuple[Step | Callable[[], Step], ...]


def _path(trail: _Trail) -> Path:
    return Path(tuple(s() if callable(s) else s for s in trail))


@final
class _Keyed:
    def __init__(self, place: Place, items: list[Json], scope: Scope) -> None:
        self._place: Place = place
        self._items: list[Json] = items
        self._scope: Scope = scope
        self._keys: ListKeys | None = None

    def step(self, index: int) -> Step:
        if self._keys is None:
            self._keys = ListKeys(self._place, self._items, self._scope)
        return self._keys.step(self._items, index)


@dataclass(frozen=True, slots=True)
class _Pending:
    trail: _Trail
    refers: RefersTo
    value: Json
    segment: int | None


@final
class _Walk:
    def __init__(
        self, scope: Scope, stored: Mapping[Path, list[Json] | None] | None = None
    ) -> None:
        self.scope: Scope = scope
        self.stored: Mapping[Path, list[Json] | None] | None = stored
        self.lists: dict[Path, list[Json] | None] = {}
        self.sets: dict[SetKey, set[Member]] = {}
        self.pending: list[_Pending] = []
        self.found: list[Violation] = []
        self.provided: list[Located] = []

    def value(
        self, place: Place, value: Json, trail: _Trail, segment: int | None
    ) -> None:
        if not _reaches(place.node):
            return
        chosen = variant(place, value)
        if chosen is None:
            return
        node = chosen.node
        if isinstance(node, Object) and is_dict(value):
            self.fields(chosen, node, value, (trail, segment))
        elif isinstance(node, List) and is_list(value):
            keyed = _Keyed(chosen, value, self.scope)
            for index, item in enumerate(value):
                step = functools.partial(keyed.step, index)
                at = item_place(chosen, AtStep(index))
                self.value(at, item, (*trail, step), segment)
        elif isinstance(node, Map) and is_dict(value):
            for key, item in value.items():
                self.value(
                    entry_place(chosen, key), item, (*trail, EntryStep(key)), segment
                )
        elif isinstance(node, Tuple) and is_list(value):
            for index, item in enumerate(value[: len(node.items)]):
                self.value(
                    tuple_place(chosen, index), item, (*trail, AtStep(index)), segment
                )

    def fields(
        self,
        place: Place,
        node: Object,
        value: dict[str, Json],
        at: tuple[_Trail, int | None],
    ) -> None:
        trail, segment = at
        top = not place.path.steps
        for found in _relevant(node):
            held = found.held_value(value)
            here = field_place(place, found)
            below = (*trail, FieldStep(found.wire))
            for annotation in found.annotations:
                self.annotation(annotation, here, held, below, segment)
            if isinstance(held, Absent) or not _reaches(found.node):
                continue
            if top and found.wire == SEGMENTS and is_list(held):
                self.segments(here, held, below)
            else:
                self.value(here, held, below, segment)

    def segments(self, place: Place, items: list[Json], trail: _Trail) -> None:
        chosen = variant(place, items)
        if chosen is None or not isinstance(chosen.node, List):
            return
        keyed = _Keyed(chosen, items, self.scope)
        for index, item in enumerate(items):
            step = functools.partial(keyed.step, index)
            at = item_place(chosen, AtStep(index))
            self.value(at, item, (*trail, step), _segment_number(item))

    def annotation(
        self,
        annotation: object,
        place: Place,
        held: Json | Absent,
        trail: _Trail,
        segment: int | None,
    ) -> None:
        match annotation:
            case RefersTo() if not isinstance(held, Absent) and held is not None:
                if held not in annotation.none:
                    self.pending.append(_Pending(trail, annotation, held, segment))
            case Provides() if not isinstance(held, Absent):
                self.provides(annotation, place, held, (trail, segment))
            case FixedList():
                self.fixed(annotation, place, held, trail)
            case Check() if not isinstance(held, Absent):
                path = _path(trail)
                self.found.extend(
                    Violation(path, rule, dict(data))
                    for rule, data in annotation.fn(held)
                )
            case _:
                pass

    def provides(
        self,
        provides: Provides,
        place: Place,
        held: Json,
        at: tuple[_Trail, int | None],
    ) -> None:
        trail, segment = at
        if provides.scope == "segment" and segment is None:
            return
        key = (provides.set, segment if provides.scope == "segment" else None)
        if is_list(held):
            keyed = _Keyed(place, held, self.scope)
            items = [
                (item_place(place, AtStep(i)), item, functools.partial(keyed.step, i))
                for i, item in enumerate(held)
            ]
        elif is_dict(held) and isinstance(place.node, Map):
            items = [
                (entry_place(place, k), item, EntryStep(k)) for k, item in held.items()
            ]
        else:
            return
        members = self.sets.setdefault(key, set())
        for here, item, step in items:
            found = read_attr(here, item, provides.key)
            member = None if found is None else _member(found[1])
            if member is not None:
                members.add(member)
                self.provided.append(Located(_path((*trail, step)), key, member))

    def fixed(
        self, fixed: FixedList, place: Place, held: Json | Absent, trail: _Trail
    ) -> None:
        path = _path(trail)
        self.lists[path] = held if is_list(held) else None
        if self.stored is None or path not in self.stored:
            return
        before = self.stored[path]
        if before is None:
            if not is_list(held) or place.field is None:
                return
            before = list(_template_items(self.scope.module, place.field.wire))
        after = held if is_list(held) else []
        old, stored_repeats = _keyed(place, before, self.scope)
        new, repeated = _keyed(place, after, self.scope)
        extra = Counter(repeated) - Counter(stored_repeats)
        added = [key for key in new if key not in old] + list(extra.elements())
        self.found.extend(
            Violation(path, "fixed_list_item_added", {"key": _key_json(key)})
            for key in added
        )
        self.found.extend(
            Violation(path, "fixed_list_item_removed", {"key": _key_json(key)})
            for key in old
            if key not in new
        )
        if [k for k in new if k in old] != [k for k in old if k in new]:
            self.found.append(Violation(path, "fixed_list_order"))
        for key, (index, item) in new.items():
            if key in old:
                changed = _changed(fixed, place, index, (old[key][1], item))
                if changed is not None:
                    data: dict[str, Json] = {"key": _key_json(key), "field": changed}
                    self.found.append(Violation(path, "fixed_list_item_changed", data))

    def references(self, sets: Sets) -> None:
        for pending in self.pending:
            refers = pending.refers
            segment = pending.segment if refers.scope == "segment" else None
            member = _member(pending.value)
            held = sets.get((refers.set, segment), frozenset())
            if member is None or member not in held:
                data: dict[str, Json] = {"set": refers.set, "value": pending.value}
                self.found.append(
                    Violation(_path(pending.trail), "reference_unknown", data)
                )


def _walked(
    root: Object,
    data: Json,
    scope: Scope,
    stored: Mapping[Path, list[Json] | None] | None = None,
) -> _Walk:
    walk = _Walk(scope, stored)
    walk.value(root_place(root), data, (), None)
    return walk


def _frozen(sets: Mapping[SetKey, set[Member]]) -> dict[SetKey, frozenset[Member]]:
    return {key: frozenset(members) for key, members in sets.items()}


def provided(root: Object, data: Json, scope: Scope) -> Sets:
    """The members of each set that the ``Provides`` lists of *data* give."""
    return _frozen(_walked(root, data, scope).sets)


def located(
    root: Object, data: Json, scope: Scope
) -> tuple[tuple[Located, ...], tuple[Located, ...]]:
    """What the data provides, and what it refers to, each where it is."""
    walk = _walked(root, data, scope)
    referred: list[Located] = []
    for pending in walk.pending:
        refers = pending.refers
        member = _member(pending.value)
        if member is not None:
            segment = pending.segment if refers.scope == "segment" else None
            referred.append(
                Located(_path(pending.trail), (refers.set, segment), member)
            )
    return tuple(walk.provided), tuple(referred)


def _joined(
    *sets: Mapping[SetKey, frozenset[Member]] | Mapping[SetKey, set[Member]],
) -> Sets:
    joined: dict[SetKey, set[Member]] = {}
    for one in sets:
        for key, members in one.items():
            joined.setdefault(key, set()).update(members)
    return _frozen(joined)


def _data_text(data: Mapping[str, Json]) -> str:
    return json.dumps(data, sort_keys=True, default=str)


def _step_key(step: Step) -> tuple[int, str | int]:
    match step:
        case FieldStep(wire):
            return 0, wire
        case ItemStep(key):
            return 1, key_text(key)
        case AtStep(index):
            return 2, index
        case EntryStep(key):
            return 3, str(key)


def _order(found: Violation) -> tuple[tuple[tuple[int, str | int], ...], str, str]:
    return (
        tuple(_step_key(s) for s in found.path.steps),
        found.rule,
        _data_text(found.data),
    )


def violations(
    root: Object,
    data: Json,
    scope: Scope,
    sets: Sets = _NO_SETS,
    *,
    stored: Json | Absent,
) -> tuple[Violation, ...]:
    """Each declared rule *data* breaks; its fixed lists are compared with *stored*."""
    lists = None if isinstance(stored, Absent) else _walked(root, stored, scope).lists
    walk = _walked(root, data, scope, lists)
    walk.references(_joined(walk.sets, sets))
    unique = {(v.path, v.rule, _data_text(v.data)): v for v in walk.found}
    return tuple(sorted(unique.values(), key=_order))


def judge(
    unit: Path, before: Sequence[Violation], after: Sequence[Violation]
) -> tuple[Finding, ...]:
    """A violation *before* has too is a warning; any other is a refusal."""
    held = {(v.path, v.rule, _data_text(v.data)) for v in before}

    def severity(found: Violation) -> Severity:
        kept = (found.path, found.rule, _data_text(found.data)) in held
        return "warning" if kept else "refusal"

    return tuple(Finding(unit, v.path, v.rule, severity(v), v.data) for v in after)
