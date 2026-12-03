import functools
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, final

from pyvelo.engine.annotations import Check, FixedList, Provides, RefersTo
from pyvelo.engine.findings import Finding, Severity
from pyvelo.engine.json import Absent, Json, is_dict, is_list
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


@functools.cache
def _template_items(module: str | None, wire: str) -> tuple[Json, ...]:
    if module is None or module not in TEMPLATE_KEYS:
        return ()
    entry = template_entry(module, {})
    held = entry.get(wire) if is_dict(entry) else None
    return tuple(held) if is_list(held) else ()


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
    def __init__(self, scope: Scope) -> None:
        self.scope: Scope = scope
        self.sets: dict[SetKey, set[Member]] = {}
        self.pending: list[_Pending] = []
        self.found: list[Violation] = []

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
                self.provides(annotation, place, held, segment)
            case FixedList():
                self.fixed(place, held, trail)
            case Check() if not isinstance(held, Absent):
                path = _path(trail)
                self.found.extend(Violation(path, rule) for rule in annotation.fn(held))
            case _:
                pass

    def provides(
        self, provides: Provides, place: Place, held: Json, segment: int | None
    ) -> None:
        if provides.scope == "segment" and segment is None:
            return
        key = (provides.set, segment if provides.scope == "segment" else None)
        if is_list(held):
            items = [
                (item_place(place, AtStep(i)), item) for i, item in enumerate(held)
            ]
        elif is_dict(held) and isinstance(place.node, Map):
            items = [(entry_place(place, k), item) for k, item in held.items()]
        else:
            return
        members = self.sets.setdefault(key, set())
        for at, item in items:
            found = read_attr(at, item, provides.key)
            member = None if found is None else _member(found[1])
            if member is not None:
                members.add(member)

    def fixed(self, place: Place, held: Json | Absent, trail: _Trail) -> None:
        items = held if is_list(held) else None
        if items is None or place.field is None:
            return
        template = [
            k
            for item in _template_items(self.scope.module, place.field.wire)
            if (k := key_of(place, item, self.scope)) is not None
        ]
        if not template:
            return
        keys = [key_of(place, item, self.scope) for item in items]
        path = _path(trail)
        wanted = set(template)
        seen: set[KeyValue] = set()
        for key in keys:
            if key is None or key not in wanted or key in seen:
                text: Json = None if key is None else key_text(key)
                self.found.append(
                    Violation(path, "fixed_list_item_added", {"key": text})
                )
            else:
                seen.add(key)
        self.found.extend(
            Violation(path, "fixed_list_item_removed", {"key": key_text(key)})
            for key in template
            if key not in seen
        )
        held_order = [k for k in dict.fromkeys(keys) if k in wanted]
        if held_order != [k for k in template if k in seen]:
            self.found.append(Violation(path, "fixed_list_order"))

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


def _walked(root: Object, data: Json, scope: Scope) -> _Walk:
    walk = _Walk(scope)
    walk.value(root_place(root), data, (), None)
    return walk


def _frozen(sets: Mapping[SetKey, set[Member]]) -> dict[SetKey, frozenset[Member]]:
    return {key: frozenset(members) for key, members in sets.items()}


def provided(root: Object, data: Json, scope: Scope) -> Sets:
    """The members of each set that the ``Provides`` lists of *data* give."""
    return _frozen(_walked(root, data, scope).sets)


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
    root: Object, data: Json, scope: Scope, sets: Sets = _NO_SETS
) -> tuple[Violation, ...]:
    """Each declared rule *data* breaks, naming a member of its own sets or *sets*."""
    walk = _walked(root, data, scope)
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
