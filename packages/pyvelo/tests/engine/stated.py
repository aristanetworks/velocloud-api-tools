from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import cast

from pyvelo.engine import choices, layers, legacy
from pyvelo.engine.diff import Add, Edit, Move, Remove, Set
from pyvelo.engine.grammar import entry_step, parse, selector_step, unparse
from pyvelo.engine.json import Absent, Json, is_dict, is_list
from pyvelo.engine.pairing import item_step, key_of, selection
from pyvelo.engine.parsed import (
    Choice,
    Chosen,
    Entries,
    Exact,
    Fields,
    Items,
    ItemStatement,
    Refused,
    Stated,
    Statement,
)
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Place, Scope, entry_place, field_place, item_place
from pyvelo.engine.schema import Map, Object, node_objects
from pyvelo.engine.text import KeyValue, key_text

from .document_support import over


@dataclass(slots=True)
class Places:
    places: set[Path] = field(default_factory=set[Path])
    ordered: set[Path] = field(default_factory=set[Path])
    named: set[Path] = field(default_factory=set[Path])

    def __or__(self, other: "Places") -> "Places":
        return Places(
            self.places | other.places,
            self.ordered | other.ordered,
            self.named | other.named,
        )


def _under(a: Path, b: Path) -> bool:
    return b.steps[: len(a.steps)] == a.steps


def _list_of(edit: Edit) -> Path | None:
    if isinstance(edit, Add):
        return edit.path
    if isinstance(edit, Remove | Move):
        return Path(edit.path.steps[:-1])
    return None


def _leaves_of(path: Path, value: Json) -> Iterable[tuple[Path, Json]]:
    if is_dict(value) and value:
        for key, below in value.items():
            yield from _leaves_of(path.child(FieldStep(key)), below)
    else:
        yield path, value


def _covered(found: Places, path: Path) -> bool:
    return any(_under(p, path) for p in found.places)


def _loose(path: Path) -> tuple[str, ...]:
    return tuple(
        step.wire if isinstance(step, FieldStep) else str(getattr(step, "key", step))
        for step in path.steps
    )


def _holds(found: Places, path: Path, value: Json) -> bool:
    leaf = _loose(path)
    places = [_loose(p) for p in found.places]
    if value == {}:
        return any(p[: len(leaf)] == leaf for p in places)
    return any(leaf[: len(p)] == p for p in places)


def under(found: Places, edit: Edit) -> bool:
    if _list_of(edit) in found.ordered or _covered(found, edit.path):
        return True
    if not isinstance(edit, Set) or is_dict(edit.before) or not is_dict(edit.after):
        return False
    return all(_holds(found, *leaf) for leaf in _leaves_of(edit.path, edit.after))


def beside(found: Places, edit: Edit) -> bool:
    gone = isinstance(edit, Remove) or (
        isinstance(edit, Set) and isinstance(edit.after, Absent)
    )
    if gone and edit.path in found.named:
        return True
    return under(found, edit) or any(_under(edit.path, p) for p in found.places)


def _object(place: Place, fields: Fields) -> Object | None:
    objects = node_objects(place.node)
    keys = [s.key for s in fields.stated if isinstance(s, Stated)]
    if not objects:
        return None
    return max(objects, key=lambda o: sum(k in o.by_wire_or_key for k in keys))


def _row_path(obj: Object, at: Path, steps: Iterable[str]) -> Path:
    here: Object | None = obj
    for step in steps:
        named = None if here is None else here.by_key(step)
        at = at.child(FieldStep(step if named is None else named.wire))
        inner = [] if named is None else node_objects(named.node)
        here = inner[0] if len(inner) == 1 else None
    return at


def _leaves(patch: Json, steps: tuple[str, ...] = ()) -> Iterable[tuple[str, ...]]:
    if is_dict(patch) and patch:
        for key, below in patch.items():
            yield from _leaves(below, (*steps, key))
    elif steps:
        yield steps


@dataclass(slots=True)
class _Walk:
    scope: Scope
    found: Places = field(default_factory=Places)

    def statement(self, place: Place, statement: Statement, held: Json) -> None:
        match statement:
            case Fields(exact=True):
                self.found.places.add(place.path)
                self.fields(place, statement, held)
            case Fields(stated=()) | Items(entries=()) | Entries(entries=()):
                if not (is_list if isinstance(statement, Items) else is_dict)(held):
                    self.found.places.add(place.path)
                else:
                    self.found.named.add(place.path)
            case Fields():
                self.fields(place, statement, held)
            case Items() | Entries():
                at = Place(place.path, statement.node, place.field)
                if isinstance(statement, Items):
                    self.items(at, statement, held)
                else:
                    self.entries(at, statement, held)
            case Choice():
                for node, read in statement.readings:
                    self.statement(Place(place.path, node, place.field), read, held)
            case _:
                self.found.places.add(place.path)
                if isinstance(statement, Exact):
                    self.found.ordered.add(place.path)

    def fields(self, place: Place, fields: Fields, held: Json) -> None:
        obj = _object(place, fields)
        if obj is None:
            self.found.places.add(place.path)
            return
        here = Place(place.path, obj, place.field)
        body = held if is_dict(held) else {}
        named = set[str]()
        for entry in choices.recognized_in(here, self.scope, fields).stated:
            match entry:
                case Stated(field=f, value=value):
                    named.add(f.attr)
                    found = f.held_value(body)
                    held_here = None if isinstance(found, Absent) else found
                    self.statement(field_place(here, f), value, held_here)
                case Chosen(name=name):
                    self.chosen(here, obj, name)
                case Refused(key=key):
                    self.found.places.add(place.path.child(FieldStep(str(key))))
        self.consequences(here, named)

    def consequences(self, here: Place, named: set[str]) -> None:
        obj = cast("Object", here.node)
        wires = [
            obj.field(attr).wire
            for group in obj.groups
            if named & set(group.members)
            for attr in group.members
        ]
        if named & {f.attr for f in layers.governed(obj)}:
            wires.extend(flag.wire for flag in legacy.flag_fields(obj))
        self.found.places.update(here.path.child(FieldStep(wire)) for wire in wires)
        for attr in named:
            flag = layers.flag_key(obj.field(attr))
            if flag is not None:
                inner = here.path.child(FieldStep(obj.field(attr).wire))
                self.found.places.add(inner.child(FieldStep(flag)))

    def chosen(self, here: Place, obj: Object, name: str) -> None:
        rows = choices.declared(here, self.scope).get(name, {})
        for row in rows.values():
            for patch in (row.sets, row.fills):
                for steps in _leaves(patch):
                    self.found.places.add(_row_path(obj, here.path, steps))

    def items(self, at: Place, items: Items, held: Json) -> None:
        stored = held if is_list(held) else []
        for entry in items.entries:
            if isinstance(entry, Refused):
                self.found.places.add(at.path)
                continue
            self.item(at, entry, stored)

    def item(self, at: Place, entry: ItemStatement, stored: list[Json]) -> None:
        if entry.places or entry.op == "delete":
            self.found.ordered.add(at.path)
        found = (
            ()
            if entry.new
            else selection(at, stored, entry.selector.text, self.scope).positions
        )
        if entry.op == "add" or len(found) != 1:
            self.found.ordered.add(at.path)
            self.found.places.add(at.path.child(selector_step(entry.selector.text)))
            if entry.body is not None:
                self.renamed(at, unparse(entry.body), entry.selector.key)
            return
        index = found[0]
        step = item_step(at, stored, index, self.scope)
        here = item_place(at, step)
        if entry.op != "delete":
            self.found.named.add(here.path)
        if entry.body is None or entry.op == "replace":
            self.found.places.add(here.path)
        if entry.body is None:
            return
        self.statement(here, entry.body, stored[index])
        was = key_of(at, stored[index], self.scope)
        self.renamed(at, over(stored[index], unparse(entry.body)), was)

    def renamed(self, at: Place, body: Json, was: KeyValue | None) -> None:
        key = key_of(at, body, self.scope)
        if key is not None and (was is None or key_text(key) != key_text(was)):
            self.found.places.add(at.path.child(ItemStep(key)))

    def entries(self, at: Place, entries: Entries, held: Json) -> None:
        node = at.node
        assert isinstance(node, Map)
        body = held if is_dict(held) else {}
        for entry in entries.entries:
            if isinstance(entry, Refused):
                self.found.places.add(at.path)
                continue
            step = entry_step(node, entry.key)
            here = entry_place(at, step.key)
            self.found.places.add(here.path)
            if entry.body is not None:
                self.statement(here, entry.body, body.get(entry.key))


def stated(root: Object, document: Json, held: Json, scope: Scope) -> Places:
    walk = _Walk(scope)
    walk.fields(Place(Path(), root, None), parse(root, document, None).body, held)
    return walk.found
