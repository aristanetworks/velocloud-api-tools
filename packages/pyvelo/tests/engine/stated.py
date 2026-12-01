from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import cast

from pyvelo.engine import choices, layers, legacy, templates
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
from pyvelo.engine.schema import List, Map, Object, node_objects
from pyvelo.engine.templates import declaration
from pyvelo.engine.text import KeyValue, key_text

from .document_support import over
from .rows import NSD_STEPS
from .strategies import fields_at, flat

type Row = tuple[Path, str]

FAMILY: tuple[str, ...] = ("match", "ipVersion")
FAMILY_TARGETS = ("cloud_security_service", "web_security")
NSD_UNLESS_STATED: tuple[tuple[str, ...], ...] = (
    FAMILY,
    ("action", "allowConditionalBh"),
    ("action", "userDisableConditionalBh"),
    ("action", "edge2EdgeRouteAction", "routePolicy"),
    ("action", "edge2CloudRouteAction", "routePolicy"),
    *(
        ("action", route, "linkOuterDscpTag")
        for route in (
            "edge2EdgeRouteAction",
            "edge2DataCenterRouteAction",
            "edge2CloudRouteAction",
        )
    ),
)


@dataclass(slots=True)
class Places:
    root: Object
    scope: Scope
    places: set[Path] = field(default_factory=set[Path])
    ordered: set[Path] = field(default_factory=set[Path])
    named: set[Path] = field(default_factory=set[Path])
    unplaced: set[Path] = field(default_factory=set[Path])
    rows: dict[Row, set[Path]] = field(default_factory=dict[Row, set[Path]])
    renames: dict[Path, Path] = field(default_factory=dict[Path, Path])

    def __or__(self, other: "Places") -> "Places":
        rows = {k: set(v) for k, v in self.rows.items()}
        for k, v in other.rows.items():
            rows.setdefault(k, set()).update(v)
        return Places(
            self.root,
            self.scope,
            self.places | other.places,
            self.ordered | other.ordered,
            self.named | other.named,
            self.unplaced | other.unplaced,
            rows,
            {**self.renames, **other.renames},
        )


def replaced(earlier: Places, later: Places) -> Places:
    found = Places(later.root, later.scope)
    for row in later.rows.keys() & earlier.rows.keys():
        found.places.update(earlier.rows[row])
    return later | found


def renamed_back(later: Places, earlier: Places) -> Places:
    found = Places(later.root, later.scope)
    for new, old in earlier.renames.items():
        for place in later.places:
            if _loose(place)[: len(new.steps)] == _loose(new):
                found.places.add(Path((*old.steps, *place.steps[len(new.steps) :])))
    return later | found


def _under(a: Path, b: Path) -> bool:
    return b.steps[: len(a.steps)] == a.steps


def _added_path(found: Places, edit: Add) -> Path:
    for named in fields_at(found.root, edit.path):
        for node in flat([named.node]):
            if not isinstance(node, List):
                continue
            key = key_of(Place(edit.path, node, named), edit.item, found.scope)
            if key is not None:
                return edit.path.child(ItemStep(key))
    return edit.path


def _leaves_of(path: Path, value: Json) -> Iterable[tuple[Path, Json]]:
    if is_dict(value) and value:
        for key, below in value.items():
            yield from _leaves_of(path.child(FieldStep(key)), below)
    else:
        yield path, value


def _covered(found: Places, path: Path) -> bool:
    return any(_under(p, path) for p in found.places)


def _stated_below(found: Places, path: Path) -> bool:
    return any(_under(path, p) for p in found.places)


def _loose(path: Path) -> tuple[str, ...]:
    return tuple(
        step.wire if isinstance(step, FieldStep) else str(getattr(step, "key", step))
        for step in path.steps
    )


def _loosely_covered(found: Places, path: Path) -> bool:
    item = _loose(path)
    return any(item[: len(p)] == p for p in map(_loose, found.places))


def _holds(found: Places, path: Path, value: Json) -> bool:
    leaf = _loose(path)
    places = [_loose(p) for p in found.places]
    if value == {}:
        return any(p[: len(leaf)] == leaf for p in places)
    return any(leaf[: len(p)] == p for p in places)


def states(found: Places, path: Path) -> bool:
    return _loosely_covered(found, path)


def under(found: Places, edit: Edit) -> bool:
    match edit:
        case Add():
            return _loosely_covered(found, _added_path(found, edit))
        case Remove():
            return _loosely_covered(found, edit.path)
        case Move() if Path(edit.path.steps[:-1]) in found.ordered:
            return True
        case _:
            pass
    if _covered(found, edit.path):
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
    if under(found, edit):
        return True
    return isinstance(edit, Set) and any(_under(edit.path, p) for p in found.places)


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


MARKED = {"IPv4": ("dip",), "IPv6": ("dipV6",), "IPv4v6": ("dip", "dipV6")}


def family_of(fields: Fields, held: dict[str, Json]) -> str:
    given = given_at(fields, FAMILY)
    match = held.get("match")
    stored = match.get("ipVersion") if is_dict(match) else None
    found = given if isinstance(given, str) else stored
    return found if isinstance(found, str) and found in MARKED else "IPv4v6"


def given_at(statement: Statement, steps: tuple[str, ...]) -> Json:
    if not steps:
        return unparse(statement)
    if not isinstance(statement, Fields):
        return None
    return next(
        (
            given_at(e.value, steps[1:])
            for e in statement.stated
            if isinstance(e, Stated) and e.field.wire == steps[0]
        ),
        None,
    )


def _leaves(patch: Json, steps: tuple[str, ...] = ()) -> Iterable[tuple[str, ...]]:
    if is_dict(patch) and patch:
        for key, below in patch.items():
            yield from _leaves(below, (*steps, key))
    elif steps:
        yield steps


@dataclass(slots=True)
class _Walk:
    found: Places

    @property
    def scope(self) -> Scope:
        return self.found.scope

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
        picked: list[Chosen] = []
        recognized = choices.recognized_in(here, self.scope, fields)
        for entry in recognized.stated:
            match entry:
                case Stated(field=f, value=value):
                    named.add(f.attr)
                    found = f.held_value(body)
                    held_here = None if isinstance(found, Absent) else found
                    self.statement(field_place(here, f), value, held_here)
                case Chosen():
                    picked.append(entry)
                case Refused(key=key):
                    self.found.places.add(place.path.child(FieldStep(str(key))))
        for entry in choices.chosen_of(here, self.scope, recognized) or picked:
            self.chosen(here, obj, entry, family_of(recognized, body))
        self.consequences(here, named)
        self.family_change(here, obj, recognized)

    def family_change(self, here: Place, obj: Object, fields: Fields) -> None:
        row = declaration(templates.TABLE, here, self.scope)
        change = None if row is None else templates.loaded(row.file).family_change
        family = given_at(fields, FAMILY)
        if change is None or not isinstance(family, str):
            return
        steps = [
            *change.drop.get(family, ()),
            *(s for s, _ in change.reset.get(family, ())),
        ]
        self.found.places.update(_row_path(obj, here.path, each) for each in steps)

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

    def chosen(self, here: Place, obj: Object, entry: Chosen, family: str) -> None:
        rows = choices.declared(here, self.scope).get(entry.name, {})
        row = rows.get(choices.value_text(entry.value))
        if entry.name == "nsd":
            marked = tuple(("match", key) for key in MARKED[family])
            set_steps, fill_steps = (*NSD_STEPS, *marked), NSD_UNLESS_STATED
        elif row is None:
            self.found.places.add(here.path.child(FieldStep(entry.name)))
            return
        else:
            set_steps, fill_steps = tuple(_leaves(row.sets)), tuple(_leaves(row.fills))
            inner = entry.value.get("backhaul") if is_dict(entry.value) else None
            if is_dict(inner) and any(t in inner for t in FAMILY_TARGETS):
                fill_steps = (*fill_steps, FAMILY)
        sets = {_row_path(obj, here.path, steps) for steps in set_steps}
        fills = {
            path
            for steps in fill_steps
            if not _stated_below(self.found, path := _row_path(obj, here.path, steps))
        }
        self.found.places.update(sets | fills)
        self.found.rows.setdefault((here.path, entry.name), set()).update(sets | fills)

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
            if not entry.places:
                self.found.unplaced.add(at.path)
            self.found.places.add(at.path.child(selector_step(entry.selector.text)))
            if entry.body is not None:
                _ = self.renamed(at, unparse(entry.body), entry.selector.key)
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
        new = self.renamed(at, over(stored[index], unparse(entry.body)), was)
        if new is not None:
            self.found.renames[new] = here.path

    def renamed(self, at: Place, body: Json, was: KeyValue | None) -> Path | None:
        key = key_of(at, body, self.scope)
        if key is None or (was is not None and key_text(key) == key_text(was)):
            return None
        new = at.path.child(ItemStep(key))
        self.found.places.add(new)
        return new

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
    walk = _Walk(Places(root, scope))
    walk.fields(Place(Path(), root, None), parse(root, document, None).body, held)
    return walk.found
