from dataclasses import dataclass, field, replace

from pyvelo.engine import choices, layers, legacy
from pyvelo.engine.diff import Add, Edit, Move, Remove, Replace, Set
from pyvelo.engine.grammar import entry_step, parse, selector_step, unparse
from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict, is_list
from pyvelo.engine.owned import Owns, covers
from pyvelo.engine.pairing import (
    ListKeys,
    item_step,
    key_of,
    pair_document,
    selection,
)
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
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    root_place,
)
from pyvelo.engine.schema import Keyed, Object, node_objects
from pyvelo.engine.text import key_text


@dataclass(frozen=True, slots=True)
class StatedPlaces:
    places: frozenset[Path] = frozenset()
    items: frozenset[Path] = frozenset()
    lists: frozenset[Path] = frozenset()
    ordered: frozenset[Path] = frozenset()
    consequences: frozenset[Path] = frozenset()
    renames: tuple[tuple[Path, Path], ...] = ()

    def __or__(self, other: "StatedPlaces") -> "StatedPlaces":
        return StatedPlaces(
            self.places | other.places,
            self.items | other.items,
            self.lists | other.lists,
            self.ordered | other.ordered,
            self.consequences | other.consequences,
            tuple(dict.fromkeys((*self.renames, *other.renames))),
        )

    def states(self, path: Path) -> bool:
        """Whether the path is at or under a place or a consequence."""
        return any(
            (at := Path(path.steps[:end])) in self.places or at in self.consequences
            for end in range(len(path.steps) + 1)
        )

    def holds(self, edit: Edit, owns: Owns = ()) -> bool:
        """Whether the statement accounts for the edit."""
        if any(covers(pattern, edit.path) for pattern in owns):
            return True
        return any(
            self._holds(replace(edit, path=path)) for path in self._read(edit.path)
        )

    def _read(self, path: Path) -> list[Path]:
        found = [path]
        for new, stored in self.renames:
            size = len(new.steps)
            if path.steps[:size] == new.steps:
                found.append(Path((*stored.steps, *path.steps[size:])))
        return found

    def _holds(self, edit: Edit) -> bool:
        if self.states(edit.path):
            return True
        match edit:
            case Add(path=path):
                return path in self.lists or path in self.ordered
            case Move(path=path) | Remove(path=path):
                return self._in_list(edit, path)
            case Replace():
                return False
            case Set(path=path, before=before, after=after):
                return self._set(path, before, after)

    def _in_list(self, edit: Move | Remove, path: Path) -> bool:
        above = _parent(path)
        if above in self.lists or self.states(above):
            return True
        if isinstance(edit, Move):
            return above in self.ordered
        return path in self.items

    def _set(self, path: Path, before: Value, after: Value) -> bool:
        gone = isinstance(before, Absent) or isinstance(after, Absent)
        if gone and path in self.items:
            return True
        if is_dict(before) or not is_dict(after):
            return False
        return all(self._leaf(*leaf) for leaf in _leaves(path, after))

    def _leaf(self, path: Path, value: Json) -> bool:
        if self.states(path):
            return True
        return value == {} and any(_under(path, p) for p in self.places)


def _parent(path: Path) -> Path:
    return Path(path.steps[:-1])


def _under(above: Path, path: Path) -> bool:
    return path.steps[: len(above.steps)] == above.steps


def _leaves(path: Path, value: Json) -> list[tuple[Path, Json]]:
    if is_dict(value) and value:
        return [
            leaf
            for key, below in value.items()
            for leaf in _leaves(path.child(FieldStep(key)), below)
        ]
    return [(path, value)]


def _over(held: Json, given: Json) -> Json:
    if is_dict(held) and is_dict(given):
        merged = {k: copy_json(v) for k, v in held.items()}
        for key, value in given.items():
            merged[key] = _over(merged[key], value) if key in merged else value
        return merged
    return given


def _created(statement: Statement, held: Value) -> bool:
    match statement:
        case Fields() | Entries():
            return not is_dict(held)
        case Items() | Exact():
            return not is_list(held)
        case _:
            return False


def _object(place: Place, fields: Fields) -> Object | None:
    objects = node_objects(place.node)
    if not objects:
        return None
    keys = [s.key for s in fields.stated if isinstance(s, Stated)]
    return max(objects, key=lambda o: sum(k in o.by_wire_or_key for k in keys))


@dataclass(slots=True)
class _Walk:
    scope: Scope
    places: set[Path] = field(default_factory=set[Path])
    items: set[Path] = field(default_factory=set[Path])
    lists: set[Path] = field(default_factory=set[Path])
    ordered: set[Path] = field(default_factory=set[Path])
    consequences: set[Path] = field(default_factory=set[Path])
    renames: list[tuple[Path, Path]] = field(default_factory=list[tuple[Path, Path]])

    def found(self) -> StatedPlaces:
        return StatedPlaces(
            frozenset(self.places),
            frozenset(self.items),
            frozenset(self.lists),
            frozenset(self.ordered),
            frozenset(self.consequences),
            tuple(dict.fromkeys(self.renames)),
        )

    def statement(self, place: Place, statement: Statement, held: Value) -> None:
        if _created(statement, held):
            self.places.add(place.path)
        match statement:
            case Fields(exact=True):
                self.places.add(place.path)
                self.fields(place, statement, held)
            case Fields():
                self.items.add(place.path)
                self.fields(place, statement, held)
            case Items(node=node):
                self.list_items(Place(place.path, node, place.field), statement, held)
            case Entries(node=node):
                self.entries(Place(place.path, node, place.field), statement, held)
            case Choice():
                for node, read in statement.readings:
                    self.statement(Place(place.path, node, place.field), read, held)
            case Exact(node=node):
                self.list_value(Place(place.path, node, place.field), statement, held)
            case _:
                self.places.add(place.path)

    def fields(self, place: Place, fields: Fields, held: Value) -> None:
        obj = _object(place, fields)
        if obj is None:
            self.places.add(place.path)
            return
        here = Place(place.path, obj, place.field)
        body = held if is_dict(held) else {}
        named = set[str]()
        recognized = choices.recognized_in(here, self.scope, fields)
        for entry in recognized.stated:
            match entry:
                case Stated(field=f, value=value):
                    named.add(f.attr)
                    self.statement(field_place(here, f), value, f.held_value(body))
                case Refused(key=key):
                    self.places.add(place.path.child(FieldStep(str(key))))
                case Chosen():
                    pass
        self.consequences.update(choices.reach(here, self.scope, recognized, held))
        self.consequences.update(_following(here, obj, named))

    def list_value(self, at: Place, exact: Exact, held: Value) -> None:
        node = exact.node
        if not isinstance(node.identity, Keyed) or not node_objects(node.item):
            self.places.add(at.path)
            return
        self.lists.add(at.path)
        stored = held if is_list(held) else []
        given = [unparse(item) for item in exact.items]
        matching = pair_document(at, stored, given, self.scope)
        paired = {j: i for i, j in matching.pairs}
        keys = ListKeys(at, given, self.scope)
        for index, item in enumerate(exact.items):
            was = paired.get(index)
            if was is None:
                path = at.path.child(keys.step(given, index))
                self.places.add(path)
                self.items.add(path)
                continue
            here = item_place(at, item_step(at, stored, was, self.scope))
            self.items.add(here.path)
            self.statement(here, item, stored[was])
            self.renamed(at, here, stored[was], given[index])

    def list_items(self, at: Place, items: Items, held: Value) -> None:
        stored = held if is_list(held) else []
        for entry in items.entries:
            if isinstance(entry, Refused):
                self.places.add(at.path)
            else:
                self.item(at, entry, stored)

    def item(self, at: Place, entry: ItemStatement, stored: list[Json]) -> None:
        if entry.position is not None:
            self.ordered.add(at.path)
        found = (
            ()
            if entry.new
            else selection(at, stored, entry.selector.text, self.scope).positions
        )
        if entry.op == "add" or len(found) != 1:
            self.added(at, entry)
            return
        index = found[0]
        here = item_place(at, item_step(at, stored, index, self.scope))
        self.items.add(here.path)
        if entry.op == "delete" or entry.body is None:
            return
        if entry.op == "replace":
            self.places.add(here.path)
        self.statement(here, entry.body, stored[index])
        self.renamed(at, here, stored[index], unparse(entry.body))

    def added(self, at: Place, entry: ItemStatement) -> None:
        self.ordered.add(at.path)
        body = {} if entry.body is None else unparse(entry.body)
        key = key_of(at, body, self.scope) or entry.selector.key
        step = selector_step(entry.selector.text) if key is None else ItemStep(key)
        path = at.path.child(step)
        self.places.add(path)
        self.items.add(path)

    def renamed(self, at: Place, here: Place, stored: Json, given: Json) -> None:
        was = key_of(at, stored, self.scope)
        key = key_of(at, _over(stored, given), self.scope)
        if key is None or (was is not None and key_text(key) == key_text(was)):
            return
        new = at.path.child(ItemStep(key))
        self.items.add(new)
        self.ordered.add(at.path)
        self.renames.append((new, here.path))

    def entries(self, at: Place, entries: Entries, held: Value) -> None:
        node = entries.node
        body = held if is_dict(held) else {}
        for entry in entries.entries:
            if isinstance(entry, Refused):
                self.places.add(at.path)
                continue
            here = entry_place(at, entry_step(node, entry.key).key)
            self.items.add(here.path)
            if entry.op == "replace" or entry.key not in body:
                self.places.add(here.path)
            if entry.body is not None and entry.op != "delete":
                self.statement(here, entry.body, body.get(entry.key, ABSENT))


def _following(here: Place, obj: Object, named: set[str]) -> set[Path]:
    wires = [
        obj.field(attr).wire
        for group in obj.groups
        if named & set(group.members)
        for attr in group.members
        if attr not in named
    ]
    if named & {f.attr for f in layers.governed(obj)}:
        wires.extend(flag.wire for flag in legacy.flag_fields(obj))
    found = {here.path.child(FieldStep(wire)) for wire in wires}
    for attr in named:
        flag = layers.flag_key(obj.field(attr))
        if flag is not None:
            inner = here.path.child(FieldStep(obj.field(attr).wire))
            found.add(inner.child(FieldStep(flag)))
    return found


def stated(root: Object, document: Json, held: Json, scope: Scope) -> StatedPlaces:
    """The places a document states over what is held, in the held data's terms."""
    walk = _Walk(scope)
    walk.fields(root_place(root), parse(root, document, None).body, held)
    return walk.found()


def stated_at(
    place: Place, statement: Statement, held: Value, scope: Scope
) -> StatedPlaces:
    """The places a statement at a place states over what is held there."""
    walk = _Walk(scope)
    walk.statement(place, statement, held)
    return walk.found()
