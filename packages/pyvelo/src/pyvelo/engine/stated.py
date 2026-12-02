from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import cast

from pyvelo.engine import choices, layers, legacy
from pyvelo.engine.diff import Add, Edit, Move, Remove, Replace, Set
from pyvelo.engine.grammar import (
    entry_step,
    key_parts,
    keyed,
    parse,
    selector_step,
    unparse,
    wire_json,
)
from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict, is_list
from pyvelo.engine.owned import Owns, covers
from pyvelo.engine.pairing import (
    ListKeys,
    alt_of,
    by_former_name,
    by_lasting_id,
    key_of,
    pair_document,
    pair_items,
    selector_fields,
    selects_record,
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
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    kind_change,
    root_place,
    variant,
)
from pyvelo.engine.schema import (
    ByValue,
    Keyed,
    List,
    Node,
    Object,
    Positional,
    Union,
    node_objects,
)
from pyvelo.engine.text import key_text


@dataclass(frozen=True, slots=True)
class ChoiceStated:
    place: Place
    fields: Fields
    held: Value


@dataclass(frozen=True, slots=True)
class StatedPlaces:
    places: frozenset[Path] = frozenset()
    items: frozenset[Path] = frozenset()
    lists: frozenset[Path] = frozenset()
    ordered: frozenset[Path] = frozenset()
    consequences: frozenset[Path] = frozenset()
    renames: tuple[tuple[Path, Path], ...] = ()
    fills: Mapping[Path, Json] = field(default_factory=dict[Path, Json])
    removed: frozenset[Path] = frozenset()
    emptied: frozenset[Path] = frozenset()
    unplaced: frozenset[Path] = frozenset()
    keyed: Mapping[Path, Place] = field(default_factory=dict[Path, Place])
    unkeyed: Mapping[Path, tuple[Json, ...]] = field(
        default_factory=dict[Path, tuple[Json, ...]]
    )
    new_items: frozenset[Path] = frozenset()
    merged: frozenset[Path] = frozenset()
    chosen: tuple[ChoiceStated, ...] = ()
    scope: Scope = field(default_factory=Scope)
    selecting: frozenset[Path] = frozenset()
    selectors: frozenset[Path] = frozenset()
    unpositioned: frozenset[Path] = frozenset()
    list_values: frozenset[Path] = frozenset()

    @property
    def owned(self) -> frozenset[Path]:
        """Every stated place and item, but for record selections and item selectors."""
        return (self.places | self.items) - self.selecting - self.selectors

    def __or__(self, other: "StatedPlaces") -> "StatedPlaces":
        return StatedPlaces(
            self.places | other.places,
            self.items | other.items,
            self.lists | other.lists,
            self.ordered | other.ordered,
            self.consequences | other.consequences,
            tuple(dict.fromkeys((*self.renames, *other.renames))),
            {**self.fills, **other.fills},
            self.removed | other.removed,
            self.emptied | other.emptied,
            self.unplaced | other.unplaced,
            {**self.keyed, **other.keyed},
            {
                path: (*self.unkeyed.get(path, ()), *other.unkeyed.get(path, ()))
                for path in {**self.unkeyed, **other.unkeyed}
            },
            self.new_items | other.new_items,
            self.merged | other.merged,
            (*self.chosen, *other.chosen),
            self.scope,
            self.selecting | other.selecting,
            self.selectors | other.selectors,
            self.unpositioned | other.unpositioned,
            self.list_values | other.list_values,
        )

    def says(self, path: Path) -> bool:
        """Whether the path is at or under a place or a consequence, fills aside."""
        return any(
            (at := _prefix(path, end)) in self.places or at in self.consequences
            for end in _ends(path)
        )

    def states(self, path: Path) -> bool:
        """Whether the path is at or under a place, a consequence or a fill."""
        return self.says(path) or any(
            _prefix(path, end) in self.fills for end in _ends(path)
        )

    def holds(self, edit: Edit, owns: Owns = ()) -> bool:
        """Whether the statement accounts for the edit."""
        if any(covers(pattern, edit.path) for pattern in owns):
            return True
        return any(
            self._holds(replace(edit, path=path)) for path in self._read(edit.path)
        )

    def unheld(self, edits: Iterable[Edit], owns: Owns = ()) -> list[Edit]:
        """The edits the statement does not account for, each unkeyed add once."""
        left = {path: list(bodies) for path, bodies in self.unkeyed.items()}
        bare = replace(self, unkeyed={})
        found: list[Edit] = []
        for edit in edits:
            if not self.holds(edit, owns):
                found.append(edit)
            elif isinstance(edit, Add) and not bare.holds(edit, owns):
                bodies = left.get(edit.path, [])
                body = next((b for b in bodies if _carries(edit.item, b)), None)
                if body is None:
                    found.append(edit)
                else:
                    bodies.remove(body)
        return found

    def _read(self, path: Path) -> list[Path]:
        found = [path]
        for new, stored in self.renames:
            size = len(new.steps)
            if path.steps[:size] == new.steps:
                found.append(Path((*stored.steps, *path.steps[size:])))
        return found

    def _holds(self, edit: Edit) -> bool:
        if self.states(edit.path) or self._empties(edit):
            return True
        match edit:
            case Add(path=path, item=item):
                return path in self.lists or self._added(path, item)
            case Move(path=path) | Remove(path=path):
                return self._in_list(edit, path)
            case Replace(path=path, before=before, after=after):
                return all(self.states(p) for p in _changed(path, before, after))
            case Set(path=path, before=before, after=after):
                return self._set(path, before, after)

    def _empties(self, edit: Edit) -> bool:
        for path in self.emptied:
            if not _under(path, edit.path):
                continue
            match edit:
                case Remove():
                    return True
                case Set(after=after) | Replace(after=after):
                    if isinstance(after, Absent) or (edit.path == path and after == {}):
                        return True
                case _:
                    pass
        return False

    def _added(self, path: Path, item: Json) -> bool:
        place = self.keyed.get(path)
        key = None if place is None else key_of(place, item, self.scope)
        if key is None:
            return any(_carries(item, body) for body in self.unkeyed.get(path, ()))
        return path.child(ItemStep(key)) in self.new_items

    def _in_list(self, edit: Move | Remove, path: Path) -> bool:
        above = _parent(path)
        if above in self.lists or self.states(above):
            return True
        if isinstance(edit, Move):
            return above in self.ordered
        return path in self.removed

    def _set(self, path: Path, before: Value, after: Value) -> bool:
        gone = isinstance(before, Absent) or isinstance(after, Absent)
        if gone and path in self.removed:
            return True
        if is_dict(before) or not is_dict(after):
            return False
        return all(self._leaf(*leaf) for leaf in _leaves(path, after))

    def _leaf(self, path: Path, value: Json) -> bool:
        if self.states(path):
            return True
        return value == {} and any(_under(path, p) for p in self.places)


def _carries(item: Json, body: Json) -> bool:
    if is_dict(body):
        return is_dict(item) and all(
            key in item and _carries(item[key], value) for key, value in body.items()
        )
    return item == body


def _ends(path: Path) -> range:
    return range(len(path.steps) + 1)


def _prefix(path: Path, end: int) -> Path:
    return Path(path.steps[:end])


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


def _changed(path: Path, before: Value, after: Value) -> list[Path]:
    if not (is_dict(before) and is_dict(after)):
        return [] if before == after else [path]
    return [
        changed
        for key in dict.fromkeys((*before, *after))
        for changed in _changed(
            path.child(FieldStep(key)), before.get(key, ABSENT), after.get(key, ABSENT)
        )
    ]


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


def _kind(place: Place, statement: Statement, held: Value) -> Node | None:
    if not isinstance(place.node, Union) or not is_dict(held):
        return None
    value = unparse(statement)
    moved = kind_change(place, value, held) if is_dict(value) else None
    found = variant(place, held) if moved is None else moved
    return None if found is None else found.node


def _list_kind_moves(place: Place, node: Node, held: Value) -> bool:
    if not isinstance(place.node, Union) or not is_list(held):
        return False
    found = variant(place, held)
    return found is None or found.node != node


def _rekinded(place: Place, statement: Statement, held: Value) -> bool:
    if not isinstance(statement, Fields | Choice) or not is_dict(held):
        return False
    value = unparse(statement)
    return is_dict(value) and kind_change(place, value, held) is not None


def _object(place: Place, fields: Fields) -> Object | None:
    objects = node_objects(place.node)
    if not objects:
        return None
    keys = [s.key for s in fields.stated if isinstance(s, Stated)]
    return max(objects, key=lambda o: sum(k in o.by_wire_or_key for k in keys))


def _by_index(at: Place, stored: list[Json], given: list[Json], scope: Scope) -> bool:
    if not isinstance(at.node, List) or not node_objects(at.node.item):
        return False
    identity = at.node.identity
    if isinstance(identity, Keyed):
        return True
    return isinstance(identity, Positional | ByValue) and not any(
        alt_of(at, item, scope) is not None for item in (*stored, *given)
    )


def _diffed_alike(
    at: Place,
    lists: tuple[list[Json], list[Json]],
    paired: dict[int, int],
    scope: Scope,
) -> bool:
    stored, given = lists
    if isinstance(cast("List", at.node).identity, Keyed):
        return True
    after = [
        given[j] if (i := paired.get(j)) is None else _over(stored[i], given[j])
        for j in range(len(given))
    ]
    matching = pair_items(at, stored, after, scope)
    return not matching.whole and all(paired.get(j) == i for i, j in matching.pairs)


@dataclass(slots=True)
class _Walk:
    scope: Scope
    following: bool = True
    places: set[Path] = field(default_factory=set[Path])
    items: set[Path] = field(default_factory=set[Path])
    lists: set[Path] = field(default_factory=set[Path])
    ordered: set[Path] = field(default_factory=set[Path])
    consequences: set[Path] = field(default_factory=set[Path])
    renames: list[tuple[Path, Path]] = field(default_factory=list[tuple[Path, Path]])
    fills: dict[Path, Json] = field(default_factory=dict[Path, Json])
    removed: set[Path] = field(default_factory=set[Path])
    emptied: set[Path] = field(default_factory=set[Path])
    unplaced: set[Path] = field(default_factory=set[Path])
    keyed: dict[Path, Place] = field(default_factory=dict[Path, Place])
    unkeyed: dict[Path, tuple[Json, ...]] = field(
        default_factory=dict[Path, tuple[Json, ...]]
    )
    new_items: set[Path] = field(default_factory=set[Path])
    merged: set[Path] = field(default_factory=set[Path])
    chosen: list[ChoiceStated] = field(default_factory=list[ChoiceStated])
    selecting: set[Path] = field(default_factory=set[Path])
    selectors: set[Path] = field(default_factory=set[Path])
    unpositioned: set[Path] = field(default_factory=set[Path])
    list_values: set[Path] = field(default_factory=set[Path])
    indexes: dict[Path, tuple[int, ListKeys]] = field(
        default_factory=dict[Path, tuple[int, ListKeys]]
    )

    def found(self) -> StatedPlaces:
        return StatedPlaces(
            frozenset(self.places),
            frozenset(self.items),
            frozenset(self.lists),
            frozenset(self.ordered),
            frozenset(self.consequences),
            tuple(dict.fromkeys(self.renames)),
            dict(self.fills),
            frozenset(self.removed),
            frozenset(self.emptied),
            frozenset(self.unplaced),
            dict(self.keyed),
            dict(self.unkeyed),
            frozenset(self.new_items),
            frozenset(self.merged),
            tuple(self.chosen),
            self.scope,
            frozenset(self.selecting),
            frozenset(self.selectors),
            frozenset(self.unpositioned),
            frozenset(self.list_values),
        )

    def index(self, at: Place, stored: list[Json]) -> ListKeys:
        known = self.indexes.get(at.path)
        if known is not None and known[0] == id(stored):
            return known[1]
        keys = ListKeys(at, stored, self.scope)
        self.indexes[at.path] = (id(stored), keys)
        return keys

    def step(self, at: Place, stored: list[Json], index: int) -> ItemStep | AtStep:
        return self.index(at, stored).step(stored, index)

    def select(self, at: Place, stored: list[Json], text: str) -> tuple[int, ...]:
        return self.index(at, stored).selection(stored, text).positions

    def statement(self, place: Place, statement: Statement, held: Value) -> None:
        if _created(statement, held) or _rekinded(place, statement, held):
            self.places.add(place.path)
        match statement:
            case Fields(exact=True):
                self.places.add(place.path)
                self.fields(place, statement, held)
            case Fields():
                self.merged.add(place.path)
                self.fields(place, statement, held)
            case Items(node=node):
                self.list_items(Place(place.path, node, place.field), statement, held)
            case Entries(node=node):
                self.entries(Place(place.path, node, place.field), statement, held)
            case Choice():
                self.choice(place, statement, held)
            case Exact(node=node) if not _list_kind_moves(place, node, held):
                self.list_value(Place(place.path, node, place.field), statement, held)
            case _:
                self.places.add(place.path)

    def choice(self, place: Place, choice: Choice, held: Value) -> None:
        kind = _kind(place, choice, held)
        if kind not in {node for node, _ in choice.readings}:
            kind = None
        for node, read in choice.readings:
            if kind is None or node == kind:
                self.statement(Place(place.path, node, place.field), read, held)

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
        if not self.following:
            return
        if choices.chosen_of(here, self.scope, recognized):
            self.chosen.append(ChoiceStated(here, recognized, held))
        reach = choices.reach(here, self.scope, recognized, held)
        self.consequences.update(reach.places)
        self.fills.update(reach.fills)
        self.emptied.update(reach.emptied)
        self.consequences.update(_following(here, obj, named))

    def list_value(self, at: Place, exact: Exact, held: Value) -> None:
        self.list_values.add(at.path)
        stored = held if is_list(held) else []
        given = [unparse(item) for item in exact.items]
        if not _by_index(at, stored, given, self.scope):
            self.places.add(at.path)
            return
        matching = pair_document(at, stored, given, self.scope)
        paired = {j: i for i, j in matching.pairs}
        wired = [wire_json(item) for item in exact.items]
        if not _diffed_alike(at, (stored, wired), paired, self.scope):
            self.places.add(at.path)
            return
        self.lists.add(at.path)
        keys = ListKeys(at, given, self.scope)
        for index, item in enumerate(exact.items):
            was = paired.get(index)
            if was is None:
                path = at.path.child(keys.step(given, index))
                self.places.add(path)
                self.item_at(at, path)
                continue
            here = item_place(at, self.step(at, stored, was))
            self.item_at(at, here.path)
            self.statement(here, item, stored[was])
            self.renamed(at, here, stored[was], given[index])

    def item_at(self, at: Place, path: Path) -> None:
        self.items.add(path)
        if selects_record(at):
            self.selecting.add(path)
        for chain in selector_fields(at):
            self.selectors.add(Path((*path.steps, *(FieldStep(f.wire) for f in chain))))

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
        found = () if entry.new else self.paired(at, stored, entry)
        if entry.op == "add" or len(found) != 1:
            self.added(at, entry)
            return
        index = found[0]
        here = item_place(at, self.step(at, stored, index))
        self.item_at(at, here.path)
        if entry.op == "delete":
            self.removed.add(here.path)
        if entry.op == "delete" or entry.body is None:
            return
        if entry.op == "replace":
            self.places.add(here.path)
        body = entry.body
        if entry.selector.key is not None and not self.select(
            at, stored, entry.selector.text
        ):
            parts = key_parts(entry.selector.key)
            body = keyed(at, body, parts, None, entry.path)
        self.statement(here, body, stored[index])
        self.renamed(at, here, stored[index], unparse(body))

    def paired(
        self, at: Place, stored: list[Json], entry: ItemStatement
    ) -> tuple[int, ...]:
        found = self.select(at, stored, entry.selector.text)
        if found or entry.op in {"add", "delete"} or entry.body is None:
            return found
        ids = by_lasting_id(at, stored, wire_json(entry.body), self.scope)
        if ids:
            return ids
        if not entry.was:
            return found
        former = by_former_name(at, stored, entry.was, self.scope)
        return tuple(dict.fromkeys(index for _, index in former))

    def added(self, at: Place, entry: ItemStatement) -> None:
        self.ordered.add(at.path)
        if not entry.places:
            self.unplaced.add(at.path)
        body = {} if entry.body is None else unparse(entry.body)
        key = key_of(at, body, self.scope) or entry.selector.key
        step = selector_step(entry.selector.text) if key is None else ItemStep(key)
        path = at.path.child(step)
        self.places.add(path)
        self.item_at(at, path)
        self.new_items.add(path)
        if entry.position is None:
            self.unpositioned.add(path)
        self.removed.add(path)
        self.keyed.setdefault(at.path, at)
        if key is None:
            given = {} if entry.body is None else wire_json(entry.body)
            self.unkeyed[at.path] = (*self.unkeyed.get(at.path, ()), given)

    def renamed(self, at: Place, here: Place, stored: Json, given: Json) -> None:
        was = key_of(at, stored, self.scope)
        key = key_of(at, _over(stored, given), self.scope)
        if key is None or (was is not None and key_text(key) == key_text(was)):
            return
        new = at.path.child(ItemStep(key))
        self.items.add(new)
        self.new_items.add(new)
        self.removed.add(here.path)
        self.ordered.add(at.path)
        self.keyed.setdefault(at.path, at)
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
            if entry.op == "delete":
                self.removed.add(here.path)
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


def places_at(
    place: Place, statement: Statement, held: Value, scope: Scope
) -> frozenset[Path]:
    """The places alone that a statement at a place states, with no consequences."""
    walk = _Walk(scope, following=False)
    walk.statement(place, statement, held)
    return frozenset(walk.places)
