from dataclasses import dataclass, field

from pyvelo.engine.grammar import entry_step, parse, unparse, wire_json
from pyvelo.engine.json import ABSENT, Json, Value, is_dict, is_list
from pyvelo.engine.pairing import (
    ListKeys,
    by_former_name,
    by_lasting_id,
    key_of,
    pair_document,
)
from pyvelo.engine.parsed import (
    Choice,
    Entries,
    EntryStatement,
    Exact,
    Fields,
    Items,
    ItemStatement,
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
from pyvelo.engine.schema import Keyed, List, Object

type Keys = tuple[str, ...] | None


@dataclass(slots=True)
class Names:
    items: set[Path] = field(default_factory=set[Path])
    lists: dict[Path, Keys] = field(default_factory=dict[Path, Keys])
    unplaced: set[Path] = field(default_factory=set[Path])
    deleted: set[Path] = field(default_factory=set[Path])
    whole: set[Path] = field(default_factory=set[Path])


def is_segment_entry(path: Path) -> bool:
    return len(path.steps) == 2 and path.steps[0] == FieldStep("segments")


def names_of(root: Object, document: Json, stored: Json, scope: Scope) -> Names:
    found = Names()
    _Walk(scope, found).statement(
        root_place(root), parse(root, document, None).body, stored, ()
    )
    return found


@dataclass(slots=True)
class _Walk:
    scope: Scope
    found: Names

    def statement(
        self, place: Place, statement: Statement, held: Value, keys: Keys
    ) -> None:
        match statement:
            case Fields():
                self.fields(place, statement, held, keys)
            case Choice(readings=readings):
                for node, read in readings:
                    here = Place(place.path, node, place.field)
                    self.statement(here, read, held, keys)
            case Items(node=node, entries=entries):
                at = Place(place.path, node, place.field)
                stored = held if is_list(held) else []
                for entry in entries:
                    if isinstance(entry, ItemStatement):
                        self.item(at, entry, stored, keys)
            case Exact(node=node, items=items):
                if keys is not None:
                    self.found.lists[place.path] = keys
                self.list_value(Place(place.path, node, place.field), items, held)
            case Entries(node=node):
                self.entries(
                    Place(place.path, node, place.field), statement, held, keys
                )
            case _:
                pass

    def fields(self, place: Place, fields: Fields, held: Value, keys: Keys) -> None:
        if fields.exact:
            self.found.whole.add(place.path)
        body = held if is_dict(held) else {}
        for entry in fields.stated:
            if isinstance(entry, Stated):
                here = field_place(place, entry.field)
                below = body.get(entry.field.wire, ABSENT)
                self.statement(here, entry.value, below, _more(keys, entry.key))

    def entries(self, at: Place, entries: Entries, held: Value, keys: Keys) -> None:
        body = held if is_dict(held) else {}
        for entry in entries.entries:
            if not isinstance(entry, EntryStatement):
                continue
            here = entry_place(at, entry_step(entries.node, entry.key).key)
            self.found.items.add(here.path)
            if entry.op == "delete":
                self.found.deleted.add(here.path)
            elif entry.body is not None:
                below = body.get(entry.key, ABSENT)
                self.statement(here, entry.body, below, _more(keys, entry.key))

    def item(
        self, at: Place, entry: ItemStatement, stored: list[Json], keys: Keys
    ) -> None:
        body = {} if entry.body is None else unparse(entry.body)
        index = None if entry.new or entry.op == "add" else self.find(at, stored, entry)
        if index is None:
            if entry.op != "delete" and entry.position is None:
                key = key_of(at, body, self.scope) or entry.selector.key
                if key is not None:
                    self.found.unplaced.add(at.path.child(ItemStep(key)))
            return
        keyed = ListKeys(at, stored, self.scope)
        here = item_place(at, keyed.step(stored, index))
        self.found.items.add(here.path)
        if entry.op == "delete":
            self.found.deleted.add(here.path)
        elif entry.body is not None:
            more = _more(keys, entry.selector.text)
            self.statement(here, entry.body, stored[index], more)

    def find(self, at: Place, stored: list[Json], entry: ItemStatement) -> int | None:
        keyed = ListKeys(at, stored, self.scope)
        found = keyed.selection(stored, entry.selector.text).positions
        if not found and entry.body is not None and entry.op != "delete":
            found = by_lasting_id(at, stored, wire_json(entry.body), self.scope) or ()
        if not found and entry.was:
            former = by_former_name(at, stored, entry.was, self.scope)
            found = tuple(dict.fromkeys(index for _, index in former))
        return found[0] if len(found) == 1 else None

    def list_value(self, at: Place, items: tuple[Statement, ...], held: Value) -> None:
        if not isinstance(at.node, List):
            return
        stored = held if is_list(held) else []
        given = [unparse(item) for item in items]
        keyed = ListKeys(at, stored, self.scope)
        for i, j in pair_document(at, stored, given, self.scope).pairs:
            here = item_place(at, keyed.step(stored, i))
            if isinstance(at.node.identity, Keyed):
                self.found.items.add(here.path)
            self.statement(here, items[j], stored[i], None)


def _more(keys: Keys, key: str) -> Keys:
    return None if keys is None else (*keys, key)
