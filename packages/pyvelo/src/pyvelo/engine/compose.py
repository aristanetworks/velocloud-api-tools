from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import NoReturn, cast

from pyvelo.engine import layers, legacy
from pyvelo.engine.grammar import (
    entry_step,
    key_parts,
    keyed,
    keyed_body,
    node_objects,
    node_variants,
    parse,
    parse_at,
    parse_value,
    salvaged,
    selector_step,
    selects_items,
    unparse,
)
from pyvelo.engine.json import (
    Json,
    copy_json,
    is_dict,
    same_json,
)
from pyvelo.engine.normalize import (
    own_order,
)
from pyvelo.engine.pairing import (
    alt_of,
    key_fields,
    key_of,
    pair_document,
    position_of,
    select_all,
    written_key,
)
from pyvelo.engine.parsed import (
    Choice,
    Entries,
    EntryStatement,
    Exact,
    Fields,
    Given,
    Items,
    ItemStatement,
    Mask,
    Null,
    Parsed,
    Pin,
    Position,
    Refused,
    Stated,
    Statement,
    is_new,
)
from pyvelo.engine.paths import (
    AtStep,
    FieldStep,
    Path,
    PathError,
    render,
)
from pyvelo.engine.places import (
    Place,
    entry_place,
    field_place,
    item_place,
    root_place,
)
from pyvelo.engine.places import variant as place_variant
from pyvelo.engine.reading import To, field_changed, place_slot
from pyvelo.engine.records import UNSCOPED, DocumentError
from pyvelo.engine.schema import (
    ByValue,
    Field,
    Group,
    Keyed,
    List,
    Map,
    Object,
    Positional,
    Tag,
    Union,
)
from pyvelo.engine.text import KeyScalar, key_text

type _Value = Given | Null | Mask | Pin | Fields | Choice | Exact | Items | Entries

type _Mapping = Fields | Items | Entries | Choice

type _Held = dict[str, Stated | Refused]


def _object_at(here: Place, p: dict[str, Json], q: dict[str, Json]) -> Place:
    if not isinstance(here.node, Union):
        return here
    merged = {**p, **q}
    picked = place_variant(here, merged)
    if (
        picked is not None
        and isinstance(picked.node, Object)
        and all(key in picked.node.by_wire_or_key for key in merged)
    ):
        return picked
    best = max(
        node_objects(here.node),
        key=lambda obj: sum(key in obj.by_wire_or_key for key in merged),
    )
    return Place(here.path, best, here.field)


def _kind_change(tag: Tag | None, p: dict[str, Json], q: dict[str, Json]) -> bool:
    if tag is None:
        return False
    was, now = tag.read(p), tag.read({**p, **q})
    return was is not None and now is not None and was != now


def _retagged(tag: Tag | None, p: dict[str, Json], q: dict[str, Json]) -> bool:
    return (
        tag is not None
        and tag.field is not None
        and tag.field in q
        and tag.read(p) is None
    )


def _token(at: Place, selector: str) -> str:
    if is_new(selector) or position_of(selector) is not None:
        return selector
    written = written_key(at, selector)
    return selector if written is None else key_text(written)


def _same_item(at: Place, a: str, b: str) -> bool:
    if is_new(a) or is_new(b):
        return False
    return _token(at, a) == _token(at, b)


def _renamed(at: Place, selector: str, body: Json) -> str | None:
    chains = key_fields(at)
    written = written_key(at, selector)
    if (
        chains is None
        or written is None
        or position_of(selector) is not None
        or not is_dict(body)
    ):
        return None
    filled = keyed_body(
        at.path, body, chains, key_parts(written), fold=False, keep=True
    )
    new = key_of(at, filled, UNSCOPED)
    if new is None or key_text(new) == key_text(written):
        return None
    return key_text(new)


def _fresh(selector: str, taken: Mapping[str, object]) -> str:
    found, count = selector, 0
    while found in taken:
        count += 1
        found = f"{selector}~{count}"
    return found


def _wire_text(path: Path, root: Object) -> str:
    for end in range(len(path.steps), -1, -1):
        try:
            return render(Path(path.steps[:end]), root, "wire")
        except PathError:
            continue
    return ""


def _raised(refused: Refused, at: Path) -> DocumentError:
    return DocumentError(at, refused.rule, dict(refused.data))


def _repath(statement: _Value, path: Path) -> _Value:  # noqa: PLR0911 (a case per kind)
    match statement:
        case Given() | Null() | Mask():
            return replace(statement, path=path)
        case Pin(value=inner):
            return Pin(
                path, inner if isinstance(inner, Refused) else _repath(inner, path)
            )
        case Fields(stated=stated):
            return Fields(
                path,
                tuple(
                    entry
                    if isinstance(entry, Refused)
                    else _restated(entry, path.child(FieldStep(entry.field.wire)))
                    for entry in stated
                ),
            )
        case Choice(readings=readings):
            return Choice(
                path,
                tuple(
                    (node, read if isinstance(read, Refused) else _repath(read, path))
                    for node, read in readings
                ),
            )
        case Exact(node=node, items=items):
            return Exact(
                path,
                node,
                tuple(
                    item
                    if isinstance(item, Refused)
                    else _repath(item, path.child(AtStep(j)))
                    for j, item in enumerate(items)
                ),
            )
        case Items(node=node, entries=entries):
            return Items(
                path,
                node,
                tuple(
                    entry
                    if isinstance(entry, Refused)
                    else _reitem(entry, path.child(selector_step(entry.selector)))
                    for entry in entries
                ),
            )
        case Entries(node=node, entries=entries):
            return Entries(
                path,
                node,
                tuple(
                    entry
                    if isinstance(entry, Refused)
                    else _reentry(entry, path.child(entry_step(node, entry.key)))
                    for entry in entries
                ),
            )


def _restated(entry: Stated, path: Path) -> Stated:
    value = entry.value
    if isinstance(value, Refused):
        return entry
    return Stated(entry.key, entry.field, _repath(value, path))


def _reitem(entry: ItemStatement, path: Path) -> ItemStatement:
    body = entry.body
    if body is None or isinstance(body, Refused):
        return replace(entry, path=path)
    return replace(entry, path=path, body=_repath(body, path))


def _reentry(entry: EntryStatement, path: Path) -> EntryStatement:
    body = entry.body
    if body is None or isinstance(body, Refused):
        return replace(entry, path=path)
    return replace(entry, path=path, body=_repath(body, path))


def _seen(statement: Statement, at: Path) -> _Value:
    if isinstance(statement, Refused):
        raise _raised(statement, at)
    return statement


def _body(entry: ItemStatement | EntryStatement) -> _Value:
    return _seen(cast("Statement", entry.body), entry.path)


def _item(exact: Exact, index: int) -> _Value:
    return _seen(exact.items[index], exact.path.child(AtStep(index)))


def _key(entry: ItemStatement | EntryStatement | Refused) -> str:
    return (
        entry.selector if isinstance(entry, ItemStatement) else cast("str", entry.key)
    )


def _json(statement: Statement | Stated) -> Json:
    return unparse(statement.value if isinstance(statement, Stated) else statement)


def _held(fields: Fields) -> _Held:
    return {cast("str", entry.key): entry for entry in fields.stated}


def _value(at: Place, named: Field, entry: Stated | Refused, within: Path) -> Statement:
    if isinstance(entry, Stated):
        return entry.value
    here = field_place(at, named)
    there = Place(within.child(FieldStep(named.wire)), here.node, here.field)
    return parse_at(there, entry.source, None)


def _as[S: Fields | Items | Entries | Exact](
    at: Place, statement: _Value, kind: type[S]
) -> S:
    path, read = statement.path, cast("Statement", statement)
    if isinstance(statement, Choice):
        read = next((r for node, r in statement.readings if node is at.node), statement)
    if isinstance(read, kind) and (isinstance(read, Fields) or read.node is at.node):
        return read
    return cast("S", parse_value(Place(path, at.node, at.field), unparse(read), None))


def _read_as(
    here: Place, statement: _Mapping, under: _Value | None
) -> tuple[Place, _Mapping]:
    match statement:
        case Items(node=node) | Entries(node=node):
            return Place(here.path, node, here.field), statement
        case Fields():
            return here, statement
        case Choice():
            value = cast("dict[str, Json]", unparse(statement))
            node = here.node
            if node_objects(node):
                picked = place_variant(here, value)
                if not (
                    isinstance(node, Union)
                    and isinstance(under, Exact)
                    and selects_items(node, picked, value)
                ):
                    return here, statement
            for choice in node_variants(node):
                at = Place(here.path, choice, here.field)
                if isinstance(choice, List):
                    return at, _as(at, statement, Items)
                if isinstance(choice, Map) and node_objects(choice.value):
                    return at, _as(at, statement, Entries)
            return here, statement


def _kind(statement: _Value) -> type[object]:
    return Fields if isinstance(statement, Choice) else type(statement)


def _readings(here: Place, p: _Value, q: _Value) -> tuple[Place, _Value, _Value] | None:
    if isinstance(q, Exact):
        node = next((n for n in node_variants(here.node) if isinstance(n, List)), None)
        if (
            node is None
            or not isinstance(node.identity, Keyed | Positional | ByValue)
            or not node_objects(node.item)
        ):
            return None
        at = Place(here.path, node, here.field)
        if isinstance(p, Fields | Items | Entries | Choice):
            p = _read_as(here, p, None)[1]
        return at, _as(at, p, Exact) if isinstance(p, Exact) else p, _as(at, q, Exact)
    if not isinstance(q, Fields | Items | Entries | Choice):
        return None
    at, read = _read_as(here, q, p)
    if isinstance(read, Fields | Choice):
        return here, p, q
    if isinstance(p, Exact) and isinstance(read, Items):
        p = _as(at, p, Exact)
    elif isinstance(p, Fields | Items | Entries | Choice):
        p = _as(at, p, type(read))
    return at, p, read


def _reorders(items: Items) -> bool:
    return any(
        is_new(_key(entry)) or is_dict(entry.source)
        if isinstance(entry, Refused)
        else entry.places or entry.op == "delete"
        for entry in items.entries
    )


def _flag_off_beside_change(obj: Object, flagged: _Held, other: _Held) -> bool:
    flags = {f.wire for f in legacy.flag_fields(obj)}
    if not flags:
        return False

    def wire(key: str) -> str:
        named = obj.by_key(key)
        return key if named is None else named.wire

    return any(
        wire(key) in flags and _json(entry) is not True
        for key, entry in flagged.items()
    ) and any(wire(key) not in flags for key in other)


def _governed_change(within: Place, named: Field, a: Statement, b: Statement) -> bool:
    return field_changed(
        within, named, {named.wire: unparse(a)}, {named.wire: unparse(b)}, UNSCOPED
    )


def _positional(at: Place) -> bool:
    return isinstance(at.node, List) and isinstance(at.node.identity, Positional)


def _may_pair(at: Place, item: Json) -> bool:
    node = at.node
    if not isinstance(node, List) or isinstance(node.identity, Positional):
        return True
    if isinstance(node.identity, Keyed):
        return (
            key_of(at, item, UNSCOPED) is not None
            or alt_of(at, item, UNSCOPED) is not None
        )
    return False


def _anchor_slot(
    at: Place, values: dict[int, Statement], order: list[int], text: str
) -> int | None:
    slots = [slot for slot in sorted(values) if slot in order]
    found = select_all(at, [unparse(values[slot]) for slot in slots], text, UNSCOPED)
    return slots[found[0]] if len(found) == 1 else None


def _renamed_anchor(
    at: Place, entry: ItemStatement, renamed: Mapping[str, str]
) -> ItemStatement:
    anchor = entry.anchor
    if anchor is None or _token(at, anchor) not in renamed:
        return entry
    moved = replace(
        cast("Position", entry.position), anchor=renamed[_token(at, anchor)]
    )
    return replace(entry, position=moved)


@dataclass(slots=True)
class _Worked:
    p: Exact
    given: list[Json]
    values: dict[int, Statement]
    added: list[int] = field(default_factory=list[int])
    deleted: set[int] = field(default_factory=set[int])
    moves: list[tuple[int, Position | Refused, Path]] = field(
        default_factory=list[tuple[int, Position | Refused, Path]]
    )


def _new_name(at: Place, entry: ItemStatement) -> str | None:
    if entry.op == "delete":
        return None
    return _renamed(at, entry.selector, unparse(_body(entry)))


@dataclass(slots=True)
class _Merged:
    p: Items
    entries: dict[str, ItemStatement] = field(default_factory=dict[str, ItemStatement])
    later: dict[str, ItemStatement] = field(default_factory=dict[str, ItemStatement])
    renamed: dict[str, str] = field(default_factory=dict[str, str])
    away: dict[str, str] = field(default_factory=dict[str, str])

    def renames(self, at: Place) -> None:
        for entry in self.p.entries:
            if isinstance(entry, Refused):
                raise _raised(entry, self.p.path.child(selector_step(_key(entry))))
            self.entries[entry.selector] = entry
            new = _new_name(at, entry)
            if new is not None:
                self.renamed[new] = entry.selector
                self.away[_token(at, entry.selector)] = entry.selector


def _kept(obj: Object, first: _Held, *, retagged: bool) -> tuple[_Held, dict[str, str]]:
    out: _Held = {}
    held: dict[str, str] = {}
    for key, entry in first.items():
        named = obj.by_key(key)
        if named is not None:
            held[named.wire] = key
        if named is not None or not retagged:
            out[key] = entry
    return out, held


def _found_in(
    at: Place, entry: ItemStatement, given: list[Json]
) -> tuple[tuple[int, ...], bool]:
    new = _new_name(at, entry)
    found = select_all(at, given, entry.selector if new is None else new, UNSCOPED)
    return found, entry.op == "delete" or new is not None or len(found) > 1


def _members(obj: Object, group: Group, doc: Mapping[str, object]) -> list[str]:
    wires = {obj.field(attr).wire for attr in group.members}
    return [k for k in doc if (n := obj.by_key(k)) is not None and n.wire in wires]


@dataclass(slots=True)
class _Composer:
    root: Object
    inheritable: int = 0
    disagreed: bool = False
    built: int = 0

    def replaced[S: Statement | Stated](self, p: Statement | Stated, q: S) -> S:
        if self.inheritable and not same_json(_json(p), _json(q)):
            self.disagreed = True
        return q

    def refuse(self, at: Path, first: Path) -> DocumentError:
        return DocumentError(at, "compose", {"first": _wire_text(first, self.root)})

    def value(self, here: Place, p: _Value, q: _Value) -> _Value:
        if isinstance(q, Mask):
            return p
        p_value = _seen(p.value, p.path) if isinstance(p, Pin) else p
        q_value = _seen(q.value, q.path) if isinstance(q, Pin) else q
        if isinstance(q, Null):
            return _repath(self.replaced(p_value, q), p.path)
        inner = self.inner(here, p_value, q_value)
        pinned = isinstance(p, Pin) or isinstance(q, Pin)
        return _repath(Pin(p.path, inner) if pinned else inner, p.path)

    def into_built(self, here: Place, p: _Value, q: _Value) -> _Value:
        self.built += 1
        try:
            return self.value(here, p, q)
        finally:
            self.built -= 1

    def field(
        self,
        at: tuple[Place, Field],
        first: tuple[Statement, Path],
        then: tuple[Statement, Path],
        *,
        governed: bool,
    ) -> _Value:
        within, named = at
        inherits = layers.kind(named) == "inheritable"
        if inherits:  # an inheritable field refuses q's faulty value before p's
            _ = _seen(*then)
        p, q = _seen(*first), _seen(*then)
        here = field_place(within, named)
        merged = (self.inherited if inherits else self.value)(here, p, q)
        if governed and self.flag_lost(at, p, q, merged):
            raise self.refuse(then[1], first[1])
        return merged

    def flag_lost(
        self, at: tuple[Place, Field], p: _Value, q: _Value, merged: _Value
    ) -> bool:
        within, named = at
        if self.built:
            return _governed_change(within, named, p, merged)
        here = field_place(within, named)
        try:
            back = _Composer(self.root, self.inheritable).value(here, q, p)
        except DocumentError:
            return True
        return _governed_change(within, named, back, merged)

    def inherited(self, here: Place, p: _Value, q: _Value) -> _Value:
        if isinstance(p, Null) and not isinstance(q, Null | Pin):
            raise self.refuse(q.path, p.path)
        outer, self.disagreed = self.disagreed, False
        self.inheritable += 1
        try:
            found = self.value(here, p, q)
        finally:
            self.inheritable -= 1
        disagreed, self.disagreed = self.disagreed, outer or self.disagreed
        if not disagreed or isinstance(found, Null | Pin):
            return found
        return Pin(here.path, found)

    def inner(self, here: Place, p: _Value, q: _Value) -> _Value:
        read = _readings(here, p, q)
        if read is None:
            return self.replaced(p, q)
        at, first, then = read
        rule = _RULES.get((_kind(first), _kind(then)), _Composer.mismatched)
        return rule(self, at, first, then)

    def mismatched(self, _: Place, p: _Value, q: _Value) -> NoReturn:
        raise self.refuse(q.path, p.path)

    def object(self, here: Place, p: _Mapping, q: _Mapping) -> Fields:
        chosen, retagged = here, False
        if isinstance(here.node, Union):
            pj = cast("dict[str, Json]", unparse(p))
            qj = cast("dict[str, Json]", unparse(q))
            if _kind_change(here.node.tag, pj, qj):
                raise self.refuse(q.path, p.path)
            chosen = _object_at(here, pj, qj)
            retagged = _retagged(here.node.tag, pj, qj)
        pf, qf = _as(chosen, p, Fields), _as(chosen, q, Fields)
        obj = cast("Object", chosen.node)
        first, then = _held(pf), _held(qf)
        if _flag_off_beside_change(obj, first, then) or _flag_off_beside_change(
            obj, then, first
        ):
            raise self.refuse(qf.path, pf.path)
        governed = layers.governed(obj) if legacy.flag_fields(obj) else ()
        out, held = _kept(obj, first, retagged=retagged)
        for key, entry in then.items():
            named = obj.by_key(key)
            mine = None if named is None else held.get(named.wire)
            if named is None or mine is None:
                if named is None and key in first:
                    out[key] = self.replaced(first[key], entry)
                    continue
                if named is not None and self.built:
                    self.check_new(
                        (chosen, named),
                        entry,
                        (pf.path, qf.path),
                        governed=named in governed,
                    )
                out[key] = entry
                continue
            step = FieldStep(named.wire)
            merged = self.field(
                (chosen, named),
                (_value(chosen, named, first[mine], pf.path), pf.path.child(step)),
                (_value(chosen, named, entry, qf.path), qf.path.child(step)),
                governed=named in governed,
            )
            out[mine] = Stated(mine, named, merged)
        self.groups(chosen, (first, pf.path), (then, qf.path), out)
        return Fields(here.path, tuple(out.values()))

    def check_new(
        self,
        at: tuple[Place, Field],
        q: Stated | Refused,
        paths: tuple[Path, Path],
        *,
        governed: bool,
    ) -> None:
        within, named = at
        pp, qp = paths
        value = _json(q)
        new = governed and field_changed(
            within, named, {}, {named.wire: value}, UNSCOPED
        )
        if new or layers.holds_flags(field_place(within, named), value):
            raise self.refuse(qp.child(FieldStep(named.wire)), pp)

    def groups(
        self,
        at: Place,
        first: tuple[_Held, Path],
        then: tuple[_Held, Path],
        out: _Held,
    ) -> None:
        (p, pp), (q, qp) = first, then
        obj = cast("Object", at.node)
        for group in obj.groups:
            stated = _members(obj, group, q)
            if any(_json(q[key]) is None for key in stated):
                for key in _members(obj, group, out):
                    named = cast("Field", obj.by_key(key))
                    gone = Null(at.path.child(FieldStep(named.wire)), None)
                    out[key] = Stated(key, named, gone)
            elif stated and any(
                _json(p[key]) is None for key in _members(obj, group, p)
            ):
                wire = cast("Field", obj.by_key(stated[0])).wire
                raise self.refuse(qp.child(FieldStep(wire)), pp)

    def lists(self, at: Place, p: Exact, q: Exact) -> Exact:
        given = [unparse(item) for item in q.items]
        found = pair_document(at, [unparse(item) for item in p.items], given, UNSCOPED)
        paired = {j: i for i, j in found.pairs}
        out: list[Statement] = []
        for j, item in enumerate(q.items):
            i = paired.get(j)
            if i is not None:
                here = item_place(at, AtStep(j))
                out.append(self.into_built(here, _item(p, i), _item(q, j)))
            elif _may_pair(at, given[j]):
                raise self.refuse(q.path.child(AtStep(j)), p.path)
            else:
                out.append(item)
        return Exact(at.path, cast("List", at.node), tuple(out))

    def operations_then_list(self, at: Place, p: Items, q: Exact) -> Exact:
        if _positional(at) and _reorders(p):
            raise self.refuse(q.path, p.path)
        given = [unparse(item) for item in q.items]
        out = list(q.items)
        for entry in p.entries:
            where = p.path.child(selector_step(_key(entry)))
            if isinstance(entry, Refused):
                raise _raised(entry, where)
            if entry.new:
                continue
            if position_of(entry.selector) is not None:
                raise self.refuse(q.path, where)
            found, missing = _found_in(at, entry, given)
            if missing:
                if found:
                    raise self.refuse(q.path.child(AtStep(found[0])), where)
                continue
            if found and self.pairs(at, entry, given[found[0]], q.path):
                out[found[0]] = self.over_item(at, entry, q, found[0])
        return Exact(at.path, cast("List", at.node), tuple(out))

    def over_item(self, at: Place, entry: ItemStatement, q: Exact, j: int) -> _Value:
        here, body = item_place(at, AtStep(j)), _body(entry)
        if entry.op != "add" and layers.holds_flags(here, unparse(body)):
            raise self.refuse(q.path.child(AtStep(j)), entry.path)
        return self.into_built(here, body, _item(q, j))

    def pairs(self, at: Place, entry: ItemStatement, item: Json, qp: Path) -> bool:
        alt = alt_of(at, item, UNSCOPED)
        if alt is None:
            return True
        mine = alt_of(at, unparse(_body(entry)), UNSCOPED)
        if mine is None:
            raise self.refuse(qp, entry.path)
        return mine == alt

    def created(self, at: Place, entry: ItemStatement, pp: Path) -> _Value:
        node = cast("List", at.node)
        written = written_key(at, entry.selector)
        if written is None or position_of(entry.selector) is not None:
            raise self.refuse(entry.path, pp)
        if key_fields(at) is not None:
            fold = isinstance(node.identity, Keyed) and node.identity.fold_case
            parts = key_parts(written)
            built = keyed(at, _body(entry), parts, None, fold=fold, where=entry.path)
            return _seen(built, entry.path)
        if node_objects(node.item):
            raise self.refuse(entry.path, pp)
        if unparse(_body(entry)):
            raise DocumentError(entry.path, "directive")
        return Given(entry.path, cast("KeyScalar", written))

    def onto_list(self, at: Place, p: Exact, q: Items) -> Exact:
        node = cast("List", at.node)
        if node_objects(node.item) and _positional(at) and _reorders(q):
            raise self.refuse(q.path, p.path)
        given = [unparse(item) for item in p.items]
        work = _Worked(p, given, dict(enumerate(p.items)))
        for entry in q.entries:
            where = q.path.child(selector_step(_key(entry)))
            self.onto_item(at, work, entry, where)
        moved = {slot for slot, _, _ in work.moves}
        order = [i for i in range(len(p.items)) if i not in work.deleted]
        order.extend(slot for slot in work.added if slot not in moved)
        for slot, position, where in work.moves:
            if isinstance(position, Refused):
                raise _raised(position, where)
            text = position.anchor
            anchor = (
                None if text is None else _anchor_slot(at, work.values, order, text)
            )
            if text is not None and (anchor is None or anchor == slot):
                raise self.refuse(where, p.path)
            place_slot(order, slot, To(position.edge, anchor))
        return Exact(at.path, node, tuple(work.values[slot] for slot in order))

    def onto_item(
        self, at: Place, work: _Worked, entry: ItemStatement | Refused, where: Path
    ) -> None:
        if isinstance(entry, Refused):
            raise _raised(entry, where)
        found = (
            () if entry.new else select_all(at, work.given, entry.selector, UNSCOPED)
        )
        if len(found) > 1 or (found and entry.op == "add"):
            raise self.refuse(where, work.p.path)
        if entry.op == "delete":
            work.deleted.update(found)
            return
        if found:
            slot = found[0]
            here = item_place(at, AtStep(slot))
            work.values[slot] = self.into_built(here, _item(work.p, slot), _body(entry))
        else:
            given = _body(entry) if entry.new else self.created(at, entry, work.p.path)
            if node_objects(cast("List", at.node).item) and _may_pair(
                at, unparse(given)
            ):
                raise self.refuse(where, work.p.path)
            slot = len(work.p.items) + len(work.added)
            work.values[slot] = given
            work.added.append(slot)
        if entry.position is not None and not own_order(at):
            work.moves.append((slot, entry.position, where))

    def operations(self, at: Place, p: Items, q: Items) -> Items:
        merged = _Merged(p)
        merged.renames(at)
        for entry in q.entries:
            where = q.path.child(selector_step(_key(entry)))
            if position_of(_key(entry)) is not None and _reorders(p):
                raise self.refuse(where, p.path)
            self.merge_item(at, merged, entry, where)
        result = merged.entries | merged.later
        self.check_anchors(at, result, q.path, p.path)
        return Items(at.path, cast("List", at.node), tuple(result.values()))

    def merge_item(
        self, at: Place, merged: _Merged, entry: ItemStatement | Refused, where: Path
    ) -> None:
        if isinstance(entry, Refused):
            raise _raised(entry, where)
        entries, later = merged.entries, merged.later
        q = _renamed_anchor(at, entry, merged.renamed)
        mine = self.mine(at, merged, q.selector, where)
        if mine is None:
            if q.op == "add" and q.position is None and _reorders(merged.p):
                q = replace(q, position=Position("last", None))
            key = _fresh(q.selector, entries | later)
            later[key] = replace(q, selector=key)
            return
        p, first = entries[mine], merged.p.path.child(selector_step(mine))
        found = self.entry(at, (mine, first), p, q)
        if (
            found is not None
            and found[0] == mine
            and (q.position is None or q.op == "delete")
        ):
            entries[mine] = found[1]
            return
        del entries[mine]
        if found is None:
            return
        if any(
            (anchor := other.anchor) is not None and _same_item(at, mine, anchor)
            for other in entries.values()
        ):
            raise self.refuse(where, first)
        later[found[0]] = found[1]

    def mine(
        self, at: Place, merged: _Merged, selector: str, where: Path
    ) -> str | None:
        token = _token(at, selector)
        found = merged.renamed.get(token)
        if found is None and token in merged.away:
            away = merged.p.path.child(selector_step(merged.away[token]))
            raise self.refuse(where, away)
        if found is None:
            found = next(
                (s for s in merged.entries if _same_item(at, s, selector)), None
            )
        return found

    def entry(
        self,
        at: Place,
        item: tuple[str, Path],
        p: ItemStatement,
        q: ItemStatement,
    ) -> tuple[str, ItemStatement] | None:
        mine, first = item
        if p.op == "delete":
            if q.op != "delete":
                raise self.refuse(q.path, first)
            return mine, p
        if q.op == "delete":
            if p.op == "add" or p.new:
                return None
            return mine, ItemStatement(p.path, mine, "delete", None, None)
        here = item_place(at, selector_step(mine))
        merge = self.into_built if p.op == "add" or p.new else self.value
        body = merge(here, _body(p), _body(q))
        new = _renamed(at, mine, unparse(body))
        if new is not None and _new_name(at, p) is None:
            if p.op != "add":
                raise self.refuse(q.path, first)
            mine = new
        position = q.position if q.position is not None else p.position
        op = "add" if p.op == "add" else "merge"
        return mine, ItemStatement(p.path, mine, op, body, position)

    def check_anchors(
        self, at: Place, entries: dict[str, ItemStatement], qp: Path, pp: Path
    ) -> None:
        deleted = [s for s, entry in entries.items() if entry.op == "delete"]
        for selector, entry in entries.items():
            anchor = entry.anchor
            if anchor is not None and any(_same_item(at, d, anchor) for d in deleted):
                raise self.refuse(qp.child(selector_step(selector)), pp)

    def entries(self, at: Place, p: Entries, q: Entries) -> Entries:
        node = cast("Map", at.node)
        out = {_key(entry): entry for entry in p.entries}
        for entry in q.entries:
            key = _key(entry)
            step = entry_step(node, key)
            mine = out.get(key)
            if mine is None:
                out[key] = entry
                continue
            if isinstance(mine, Refused):
                raise _raised(mine, p.path.child(step))
            if isinstance(entry, Refused):
                raise _raised(entry, q.path.child(step))
            if mine.op == "delete":
                if entry.op != "delete":
                    raise self.refuse(entry.path, mine.path)
                continue
            if entry.op == "delete":
                out[key] = EntryStatement(mine.path, key, "delete", None)
                continue
            merge = self.into_built if mine.op == "add" else self.value
            body = merge(entry_place(at, step.key), _body(mine), _body(entry))
            out[key] = replace(mine, body=body)
        return Entries(at.path, node, tuple(out.values()))


_RULES: dict[tuple[type[object], type[object]], Callable[..., _Value]] = {
    (Fields, Fields): _Composer.object,
    (Items, Items): _Composer.operations,
    (Entries, Entries): _Composer.entries,
    (Exact, Exact): _Composer.lists,
    (Exact, Items): _Composer.onto_list,
    (Items, Exact): _Composer.operations_then_list,
}


def compose_parsed(root: Object, p: Parsed, q: Parsed) -> Parsed:
    if p.scope is not None or q.scope is not None:
        raise TypeError("composition takes documents parsed offline")
    body = _Composer(root).object(root_place(root), p.body, q.body)
    return Parsed(root, None, body)


def compose(root: Object, p: Json, q: Json) -> Json:
    first, then = parse(root, p, None), parse(root, q, None)
    return copy_json(unparse(compose_parsed(root, first, then)))


def _plain(statement: Statement, at: Path) -> _Value:
    held = _seen(statement, at)
    return _seen(held.value, at) if isinstance(held, Pin) else held


def _stated[E: ItemStatement | EntryStatement](entry: E | Refused, at: Path) -> E:
    if isinstance(entry, Refused):
        raise _raised(entry, at)
    return entry


def _read(entry: ItemStatement | Refused) -> ItemStatement:
    return salvaged(entry) if isinstance(entry, Refused) else entry


def _names(at: Place, entry: ItemStatement | Refused) -> set[str]:
    selector = _key(entry)
    if is_new(selector):
        return set()
    if isinstance(entry, Refused):
        written, plain = entry.source, not is_dict(entry.source)
    else:
        written = {} if entry.body is None else unparse(entry.body)
        plain = entry.op == "merge"
    body = written if is_dict(written) else {}
    found = {_token(at, selector)}
    for read in (key_of, alt_of):
        named = read(at, body, UNSCOPED)
        if named is not None:
            found.add(key_text(named))
    new = _renamed(at, selector, body) if plain else None
    if new is not None:
        found.add(new)
    return found


@dataclass(frozen=True, slots=True)
class _Conflicts:
    found: list[Path] = field(default_factory=list[Path])

    def value(self, here: Place, p: Statement, q: Statement, path: Path) -> None:
        first, then = _plain(p, path), _plain(q, path)
        if isinstance(first, Mask) or isinstance(then, Mask):
            return
        if isinstance(first, Fields | Items | Entries | Choice) and isinstance(
            then, Fields | Items | Entries | Choice
        ):
            (_, a), (at, b) = _read_as(here, first, None), _read_as(here, then, None)
            if _kind(a) is _kind(b):
                match b:
                    case Items():
                        self.operations(at, cast("Items", a), b, path)
                    case Entries():
                        self.entries(at, cast("Entries", a), b, path)
                    case _:
                        self.object(at, a, b, path)
                return
        if not same_json(unparse(first), unparse(then)):
            self.found.append(path)

    def object(self, here: Place, p: _Mapping, q: _Mapping, path: Path) -> None:
        chosen = here
        if isinstance(here.node, Union):
            pj = cast("dict[str, Json]", unparse(p))
            qj = cast("dict[str, Json]", unparse(q))
            if _kind_change(here.node.tag, pj, qj) or _kind_change(
                here.node.tag, qj, pj
            ):
                self.found.append(path)
                return
            chosen = _object_at(here, pj, qj)
        pf, qf = _as(chosen, p, Fields), _as(chosen, q, Fields)
        obj = cast("Object", chosen.node)
        first = _held(pf)
        held = {n.wire: key for key in first if (n := obj.by_key(key)) is not None}
        for key, entry in _held(qf).items():
            named = obj.by_key(key)
            if named is None:
                if key in first and not same_json(_json(first[key]), _json(entry)):
                    self.found.append(path.child(FieldStep(key)))
            elif named.wire in held:
                self.value(
                    field_place(chosen, named),
                    _value(chosen, named, first[held[named.wire]], pf.path),
                    _value(chosen, named, entry, qf.path),
                    path.child(FieldStep(named.wire)),
                )

    def operations(self, at: Place, p: Items, q: Items, path: Path) -> None:
        if (
            not own_order(at)
            and any(_read(e).places for e in p.entries)
            and any(_read(e).places for e in q.entries)
        ):
            self.found.append(path)
        names_p = {_key(e): _names(at, e) for e in p.entries}
        names_q = {_key(e): _names(at, e) for e in q.entries}
        for mine in p.entries:
            for theirs in q.entries:
                a, b = _key(mine), _key(theirs)
                if _same_item(at, a, b):
                    self.item(at, (mine, theirs), path)
                elif (
                    position_of(a) is not None
                    or position_of(b) is not None
                    or names_p[a] & names_q[b]
                ):
                    self.found.append(path.child(selector_step(b)))
        self.anchors(at, p, q, path)
        self.anchors(at, q, p, path)

    def item(
        self,
        at: Place,
        pair: tuple[ItemStatement | Refused, ItemStatement | Refused],
        path: Path,
    ) -> None:
        step = selector_step(_key(pair[0]))
        where = path.child(step)
        a, b = _stated(pair[0], where), _stated(pair[1], where)
        if (a.op == "delete") != (b.op == "delete"):
            self.found.append(where)
            return
        if a.position is not None and b.position is not None:
            self.found.append(where)
        if a.op != "delete":
            self.value(item_place(at, step), _body(a), _body(b), where)

    def anchors(self, at: Place, p: Items, q: Items, path: Path) -> None:
        anchors = [_read(e).anchor for e in q.entries]
        for entry in map(_read, p.entries):
            if entry.op == "delete" and any(
                a is not None and _same_item(at, entry.selector, a) for a in anchors
            ):
                self.found.append(path.child(selector_step(entry.selector)))

    def entries(self, at: Place, p: Entries, q: Entries, path: Path) -> None:
        mine = {_key(entry): entry for entry in p.entries}
        for theirs in q.entries:
            key = _key(theirs)
            if key not in mine:
                continue
            where = path.child(entry_step(q.node, key))
            a, b = _stated(mine[key], where), _stated(theirs, where)
            if (a.op == "delete") != (b.op == "delete"):
                self.found.append(where)
            elif a.op != "delete":
                self.value(entry_place(at, key), _body(a), _body(b), where)


def conflicts_parsed(root: Object, p: Parsed, q: Parsed) -> tuple[Path, ...]:
    if p.scope is not None or q.scope is not None:
        raise TypeError("conflicts take documents parsed offline")
    found = _Conflicts()
    found.object(root_place(root), p.body, q.body, Path())
    unique = dict.fromkeys(found.found)
    return tuple(sorted(unique, key=lambda path: _wire_text(path, root)))


def conflicts(root: Object, p: Json, q: Json) -> tuple[Path, ...]:
    return conflicts_parsed(root, parse(root, p, None), parse(root, q, None))
