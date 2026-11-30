from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import NoReturn, cast

from pyvelo.engine import choices, layers, legacy
from pyvelo.engine.grammar import (
    entry_step,
    key_parts,
    keyed,
    keyed_body,
    parse,
    parse_at,
    parse_value,
    salvaged,
    selector_at,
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
    select_all,
)
from pyvelo.engine.parsed import (
    Choice,
    Chosen,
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
    Selector,
    Stated,
    Statement,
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
    Scope,
    entry_place,
    field_place,
    item_place,
    root_place,
)
from pyvelo.engine.places import variant as place_variant
from pyvelo.engine.reading import To, field_changed, place_slot, placing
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
    module_of,
    node_objects,
    node_variants,
)
from pyvelo.engine.text import KeyScalar, key_text

type _Value = Given | Null | Mask | Pin | Fields | Choice | Exact | Items | Entries

type _Mapping = Fields | Items | Entries | Choice

type _Held = dict[str, Stated | Chosen | Refused]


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


def _renamed(at: Place, selector: Selector, body: Json) -> str | None:
    chains = key_fields(at)
    written = selector.key
    if (
        chains is None
        or written is None
        or selector.index is not None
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


def _seen(statement: Statement, at: Path) -> _Value:
    if isinstance(statement, Refused):
        raise _raised(statement, at)
    return statement


def _body(entry: ItemStatement | EntryStatement) -> _Value:
    return _seen(cast("Statement", entry.body), entry.path)


def _item(exact: Exact, index: int) -> _Value:
    return _seen(exact.items[index], exact.path.child(AtStep(index)))


def _key(entry: ItemStatement | EntryStatement | Refused) -> str:
    if isinstance(entry, ItemStatement):
        return entry.selector.text
    return cast("str", entry.key)


def _json(statement: Statement | Stated | Chosen) -> Json:
    match statement:
        case Stated(value=value):
            return unparse(value)
        case Chosen(value=value):
            return value
        case _:
            return unparse(statement)


def _held(fields: Fields) -> _Held:
    return {
        entry.name if isinstance(entry, Chosen) else cast("str", entry.key): entry
        for entry in fields.stated
    }


def _value(
    at: Place, named: Field, entry: Stated | Chosen | Refused, within: Path
) -> Statement:
    if isinstance(entry, Stated):
        return entry.value
    if isinstance(entry, Chosen):
        raise TypeError("a choice is not the value of a field")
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


def _reorders(at: Place, items: Items) -> bool:
    return any(
        _read(at, entry).new or is_dict(entry.source)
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


def _rekeyed(at: Place, was: Json, now: Json) -> bool:
    """A list value pairs by key or stored ID: a new key and no ID pairs nothing."""
    if not isinstance(at.node, List) or not isinstance(at.node.identity, Keyed):
        return False
    before = key_of(at, was, UNSCOPED)
    if before is None or alt_of(at, now, UNSCOPED) is not None:
        return False
    after = key_of(at, now, UNSCOPED)
    return after is None or key_text(after) != key_text(before)


def _anchor_slot(
    at: Place, values: dict[int, Statement], order: list[int], text: str
) -> int | None:
    slots = [slot for slot in sorted(values) if slot in order]
    found = select_all(at, [unparse(values[slot]) for slot in slots], text, UNSCOPED)
    return slots[found[0]] if len(found) == 1 else None


def _anchored_on(entries: Mapping[str, ItemStatement], selector: Selector) -> bool:
    return any(
        (anchor := other.anchor) is not None and selector.same_item(anchor)
        for other in entries.values()
    )


def _renamed_anchor(
    entry: ItemStatement, renamed: Mapping[str, Selector]
) -> ItemStatement:
    anchor = entry.anchor
    if anchor is None or anchor.token not in renamed:
        return entry
    moved = replace(cast("Position", entry.position), anchor=renamed[anchor.token])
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
    renamed: dict[str, Selector] = field(default_factory=dict[str, Selector])
    away: dict[str, str] = field(default_factory=dict[str, str])

    def renames(self, at: Place) -> None:
        for written in self.p.entries:
            where = self.p.path.child(selector_step(_key(written)))
            entry = _stated(written, where)
            self.entries[entry.selector.text] = entry
            new = _new_name(at, entry)
            if new is not None:
                self.renamed[new] = entry.selector
                self.away[entry.selector.token] = entry.selector.text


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
    text = entry.selector.text if new is None else new
    found = select_all(at, given, text, UNSCOPED)
    return found, entry.op == "delete" or new is not None or len(found) > 1


def _choice_name(
    at: Place, scope: Scope, entry: Stated | Chosen | Refused
) -> str | None:
    if (
        isinstance(entry, Refused)
        and entry.rule == "unknown_key"
        and entry.key is not None
        and isinstance(entry.source, str | bool)
    ):
        return choices.canonical(at, scope, entry.key)
    return None


def _chosen_in(at: Place, scope: Scope, fields: Fields) -> Fields:
    names = [_choice_name(at, scope, entry) for entry in fields.stated]
    out: list[Stated | Chosen | Refused] = []
    for entry, name in zip(fields.stated, names, strict=True):
        if name is not None and names.count(name) == 1 and isinstance(entry, Refused):
            path = fields.path.child(FieldStep(cast("str", entry.key)))
            out.append(Chosen(path, name, cast("str | bool", entry.source)))
        else:
            out.append(entry)
    return Fields(fields.path, tuple(out))


def _members(obj: Object, group: Group, doc: Mapping[str, object]) -> list[str]:
    wires = {obj.field(attr).wire for attr in group.members}
    return [k for k in doc if (n := obj.by_key(k)) is not None and n.wire in wires]


@dataclass(slots=True)
class _Composer:
    root: Object
    inheritable: int = 0
    disagreed: bool = False
    built: int = 0
    scope: Scope = UNSCOPED

    def replaced[S: Statement | Stated | Chosen](
        self, p: Statement | Stated | Chosen, q: S
    ) -> S:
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
            return self.replaced(p_value, q)
        inner = self.inner(here, p_value, q_value)
        pinned = isinstance(p, Pin) or isinstance(q, Pin)
        return Pin(p.path, inner) if pinned else inner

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
            back = _Composer(self.root, self.inheritable, scope=self.scope).value(
                here, q, p
            )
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
        pf, qf = self.choosing(chosen, pf, qf)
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

    def choosing(self, at: Place, pf: Fields, qf: Fields) -> tuple[Fields, Fields]:
        pf, qf = _chosen_in(at, self.scope, pf), _chosen_in(at, self.scope, qf)
        later = {e.name: e for e in qf.stated if isinstance(e, Chosen)}
        for name in [e.name for e in pf.stated if isinstance(e, Chosen)]:
            e = next(
                (e for e in pf.stated if isinstance(e, Chosen) and e.name == name), None
            )
            if e is None or name in later:
                continue
            steps = choices.collides(at, self.scope, e, qf)
            if steps is None:
                continue
            if choices.unfilled(at, self.scope, e, (pf, qf)):
                where = Path((*qf.path.steps, *(FieldStep(s) for s in steps)))
                raise self.refuse(where, e.path)
            body = choices.spelled_out(
                at, self.scope, e, cast("dict[str, Json]", unparse(pf))
            )
            there = Place(pf.path, at.node, at.field)
            spelled = cast("Fields", parse_value(there, body, None))
            pf = _chosen_in(at, self.scope, spelled)
        for e in later.values():
            pf = choices.cleared(at, self.scope, e, pf)
        return pf, qf

    def check_new(
        self,
        at: tuple[Place, Field],
        q: Stated | Chosen | Refused,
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
        if _positional(at) and _reorders(at, p):
            raise self.refuse(q.path, p.path)
        given = [unparse(item) for item in q.items]
        out = list(q.items)
        for written in p.entries:
            where = p.path.child(selector_step(_key(written)))
            entry = _stated(written, where)
            if entry.new:
                continue
            if entry.selector.index is not None:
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
        written = entry.selector.key
        if written is None or entry.selector.index is not None:
            raise self.refuse(entry.path, pp)
        if key_fields(at) is not None:
            built = keyed(at, _body(entry), key_parts(written), None, entry.path)
            return _seen(built, entry.path)
        if node_objects(node.item):
            raise self.refuse(entry.path, pp)
        if unparse(_body(entry)):
            raise DocumentError(entry.path, "directive")
        return Given(entry.path, cast("KeyScalar", written))

    def onto_list(self, at: Place, p: Exact, q: Items) -> Exact:
        node = cast("List", at.node)
        if node_objects(node.item) and _positional(at) and _reorders(at, q):
            raise self.refuse(q.path, p.path)
        given = [unparse(item) for item in p.items]
        work = _Worked(p, given, dict(enumerate(p.items)))
        for entry in q.entries:
            where = q.path.child(selector_step(_key(entry)))
            self.onto_item(at, work, entry, where)
        moved = {slot for slot, _, _ in work.moves}
        order = [i for i in range(len(p.items)) if i not in work.deleted]
        live = [*order, *work.added]
        order.extend(slot for slot in work.added if slot not in moved)
        placed: list[tuple[int, To, Path]] = []
        for slot, position, where in work.moves:
            if isinstance(position, Refused):
                raise _raised(position, where)
            named = position.anchor
            anchor = None
            if named is not None:
                anchor = _anchor_slot(at, work.values, live, named.text)
            if named is not None and (anchor is None or anchor == slot):
                raise self.refuse(where, p.path)
            placed.append((slot, To(position.edge, anchor), where))
        for k, _ in placing([(slot, to.anchor) for slot, to, _ in placed]):
            slot, to, where = placed[k]
            if to.anchor is not None and to.anchor not in order:
                raise self.refuse(where, p.path)
            place_slot(order, slot, to)
        return Exact(at.path, node, tuple(work.values[slot] for slot in order))

    def onto_item(
        self, at: Place, work: _Worked, written: ItemStatement | Refused, where: Path
    ) -> None:
        entry = _stated(written, where)
        found = (
            ()
            if entry.new
            else select_all(at, work.given, entry.selector.text, UNSCOPED)
        )
        if len(found) > 1 or (found and entry.op == "add"):
            raise self.refuse(where, work.p.path)
        if entry.op == "delete":
            work.deleted.update(found)
            return
        if found:
            slot = found[0]
            here = item_place(at, AtStep(slot))
            was = _item(work.p, slot)
            value = self.into_built(here, was, _body(entry))
            if _rekeyed(at, unparse(was), unparse(value)):
                raise self.refuse(where, work.p.path)
            work.values[slot] = value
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
            if _read(at, entry).selector.index is not None and _reorders(at, p):
                raise self.refuse(where, p.path)
            self.merge_item(at, merged, entry, where)
        result = merged.entries | merged.later
        self.check_anchors(result, q.path, p.path)
        return Items(at.path, cast("List", at.node), tuple(result.values()))

    def merge_item(
        self, at: Place, merged: _Merged, written: ItemStatement | Refused, where: Path
    ) -> None:
        entries, later = merged.entries, merged.later
        q = _renamed_anchor(_stated(written, where), merged.renamed)
        mine = self.mine(merged, q.selector, where)
        if mine is None:
            if q.position is not None and _anchored_on(entries, q.selector):
                raise self.refuse(where, merged.p.path)
            if q.op == "add" and q.position is None and _reorders(at, merged.p):
                q = replace(q, position=Position("last", None))
            key = _fresh(q.selector.text, entries | later)
            later[key] = replace(q, selector=selector_at(at, key))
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
        if _anchored_on(entries, p.selector):
            raise self.refuse(where, first)
        later[found[0]] = found[1]

    def mine(self, merged: _Merged, selector: Selector, where: Path) -> str | None:
        token = selector.token
        found = merged.renamed.get(token)
        if found is not None:
            return found.text
        if token in merged.away:
            away = merged.p.path.child(selector_step(merged.away[token]))
            raise self.refuse(where, away)
        return next(
            (
                text
                for text, entry in merged.entries.items()
                if entry.selector.same_item(selector)
            ),
            None,
        )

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
            return mine, ItemStatement(p.path, p.selector, "delete", None, None)
        here = item_place(at, selector_step(mine))
        merge = self.into_built if p.op == "add" or p.new else self.value
        merged = unparse(merge(here, _body(p), _body(q)))
        body = parse_value(Place(p.path, here.node, here.field), merged, None)
        selector = p.selector
        new = _renamed(at, selector, merged)
        if new is not None and _new_name(at, p) is None:
            if p.op != "add":
                raise self.refuse(q.path, first)
            mine, selector = new, selector_at(at, new)
        position = q.position if q.position is not None else p.position
        op = "add" if p.op == "add" else "merge"
        return mine, ItemStatement(p.path, selector, op, body, position)

    def check_anchors(
        self, entries: dict[str, ItemStatement], qp: Path, pp: Path
    ) -> None:
        deleted = [e.selector for e in entries.values() if e.op == "delete"]
        for selector, entry in entries.items():
            anchor = entry.anchor
            if anchor is not None and any(d.same_item(anchor) for d in deleted):
                raise self.refuse(qp.child(selector_step(selector)), pp)

    def entries(self, at: Place, p: Entries, q: Entries) -> Entries:
        node = cast("Map", at.node)
        out = {_key(entry): entry for entry in p.entries}
        for written in q.entries:
            key = _key(written)
            step = entry_step(node, key)
            mine = out.get(key)
            if mine is None:
                out[key] = written
                continue
            mine = _stated(mine, p.path.child(step))
            entry = _stated(written, q.path.child(step))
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
    return parse(root, _composed(root, p, q), None)


def _scope_of(root: Object) -> Scope:
    return Scope(None, module_of(root))


def _composed(root: Object, p: Parsed, q: Parsed) -> Json:
    composer = _Composer(root, scope=_scope_of(root))
    return unparse(composer.object(root_place(root), p.body, q.body))


def compose(root: Object, p: Json, q: Json) -> Json:
    first, then = parse(root, p, None), parse(root, q, None)
    return copy_json(_composed(root, first, then))


def _plain(statement: Statement, at: Path) -> _Value:
    held = _seen(statement, at)
    return _seen(held.value, at) if isinstance(held, Pin) else held


def _stated[E: ItemStatement | EntryStatement](entry: E | Refused, at: Path) -> E:
    if isinstance(entry, Refused):
        raise _raised(entry, at)
    return entry


def _read(at: Place, entry: ItemStatement | Refused) -> ItemStatement:
    return salvaged(at, entry) if isinstance(entry, Refused) else entry


def _names(at: Place, entry: ItemStatement | Refused) -> set[str]:
    selector = _read(at, entry).selector
    if selector.form == "new":
        return set()
    if isinstance(entry, Refused):
        written, plain = entry.source, not is_dict(entry.source)
    else:
        written = {} if entry.body is None else unparse(entry.body)
        plain = entry.op == "merge"
    body = written if is_dict(written) else {}
    found = {selector.token}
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
    scope: Scope = UNSCOPED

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
        pf, qf = _chosen_in(chosen, self.scope, pf), _chosen_in(chosen, self.scope, qf)
        self.overlaps(chosen, (pf, qf), path)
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

    def overlaps(self, at: Place, pair: tuple[Fields, Fields], path: Path) -> None:
        for mine, theirs in (pair, (pair[1], pair[0])):
            for entry in mine.stated:
                if not isinstance(entry, Chosen):
                    continue
                other = next(
                    (
                        e
                        for e in theirs.stated
                        if isinstance(e, Chosen) and e.name == entry.name
                    ),
                    None,
                )
                if other is None and choices.contends(at, self.scope, entry, theirs):
                    self.found.append(path.child(FieldStep(entry.name)))

    def operations(self, at: Place, p: Items, q: Items, path: Path) -> None:
        if (
            not own_order(at)
            and any(_read(at, e).places for e in p.entries)
            and any(_read(at, e).places for e in q.entries)
        ):
            self.found.append(path)
        names_p = {_key(e): _names(at, e) for e in p.entries}
        names_q = {_key(e): _names(at, e) for e in q.entries}
        for mine in p.entries:
            a = _read(at, mine).selector
            for theirs in q.entries:
                b = _read(at, theirs).selector
                if a.same_item(b):
                    self.item(at, (mine, theirs), path)
                elif (
                    a.index is not None
                    or b.index is not None
                    or names_p[a.text] & names_q[b.text]
                ):
                    self.found.append(path.child(selector_step(b.text)))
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
        anchors = [_read(at, e).anchor for e in q.entries]
        for entry in (_read(at, e) for e in p.entries):
            if entry.op == "delete" and any(
                a is not None and entry.selector.same_item(a) for a in anchors
            ):
                self.found.append(path.child(selector_step(entry.selector.text)))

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
    found = _Conflicts(scope=_scope_of(root))
    found.object(root_place(root), p.body, q.body, Path())
    unique = dict.fromkeys(found.found)
    return tuple(sorted(unique, key=lambda path: _wire_text(path, root)))


def conflicts(root: Object, p: Json, q: Json) -> tuple[Path, ...]:
    return conflicts_parsed(root, parse(root, p, None), parse(root, q, None))
