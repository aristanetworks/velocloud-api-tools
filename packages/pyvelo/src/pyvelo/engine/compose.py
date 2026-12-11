from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import NoReturn, cast

from pyvelo.engine import choices, layers
from pyvelo.engine.diff import Edit, Set, diff, place_at
from pyvelo.engine.export import Internal, named
from pyvelo.engine.fallbacks import fallback
from pyvelo.engine.grammar import (
    entry_step,
    exactly,
    is_exact,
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
    shown,
    unparse,
)
from pyvelo.engine.json import (
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.normalize import (
    is_new_item_id,
    own_order,
)
from pyvelo.engine.pairing import (
    alt_attr,
    alt_of,
    holding,
    key_fields,
    key_of,
    pair_document,
    read_attr,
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
    ItemOp,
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
    ItemStep,
    Path,
    PathError,
    Step,
    render,
)
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    kind_change,
    object_children,
    root_place,
)
from pyvelo.engine.places import variant as place_variant
from pyvelo.engine.reading import (
    NO_CONTEXT,
    To,
    check_valid,
    place_slot,
    placing,
    read_parsed,
)
from pyvelo.engine.records import (
    FLAG_OFF_BESIDE_VALUES,
    PROFILE_NEEDED_TO_OVERRIDE,
    UNSCOPED,
    Context,
    DocumentError,
)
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
from pyvelo.engine.secrets import MASK, is_secret
from pyvelo.engine.text import KeyScalar, key_text

type _Value = Given | Null | Mask | Pin | Fields | Choice | Exact | Items | Entries

type _Mapping = Fields | Items | Entries | Choice

type _Held = dict[str, Stated | Chosen | Refused]

type _Renames = dict[Path, dict[str, str]]

_NO_KEYS: frozenset[str] = frozenset()
_NO_PATHS: frozenset[Path] = frozenset()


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
    if new is None or holding(at, [filled], written, UNSCOPED, by_alt=False):
        return None
    return key_text(new)


def _carried(at: Place, p: ItemStatement, body: Json) -> Json:
    """A later replace body with the key an earlier rename gave the item."""
    new = _new_name(at, p)
    chains = key_fields(at)
    key = None if new is None else selector_at(at, new).key
    if key is None or chains is None or not is_dict(body):
        return body
    return keyed_body(at.path, body, chains, key_parts(key), fold=False, keep=True)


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
            value = cast("dict[str, Json]", shown(statement))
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
    """Whether *other* changes beside a flag *flagged* turns off."""
    flags = {f.wire for f in layers.flag_fields(obj)}
    if not flags:
        return False

    def wire(key: str) -> str:
        named = obj.by_key(key)
        return key if named is None else named.wire

    own = {wire(key): _json(entry) for key, entry in flagged.items()}
    return any(
        wire(key) in flags and _json(entry) is not True
        for key, entry in flagged.items()
    ) and any(
        wire(key) not in flags
        and not (wire(key) in own and same_json(own[wire(key)], _json(entry)))
        for key, entry in other.items()
    )


def _flag_off_beside_values(here: Place, obj: Object, level: Fields) -> bool:
    named = here.field
    key = None if named is None else layers.flag_key(named)
    if named is None or key is None or not layers.inherit_removes(named):
        return False
    wires = {
        found.wire: entry
        for name, entry in _held(level).items()
        if (found := obj.by_key(name)) is not None
    }
    return key in wires and _json(wires[key]) is False and len(wires) > 1


def _taken_back(here: Place, obj: Object, first: _Held, then: _Held) -> bool:
    """Whether *then* takes over a section whose flag *first* turns off."""
    named = here.field
    if named is None or layers.flag_key(named) is None:
        return False
    flags = {f.wire for f in layers.flag_fields(obj)}

    def stated(held: _Held) -> dict[str, Json]:
        return {
            found.wire: _json(entry)
            for key, entry in held.items()
            if (found := obj.by_key(key)) is not None and found.wire in flags
        }

    off = any(value is not True for value in stated(first).values())
    later = stated(then)
    return off and (
        any(value is True for value in later.values())
        or len(later) < sum(obj.by_key(key) is not None for key in then)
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
    gone = entry.op in {"delete", "replace"}
    return found, gone or new is not None or len(found) > 1


def _renamed_apart(at: Place, p: ItemStatement, q: ItemStatement) -> bool:
    """*q* replaces or deletes what *p* names by former names, or replaces a rename."""
    if p.was and q.op in {"replace", "delete"}:
        return True
    return q.op == "replace" and p.op != "add" and _new_name(at, p) is not None


def _op_after(first: ItemOp, then: ItemOp) -> ItemOp:
    if first == "add":
        return "add"
    return "replace" if "replace" in {first, then} else "merge"


def _members(obj: Object, group: Group, doc: Mapping[str, object]) -> list[str]:
    wires = {obj.field(attr).wire for attr in group.members}
    return [k for k in doc if (n := obj.by_key(k)) is not None and n.wire in wires]


@dataclass(slots=True)
class _Composer:
    root: Object
    scope: Scope = UNSCOPED
    needs_profile: bool = False

    def refuse(self, at: Path, first: Path, **more: Json) -> DocumentError:
        data: dict[str, Json] = {"first": _wire_text(first, self.root), **more}
        return DocumentError(at, "compose", data)

    def value(self, here: Place, p: _Value, q: _Value) -> _Value:
        if isinstance(q, Mask):
            return p
        p_value = _seen(p.value, p.path) if isinstance(p, Pin) else p
        q_value = _seen(q.value, q.path) if isinstance(q, Pin) else q
        if isinstance(q, Null):
            return q
        after_null = exactly(q_value) if isinstance(p_value, Null) else None
        if is_exact(q_value):
            inner = q_value
        elif after_null is not None:
            self.take_over(here, q_value, p.path)
            inner = cast("_Value", after_null)
        else:
            inner = self.inner(here, p_value, q_value)
        pinned = isinstance(p, Pin) or isinstance(q, Pin)
        return Pin(p.path, inner) if pinned else inner

    def take_over(self, here: Place, q: _Value, first: Path) -> None:
        """Refuse a partial take-over of an inheriting edge section with no profile."""
        named = here.field
        if (
            not self.needs_profile
            or named is None
            or layers.copies_default(named)
            or not layers.inherits_here(named, replace(self.scope, layer="edge"))
        ):
            return
        key, stated = layers.flag_key(named), unparse(q)
        if key is None or not is_dict(stated) or stated.get(key, True) is True:
            raise self.refuse(q.path, first, why=PROFILE_NEEDED_TO_OVERRIDE)

    def field(
        self,
        at: tuple[Place, Field],
        first: tuple[Statement, Path],
        then: tuple[Statement, Path],
    ) -> _Value:
        within, named = at
        p, q = _seen(*first), _seen(*then)
        return self.value(field_place(within, named), p, q)

    def inner(self, here: Place, p: _Value, q: _Value) -> _Value:
        read = _readings(here, p, q)
        if read is None:
            return q
        at, first, then = read
        rule = _RULES.get((_kind(first), _kind(then)), _Composer.mismatched)
        return rule(self, at, first, then)

    def mismatched(self, _: Place, p: _Value, q: _Value) -> NoReturn:
        raise self.refuse(q.path, p.path)

    def object(self, here: Place, p: _Mapping, q: _Mapping) -> Fields:
        chosen, retagged = here, False
        if isinstance(here.node, Union):
            pj = cast("dict[str, Json]", shown(p))
            qj = cast("dict[str, Json]", shown(q))
            if _kind_change(here.node.tag, pj, qj) or kind_change(here, qj, pj):
                raise self.refuse(q.path, p.path)
            chosen = _object_at(here, pj, qj)
            retagged = _retagged(here.node.tag, pj, qj)
        pf, qf = _as(chosen, p, Fields), _as(chosen, q, Fields)
        pf, qf = self.choosing(chosen, pf, qf)
        obj = cast("Object", chosen.node)
        if unparse(pf) != unparse(qf):
            for level, other in ((pf, qf), (qf, pf)):
                if _flag_off_beside_values(chosen, obj, level):
                    raise self.refuse(
                        level.path, other.path, why=FLAG_OFF_BESIDE_VALUES
                    )
        first, then = _held(pf), _held(qf)
        taken = _taken_back(chosen, obj, first, then)
        if not taken and _flag_off_beside_change(obj, then, first):
            raise self.refuse(qf.path, pf.path)
        if taken:
            self.take_over(here, qf, pf.path)
            first = {
                key: entry for key, entry in first.items() if obj.by_key(key) is None
            }
        out, held = _kept(obj, first, retagged=retagged)
        for key, entry in then.items():
            named = obj.by_key(key)
            mine = None if named is None else held.get(named.wire)
            if named is None or mine is None:
                out[key] = entry
                continue
            step = FieldStep(named.wire)
            merged = self.field(
                (chosen, named),
                (_value(chosen, named, first[mine], pf.path), pf.path.child(step)),
                (_value(chosen, named, entry, qf.path), qf.path.child(step)),
            )
            out[mine] = Stated(mine, named, merged)
        self.groups(chosen, (first, pf.path), (then, qf.path), out)
        return Fields(here.path, tuple(out.values()), exact=pf.exact or taken)

    def choosing(self, at: Place, pf: Fields, qf: Fields) -> tuple[Fields, Fields]:
        pf = choices.recognized_in(at, self.scope, pf)
        qf = choices.recognized_in(at, self.scope, qf)
        found = choices.overrun(at, self.scope, pf, qf)
        if found is not None:
            chosen, where = found
            raise self.refuse(where, chosen.path, choice=chosen.name)
        return choices.cleared(at, self.scope, pf, qf), qf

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
            if _members(obj, group, p) and any(_json(q[key]) is None for key in stated):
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
                out.append(self.value(here, _item(p, i), _item(q, j)))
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
        return self.value(item_place(at, AtStep(j)), _body(entry), _item(q, j))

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
        if len(found) > 1 or (found and entry.op in {"add", "replace"}):
            raise self.refuse(where, work.p.path)
        if entry.op == "delete":
            work.deleted.update(found)
            return
        if found:
            slot = found[0]
            here = item_place(at, AtStep(slot))
            was = _item(work.p, slot)
            value = self.value(here, was, _body(entry))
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
        if q.position != p.position and _anchored_on(entries, p.selector):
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
        if _renamed_apart(at, p, q):
            raise self.refuse(q.path, first)
        if p.op == "delete":
            if q.op == "delete":
                return mine, p
            if _new_name(at, q) is not None:
                raise self.refuse(q.path, first)
            body, position = q.body, q.position
            return mine, ItemStatement(p.path, p.selector, "replace", body, position)
        if q.op == "delete":
            if p.op == "add" or p.new:
                return None
            return mine, ItemStatement(p.path, p.selector, "delete", None, None)
        here = item_place(at, selector_step(mine))
        later = _body(q) if q.op == "replace" else self.value(here, _body(p), _body(q))
        merged = unparse(later)
        if q.op == "replace":
            merged = _carried(at, p, merged)
        body = parse_value(Place(p.path, here.node, here.field), merged, None)
        selector = p.selector
        new = _renamed(at, selector, merged)
        if new is not None and _new_name(at, p) is None:
            if p.op != "add":
                raise self.refuse(q.path, first)
            mine, selector = new, selector_at(at, new)
        position = q.position if q.position is not None else p.position
        op = _op_after(p.op, q.op)
        was = tuple(dict.fromkeys((*p.was, *q.was))) if op == "merge" else ()
        return mine, ItemStatement(p.path, selector, op, body, position, was)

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
                    out[key] = EntryStatement(mine.path, key, "replace", entry.body)
                continue
            if entry.op == "delete":
                out[key] = EntryStatement(mine.path, key, "delete", None)
                continue
            body = (
                _body(entry)
                if entry.op == "replace"
                else self.value(entry_place(at, step.key), _body(mine), _body(entry))
            )
            out[key] = replace(mine, op=_op_after(mine.op, entry.op), body=body)
        return Entries(at.path, node, tuple(out.values()))


_RULES: dict[tuple[type[object], type[object]], Callable[..., _Value]] = {
    (Fields, Fields): _Composer.object,
    (Items, Items): _Composer.operations,
    (Entries, Entries): _Composer.entries,
    (Exact, Exact): _Composer.lists,
    (Exact, Items): _Composer.onto_list,
    (Items, Exact): _Composer.operations_then_list,
}


@dataclass(frozen=True, slots=True)
class Composition:
    """A composed document and the level that last stated each of its places."""

    document: Json
    provenance: Mapping[Path, int]


def compose_parsed(root: Object, p: Parsed, q: Parsed) -> Parsed:
    if p.scope is not None or q.scope is not None:
        raise TypeError("composition takes documents parsed offline")
    return parse(root, _levels(root, (p, q), NO_CONTEXT, {})[0], None)


def _scope_of(root: Object) -> Scope:
    return Scope(None, module_of(root))


def _composed(root: Object, p: Parsed, q: Parsed, ctx: Context) -> Json:
    if q.form == "complete":
        return unparse(q)
    needs = ctx.scope.layer == "edge" and isinstance(ctx.profile, Absent)
    composer = _Composer(root, scope=_scope_of(root), needs_profile=needs)
    return unparse(composer.object(root_place(root), p.body, q.body))


def _merged(root: Object, levels: Sequence[Parsed], ctx: Context) -> Json:
    merged = unparse(levels[0])
    for at, level in enumerate(levels[1:]):
        held = levels[0] if at == 0 else parse(root, merged, None)
        merged = _composed(root, held, level, ctx)
    return merged


def refuse_conflicts(root: Object, levels: Sequence[Json], ctx: Context) -> None:
    """Refuse patches that state one item in ways reading them in turn would hide."""
    try:
        parsed = [parse(root, level, None) for level in levels]
        if _last_complete(parsed) is None:
            _ = _merged(root, parsed, ctx)
    except DocumentError as error:
        if error.rule == "compose":
            raise


def _last_complete(levels: Sequence[Parsed]) -> int | None:
    return max((i for i, p in enumerate(levels) if p.form == "complete"), default=None)


def _levels(
    root: Object, levels: Sequence[Parsed], ctx: Context, stored: Json
) -> tuple[Json, _Renames]:
    last = _last_complete(levels)
    if last is None:
        return _merged(root, levels, ctx), {}
    later = [i for i in range(last + 1, len(levels)) if levels[i].body.stated]
    if not later:
        return unparse(levels[last]), {}
    minted: list[Json] = []

    def mint(path: Path) -> Json:
        made = ctx.new_id(path)
        minted.append(made)
        return made

    reading = replace(ctx, new_id=mint)
    value = stored
    for index in (last, *later):
        value = _read_level(root, levels[index], value, reading, index)
    value = _unminted(root_place(root), value, minted)
    renames: _Renames = {}
    _find_renames(root_place(root), value, stored, ctx.scope, renames)
    _add_level_renames(levels[last:], renames)
    edits = diff(root, stored, value, ctx.scope)
    exact = frozenset(
        _moved(path, renames)
        for level in levels[last:]
        for path in _exact_places(level.body, Path())
    ) | frozenset(
        _moved(e.path, renames) for e in edits if _taken_over(root, value, e, ctx.scope)
    )
    changed = (
        frozenset(
            _moved(e.path, renames)
            for e in edits
            if isinstance(e, Set) and _leaf(e.after)
        )
        | frozenset(
            _moved(path, renames)
            for level in levels[last:]
            for path in _replaced_places(level.body, Path())
        )
        | frozenset(
            moved
            for index in later
            for path in _given_leaves(levels[index].body, Path())
            if _left_out_absent(root, value, moved := _moved(path, renames), ctx.scope)
        )
    )
    stated = frozenset(
        _moved(path, renames)
        for level in levels[last:]
        for path in _places(level.body, Path())
    )
    document = named(
        root,
        _unfilled(root_place(root), value, stored, _Filled(stated, renames, ctx.scope)),
        ctx.scope,
        names=ctx.names,
        internal=Internal(exact | changed),
        profile=ctx.profile,
        start=stored,
    )
    if not renames and not exact:
        return document, renames
    found = parse(root, document, None)
    body = _Restating(renames, exact).statement(found.body, Path())
    return unparse(replace(found, body=body)), renames


def _taken_over(root: Object, value: Json, edit: Edit, scope: Scope) -> bool:
    """Whether *edit* takes an inheriting edge section over."""
    if not isinstance(edit, Set) or scope.layer != "edge":
        return False
    place = place_at(root, value, edit.path, scope)
    field = None if place is None else place.field
    return (
        field is not None
        and layers.inherits_here(field, scope)
        and layers.is_local(field, edit.after)
        and not layers.is_local(field, edit.before)
    )


def _find_renames(
    place: Place,
    value: Json,
    stored: Json,
    scope: Scope,
    renames: dict[Path, dict[str, str]],
) -> None:
    """Each item of *value* that pairs with a stored item of another key, by list."""
    chosen = place_variant(place, value)
    node = None if chosen is None else chosen.node
    if isinstance(node, Object) and is_dict(value) and is_dict(stored):
        for key, child in object_children(cast("Place", chosen), value):
            if child.field is not None and key in stored:
                _find_renames(child, value[key], stored[key], scope, renames)
    elif isinstance(node, List) and is_list(value) and is_list(stored):
        at = cast("Place", chosen)
        renamed = isinstance(node.identity, Keyed) and node.identity.renames
        for i, j in pair_document(at, stored, value, scope).pairs:
            was, now = key_of(at, stored[i], scope), key_of(at, value[j], scope)
            if renamed and was is not None and now is not None and was != now:
                renames.setdefault(at.path, {})[key_text(now)] = key_text(was)
            step = AtStep(j) if now is None else ItemStep(now)
            _find_renames(item_place(at, step), value[j], stored[i], scope, renames)


def _add_level_renames(levels: Sequence[Parsed], renames: _Renames) -> None:
    """Add to *renames* the renames the levels state that pairing did not find."""
    keys: _Renames = {}
    into: dict[Path, set[str]] = {}
    for level in reversed(levels):
        _level_renames(level.body, Path(), keys, into)
    for at, held in keys.items():
        named = into.get(at, set[str]())
        for former, end in sorted(held.items(), key=lambda item: item[0] in named):
            if former != end:
                renames.setdefault(at, {}).setdefault(end, former)


def _moved(path: Path, renames: Mapping[Path, Mapping[str, str]]) -> Path:
    """*path* with each item a level names by its former key under its new key."""
    steps: list[Step] = []
    for step in path.steps:
        former = renames.get(Path(tuple(steps)))
        if former is not None and isinstance(step, ItemStep):
            now = {was: new for new, was in former.items()}.get(key_text(step.key))
            steps.append(step if now is None else selector_step(now))
        else:
            steps.append(step)
    return Path(tuple(steps))


def _exact_places(statement: Statement | None, at: Path) -> Iterator[Path]:
    match statement:
        case Pin(value=value):
            yield from _exact_places(value, at)
        case Choice(readings=readings):
            if is_exact(statement):
                yield at
            for _, reading in readings:
                yield from _exact_places(reading, at)
        case Fields() | Exact() | Items() | Entries():
            if is_exact(statement):
                yield at
            for below, there in _below(statement, at):
                yield from _exact_places(below, there)
        case _:
            return


def _left_out_absent(root: Object, value: Json, path: Path, scope: Scope) -> bool:
    """Whether the optional field at *path* has no Default of its own."""
    above = place_at(root, value, Path(path.steps[:-1]), scope)
    here = place_at(root, value, path, scope)
    if above is None or here is None or here.field is None:
        return False
    if not isinstance(above.node, Object):
        return False
    return fallback(above.node, here.field, scope).kind == "absent"


def _given_leaves(statement: Statement | None, at: Path) -> Iterator[Path]:
    """Each place *statement* gives a value holding no object."""
    match statement:
        case Pin(value=value):
            yield from _given_leaves(value, at)
        case Choice(readings=readings):
            for _, reading in readings:
                yield from _given_leaves(reading, at)
        case Given(value=value) if _leaf(value):
            yield at
        case Exact(items=items) if _leaf([unparse(item) for item in items]):
            yield at
        case Fields() | Exact() | Items() | Entries():
            for below, there in _below(statement, at):
                yield from _given_leaves(below, there)
        case _:
            return


def _replaced_places(statement: Statement | None, at: Path) -> Iterator[Path]:
    match statement:
        case Pin(value=value):
            yield from _replaced_places(value, at)
        case Choice(readings=readings):
            for _, reading in readings:
                yield from _replaced_places(reading, at)
        case Items(entries=listed) | Entries(entries=listed):
            for entry in listed:
                if isinstance(entry, Refused):
                    continue
                there = at.child(_last(entry.path))
                if entry.op == "replace":
                    yield there
                yield from _replaced_places(entry.body, there)
        case Fields() | Exact():
            for below, there in _below(statement, at):
                yield from _replaced_places(below, there)
        case _:
            return


@dataclass(frozen=True, slots=True)
class _Restating:
    renames: Mapping[Path, Mapping[str, str]]
    exact: frozenset[Path]

    def statement(self, statement: Statement, at: Path) -> Statement:
        """*statement* with renamed lists by key and position, exact places exact."""
        found = self.inside(statement, at)
        if at in self.exact and isinstance(found, Fields | Choice):
            return cast("Statement", exactly(found))
        return found

    def inside(self, statement: Statement, at: Path) -> Statement:
        match statement:
            case Pin(value=value):
                return replace(statement, value=self.statement(value, at))
            case Choice(readings=readings):
                return replace(
                    statement,
                    readings=tuple((n, self.statement(r, at)) for n, r in readings),
                )
            case Fields(stated=stated):
                return replace(
                    statement,
                    stated=tuple(
                        replace(
                            e,
                            value=self.statement(
                                e.value, at.child(_last(e.value.path))
                            ),
                        )
                        if isinstance(e, Stated) and not isinstance(e.value, Refused)
                        else e
                        for e in stated
                    ),
                )
            case Exact(node=node, items=items):
                return self.items(statement, at, node, items)
            case _:
                return statement

    def items(
        self, statement: Exact, at: Path, node: List, items: Sequence[Statement]
    ) -> Statement:
        list_at = Place(at, node, None)
        keys = [key_of(list_at, unparse(item), UNSCOPED) for item in items]
        done = tuple(
            self.statement(item, at.child(AtStep(j) if k is None else ItemStep(k)))
            for j, (item, k) in enumerate(zip(items, keys, strict=True))
        )
        former = self.renames.get(at)
        renaming = isinstance(node.identity, Keyed) and node.identity.renames
        if former is None or not renaming or None in keys:
            return replace(statement, items=done)
        return _by_key(
            list_at, done, [key_text(k) for k in keys if k is not None], former
        )


def _by_key(
    at: Place,
    items: Sequence[Statement],
    keys: Sequence[str],
    former: Mapping[str, str],
) -> Items:
    entries: list[ItemStatement | Refused] = []
    for j, (item, key) in enumerate(zip(items, keys, strict=True)):
        anchor = None if j == 0 else selector_at(at, keys[j - 1])
        position = Position("first" if anchor is None else "after", anchor)
        was = (former[key],) if key in former else ()
        selector = selector_at(at, key)
        where = at.path.child(selector_step(key))
        entries.append(ItemStatement(where, selector, "merge", item, position, was))
    return Items(at.path, cast("List", at.node), tuple(entries))


def _leaf(value: Value) -> bool:
    """Whether *value* holds no object, so stating it in full states only itself."""
    return not is_dict(value) and not (is_list(value) and any(map(is_dict, value)))


def _unminted(place: Place, value: Json, minted: Sequence[Json]) -> Json:
    """*value* without the new item IDs reading minted."""
    chosen = place_variant(place, value)
    node = None if chosen is None else chosen.node
    if isinstance(node, Object) and is_dict(value):
        out: dict[str, Json] = {}
        for key, child in object_children(cast("Place", chosen), value):
            held = value[key]
            if child.field is None or not is_new_item_id(child.field):
                out[key] = _unminted(child, held, minted)
            elif held not in minted:
                out[key] = held
        return out
    if isinstance(node, List) and is_list(value):
        at = cast("Place", chosen)
        return [
            _unminted(item_place(at, AtStep(j)), item, minted)
            for j, item in enumerate(value)
        ]
    if isinstance(node, Map) and is_dict(value):
        at = cast("Place", chosen)
        return {k: _unminted(entry_place(at, k), v, minted) for k, v in value.items()}
    return value


@dataclass(frozen=True, slots=True)
class _Filled:
    stated: frozenset[Path]
    renames: _Renames
    scope: Scope


def _unfilled(place: Place, value: Json, stored: Json, filled: _Filled) -> Json:
    """*value* without the record IDs no level states and the start does not hold."""
    chosen = place_variant(place, value)
    node = None if chosen is None else chosen.node
    if isinstance(node, Object) and is_dict(value):
        held = stored if is_dict(stored) else {}
        return {
            key: _unfilled(child, value[key], held.get(key), filled)
            for key, child in object_children(cast("Place", chosen), value)
        }
    if isinstance(node, List) and is_list(value):
        at = cast("Place", chosen)
        return [
            _unfilled_item(at, j, item, stored, filled) for j, item in enumerate(value)
        ]
    if isinstance(node, Map) and is_dict(value):
        at = cast("Place", chosen)
        held = stored if is_dict(stored) else {}
        return {
            k: _unfilled(entry_place(at, k), v, held.get(k), filled)
            for k, v in value.items()
        }
    return value


def _unfilled_item(
    at: Place, j: int, item: Json, stored: Json, filled: _Filled
) -> Json:
    scope = filled.scope
    key = key_of(at, item, scope)
    here = item_place(at, AtStep(j) if key is None else ItemStep(key))
    former = None if key is None else key_text(key)
    former = filled.renames.get(at.path, {}).get(former or "", former)
    was = next(
        (
            held
            for held in (stored if is_list(stored) else [])
            if former is not None
            and (found := key_of(at, held, scope)) is not None
            and key_text(found) == former
        ),
        None,
    )
    out = _unfilled(here, item, was, filled)
    dotted = alt_attr(at, item, scope)
    found = None if dotted is None else read_attr(here, item, dotted)
    if (
        dotted is None
        or found is None
        or found[0].path in filled.stated
        or (was is not None and alt_of(at, was, scope) == alt_of(at, item, scope))
    ):
        return out
    return _without(here, out, dotted.split("."))


def _without(place: Place, value: Json, attrs: Sequence[str]) -> Json:
    chosen = place_variant(place, value)
    if chosen is None or not isinstance(chosen.node, Object) or not is_dict(value):
        return value
    field = chosen.node.by_attr(attrs[0])
    if field is None:
        return value
    key = field.held_key(value) or field.wire
    if key not in value:
        return value
    if len(attrs) == 1:
        return {k: v for k, v in value.items() if k != key}
    below = _without(field_place(chosen, field), value[key], attrs[1:])
    return {**value, key: below}


def _read_level(
    root: Object, level: Parsed, stored: Json, ctx: Context, index: int
) -> Json:
    try:
        parsed = parse(root, unparse(level), ctx.scope)
        value = read_parsed(parsed, stored, ctx=ctx).value
        if value is not stored:
            check_valid(root, value, stored, ctx.scope)
    except DocumentError as error:
        raise DocumentError(
            error.path, error.rule, {**error.data, "level": index}
        ) from None
    return value


def compose(
    root: Object,
    p: Json,
    q: Json,
    *,
    ctx: Context = NO_CONTEXT,
    stored: Json | None = None,
) -> Json:
    """*q* over *p*, each secret masked; after a complete *p*, read over *stored*."""
    return compose_levels(root, (p, q), ctx=ctx, stored=stored).document


def compose_levels(
    root: Object,
    levels: Sequence[Json],
    *,
    ctx: Context = NO_CONTEXT,
    stored: Json | None = None,
) -> Composition:
    """*levels* in order with each secret masked, as a user export states them."""
    found = compose_held(root, levels, ctx=ctx, stored=stored)
    return replace(found, document=_masked(root, found.document))


def compose_held(
    root: Object,
    levels: Sequence[Json],
    *,
    ctx: Context = NO_CONTEXT,
    stored: Json | None = None,
) -> Composition:
    """Internal to repairs: *levels* composed with stated secrets held."""
    parsed = [parse(root, level, None) for level in levels]
    found, renames = _levels(root, parsed, ctx, {} if stored is None else stored)
    document = copy_json(found)
    last = _last_complete(parsed)
    if last is not None:
        placed = _placed(parsed[last:], renames, _secret_places)
        document = _masked(root, document, frozenset(p for ps in placed for p in ps))
    return Composition(document, _provenance(root, parsed, document, renames))


def _masked(root: Object, document: Json, kept: frozenset[Path] = _NO_PATHS) -> Json:
    found = parse(root, document, None)
    body = _masking(found.body, Path(), secret=False, kept=kept)
    return document if body == found.body else unparse(replace(found, body=body))


def _masking[S: Statement](
    statement: S,
    at: Path,
    *,
    secret: bool,
    kept: frozenset[Path],
    keys: frozenset[str] = _NO_KEYS,
) -> S:
    match statement:
        case Given(path=path) | Exact(path=path) if secret and at not in kept:
            return cast(
                "S", Mask(path) if _hidden(unparse(statement)) == MASK else statement
            )
        case Pin(value=value):
            return replace(
                statement, value=_masking(value, at, secret=secret, kept=kept)
            )
        case Choice(readings=readings):
            keys = frozenset(k for _, r in readings for k in _secret_keys(r, at, kept))
            found = tuple(
                (n, _masking(r, at, secret=secret, kept=kept, keys=keys))
                for n, r in readings
            )
            return replace(statement, readings=found)
        case Fields(stated=stated):
            done = tuple(_masked_entry(e, at, keys, kept) for e in stated)
            return replace(statement, stated=done)
        case Exact() | Items() | Entries():
            return cast("S", _masked_items(statement, at, secret=secret, kept=kept))
        case _:
            return statement


def _masked_items(
    statement: Exact | Items | Entries,
    at: Path,
    *,
    secret: bool,
    kept: frozenset[Path],
) -> Exact | Items | Entries:
    if isinstance(statement, Exact):
        done = tuple(
            _masking(cast("Statement", item), there, secret=secret, kept=kept)
            for item, there in _below(statement, at)
        )
        return replace(statement, items=done)
    listed = tuple(
        e
        if isinstance(e, Refused) or e.body is None
        else replace(
            e,
            body=_masking(e.body, at.child(_last(e.path)), secret=secret, kept=kept),
        )
        for e in statement.entries
    )
    return replace(statement, entries=listed)


def _masked_entry(
    entry: Stated | Chosen | Refused,
    at: Path,
    keys: frozenset[str],
    kept: frozenset[Path],
) -> Stated | Chosen | Refused:
    match entry:
        case Stated(field=field, value=value) if not isinstance(value, Refused):
            there = at.child(_last(value.path))
            return replace(
                entry,
                value=_masking(value, there, secret=is_secret(field), kept=kept),
            )
        case Refused(key=str() as key, source=source) if key in keys:
            return replace(entry, source=_hidden(source))
        case _:
            return entry


def _secret_keys(
    statement: Statement, at: Path, kept: frozenset[Path]
) -> Iterator[str]:
    """The secret keys a variant's reading leaves unkept, which another may refuse."""
    if isinstance(statement, Fields):
        for entry in statement.stated:
            if not isinstance(entry, Stated) or not is_secret(entry.field):
                continue
            value = entry.value
            if isinstance(value, Refused) or at.child(_last(value.path)) not in kept:
                yield entry.key


def _secret_places(
    statement: Statement | None, at: Path, *, secret: bool = False
) -> Iterator[Path]:
    """The places *statement* states a secret's value at."""
    match statement:
        case Given() | Exact() if secret:
            yield at
        case Pin(value=value):
            yield from _secret_places(value, at, secret=secret)
        case Choice(readings=readings):
            for _, reading in readings:
                yield from _secret_places(reading, at, secret=secret)
        case Fields(stated=stated):
            for entry in stated:
                if isinstance(entry, Stated) and not isinstance(entry.value, Refused):
                    there = at.child(_last(entry.value.path))
                    yield from _secret_places(
                        entry.value, there, secret=is_secret(entry.field)
                    )
        case Exact() | Items() | Entries():
            for below, there in _below(statement, at):
                yield from _secret_places(below, there, secret=secret)
        case _:
            return


def _hidden(value: Json) -> Json:
    if is_list(value):
        return MASK if any(_hidden(item) == MASK for item in value) else value
    return MASK if isinstance(value, str) and value != "" else value


def _placed(
    levels: Sequence[Parsed],
    renames: Mapping[Path, Mapping[str, str]],
    places: Callable[[Statement | None, Path], Iterator[Path]],
) -> list[list[Path]]:
    """Each level's *places*, in level order, under the keys the levels end with."""
    keys: _Renames = {}
    placed: list[list[Path]] = []
    for level in reversed(levels):
        _level_renames(level.body, Path(), keys)
        placed.append(
            [_moved(_forward(p, keys), renames) for p in places(level.body, Path())]
        )
    return placed[::-1]


def _provenance(
    root: Object,
    levels: Sequence[Parsed],
    document: Json,
    renames: Mapping[Path, Mapping[str, str]],
) -> dict[Path, int]:
    last = _last_complete(levels)
    placed = _placed(levels, renames, _places)
    owner: dict[Path, int] = {}
    for index, level in enumerate(levels):
        if level.form == "complete":
            owner.clear()
        for path in placed[index]:
            owner[path] = index
    found: dict[Path, int] = {}
    for path in _places(parse(root, document, None).body, Path()):
        if not path.steps:
            continue
        held = owner.get(path)
        if held is None:
            held = last if last is not None else _nearest(owner, path)
        found[path] = held
    return found


def _forward(path: Path, keys: Mapping[Path, Mapping[str, str]]) -> Path:
    """*path* with each item key a level names it by under the key it ends with."""
    steps: list[Step] = []
    for step in path.steps:
        held = keys.get(Path(tuple(steps)))
        now = (
            held.get(key_text(step.key))
            if held is not None and isinstance(step, ItemStep)
            else None
        )
        steps.append(step if now is None else selector_step(now))
    return Path(tuple(steps))


def _level_renames(
    statement: Statement | None,
    at: Path,
    keys: _Renames,
    into: dict[Path, set[str]] | None = None,
) -> None:
    """Add the renames one level states to *keys*, each to the key it ends with."""
    if isinstance(statement, Items):
        _items_renames(statement, at, keys, into)
    match statement:
        case Pin(value=value):
            _level_renames(value, at, keys, into)
        case Choice(readings=readings):
            for _, reading in readings:
                _level_renames(reading, at, keys, into)
        case Fields() | Exact() | Items() | Entries():
            for below, there in _below(statement, at):
                _level_renames(below, there, keys, into)
        case _:
            return


def _items_renames(
    statement: Items, at: Path, keys: _Renames, into: dict[Path, set[str]] | None
) -> None:
    place = Place(at, statement.node, None)
    forward = _forward(at, keys)
    held = keys.setdefault(forward, {})
    named = set[str]() if into is None else into.setdefault(forward, set[str]())
    for entry in statement.entries:
        if isinstance(entry, Refused):
            continue
        step = _last(entry.path)
        if not isinstance(step, ItemStep):
            continue
        key, new = key_text(step.key), _new_name(place, entry)
        end = held.get(new or key, new or key)
        named.update((*(() if new is None else (new,)), *((key,) if entry.was else ())))
        for former in (*entry.was, *(() if new is None else (key,))):
            held[former] = end


def _nearest(owner: Mapping[Path, int], path: Path) -> int:
    for size in range(len(path.steps) - 1, -1, -1):
        held = owner.get(Path(path.steps[:size]))
        if held is not None:
            return held
    return max(owner.values(), default=0)


def _places(statement: Statement | None, at: Path) -> Iterator[Path]:
    match statement:
        case Pin(value=value):
            yield from _places(value, at)
        case Choice(readings=readings):
            for _, reading in readings:
                yield from _places(reading, at)
        case Given() | Null() | Mask() | Fields() | Exact() | Items() | Entries():
            yield at
            for below, there in _below(statement, at):
                yield from _places(below, there)
        case None:
            yield at
        case _:
            return


def _below(
    statement: Fields | Exact | Items | Entries | Given | Null | Mask, at: Path
) -> Iterator[tuple[Statement | None, Path]]:
    match statement:
        case Fields(stated=stated):
            for entry in stated:
                if isinstance(entry, Stated) and not isinstance(entry.value, Refused):
                    yield entry.value, at.child(_last(entry.value.path))
                elif isinstance(entry, Chosen):
                    yield None, at.child(_last(entry.path))
        case Exact(node=node, items=items):
            list_at = Place(at, node, None)
            for j, item in enumerate(items):
                key = key_of(list_at, unparse(item), UNSCOPED)
                yield item, at.child(AtStep(j) if key is None else ItemStep(key))
        case Items(entries=listed) | Entries(entries=listed):
            for entry in listed:
                if not isinstance(entry, Refused):
                    yield entry.body, at.child(_last(entry.path))
        case _:
            return


def _last(path: Path) -> Step:
    return path.steps[-1]


def _stated[E: ItemStatement | EntryStatement](entry: E | Refused, at: Path) -> E:
    if isinstance(entry, Refused):
        raise _raised(entry, at)
    return entry


def _read(at: Place, entry: ItemStatement | Refused) -> ItemStatement:
    return salvaged(at, entry) if isinstance(entry, Refused) else entry
