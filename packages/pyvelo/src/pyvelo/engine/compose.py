from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Literal, cast

from pyvelo.engine import layers, legacy
from pyvelo.engine.grammar import (
    NEW,
    OP,
    PIN,
    POSITION,
    To,
    key_parts,
    keyed_body,
    node_objects,
    node_variants,
    op_of,
    place_slot,
    selector_step,
    selects_items,
    unpinned,
    wanted,
)
from pyvelo.engine.json import (
    Absent,
    Json,
    copy_json,
    is_dict,
    is_list,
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
from pyvelo.engine.paths import (
    AtStep,
    EntryStep,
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
from pyvelo.engine.reading import check_json, field_changed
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
from pyvelo.engine.secrets import is_mask, is_secret
from pyvelo.engine.text import KeyScalar, key_text

type _Form = Literal["object", "items", "entries", "literal"]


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


def _dict_form(here: Place, value: dict[str, Json], under: Json) -> tuple[_Form, Place]:
    node = here.node
    if node_objects(node):
        picked = place_variant(here, value)
        if not (
            isinstance(node, Union)
            and is_list(under)
            and selects_items(node, picked, value)
        ):
            return "object", here
    for choice in node_variants(node):
        at = Place(here.path, choice, here.field)
        if isinstance(choice, List):
            return "items", at
        if isinstance(choice, Map) and node_objects(choice.value):
            return "entries", at
    return "literal", here


def _list_of(here: Place) -> Place | None:
    for choice in node_variants(here.node):
        if isinstance(choice, List):
            return Place(here.path, choice, here.field)
    return None


def _token(at: Place, selector: str) -> str:
    if selector.startswith(NEW) or position_of(selector) is not None:
        return selector
    written = written_key(at, selector)
    return selector if written is None else key_text(written)


def _same_item(at: Place, a: str, b: str) -> bool:
    if a.startswith(NEW) or b.startswith(NEW):
        return False
    return _token(at, a) == _token(at, b)


def _renamed(at: Place, selector: str, body: dict[str, Json]) -> str | None:
    chains = key_fields(at)
    written = written_key(at, selector)
    if chains is None or written is None or position_of(selector) is not None:
        return None
    filled = keyed_body(
        at.path, body, chains, key_parts(written), fold=False, keep=True
    )
    new = key_of(at, filled, UNSCOPED)
    if new is None or key_text(new) == key_text(written):
        return None
    return key_text(new)


def _reorders(ops: dict[str, Json]) -> bool:
    return any(
        selector.startswith(NEW)
        or (is_dict(value) and (POSITION in value or OP in value))
        for selector, value in ops.items()
    )


def _places(ops: dict[str, Json]) -> bool:
    return any(
        selector.startswith(NEW)
        or (is_dict(value) and (POSITION in value or value.get(OP) == "add"))
        for selector, value in ops.items()
    )


def _anchor_of(value: Json) -> str | None:
    if not is_dict(value):
        return None
    position = value.get(POSITION)
    if not is_dict(position) or len(position) != 1:
        return None
    anchor = next(iter(position.values()))
    return anchor if isinstance(anchor, str) else None


def _fresh(selector: str, taken: Mapping[str, Json]) -> str:
    found, count = selector, 0
    while found in taken:
        count += 1
        found = f"{selector}~{count}"
    return found


def _entry_step(node: Map, key: str) -> EntryStep:
    if node.key.types and all(t is int for t in node.key.types) and key.isdigit():
        return EntryStep(int(key))
    return EntryStep(key)


def _wire_text(path: Path, root: Object) -> str:
    for end in range(len(path.steps), -1, -1):
        try:
            return render(Path(path.steps[:end]), root, "wire")
        except PathError:
            continue
    return ""


def _flag_off_beside_change(
    obj: Object, flagged: dict[str, Json], other: dict[str, Json]
) -> bool:
    flags = {f.wire for f in legacy.flag_fields(obj)}
    if not flags:
        return False

    def wire(key: str) -> str:
        named = obj.by_key(key)
        return key if named is None else named.wire

    return any(
        wire(key) in flags and value is not True for key, value in flagged.items()
    ) and any(wire(key) not in flags for key in other)


def _governed_change(within: Place, named: Field, a: Json, b: Json) -> bool:
    return field_changed(within, named, {named.wire: a}, {named.wire: b}, UNSCOPED)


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
    at: Place, values: dict[int, Json], order: list[int], text: str
) -> int | None:
    slots = [slot for slot in sorted(values) if slot in order]
    found = select_all(at, [values[slot] for slot in slots], text, UNSCOPED)
    return slots[found[0]] if len(found) == 1 else None


def _renamed_anchor(at: Place, value: Json, renamed: Mapping[str, str]) -> Json:
    anchor = _anchor_of(value)
    if anchor is None or _token(at, anchor) not in renamed or not is_dict(value):
        return value
    position = cast("dict[str, Json]", value[POSITION])
    side = next(iter(position))
    return {**value, POSITION: {side: renamed[_token(at, anchor)]}}


@dataclass(slots=True)
class _Worked:
    p: list[Json]
    pp: Path
    values: dict[int, Json]
    added: list[int] = field(default_factory=list[int])
    deleted: set[int] = field(default_factory=set[int])
    moves: list[tuple[int, Json, Path]] = field(
        default_factory=list[tuple[int, Json, Path]]
    )


@dataclass(slots=True)
class _Merged:
    p: dict[str, Json]
    pp: Path
    entries: dict[str, Json]
    later: dict[str, Json] = field(default_factory=dict[str, Json])
    renamed: dict[str, str] = field(default_factory=dict[str, str])
    away: dict[str, str] = field(default_factory=dict[str, str])

    def renames(self, at: Place) -> None:
        for selector, value in self.p.items():
            op = op_of(self.pp.child(selector_step(selector)), value)
            new = None if op.kind == "delete" else _renamed(at, selector, op.body)
            if new is not None:
                self.renamed[new] = selector
                self.away[_token(at, selector)] = selector


def _members(obj: Object, group: Group, doc: dict[str, Json]) -> list[str]:
    wires = {obj.field(attr).wire for attr in group.members}
    return [k for k in doc if (n := obj.by_key(k)) is not None and n.wire in wires]


@dataclass(slots=True)
class _Composer:
    root: Object
    inheritable: int = 0
    disagreed: bool = False
    built: int = 0

    def replaced(self, p: Json, q: Json) -> Json:
        if self.inheritable and not same_json(p, q):
            self.disagreed = True
        return copy_json(q)

    def refuse(self, at: Path, first: Path) -> DocumentError:
        return DocumentError(at, "compose", {"first": _wire_text(first, self.root)})

    def value(self, here: Place, p: Json, pp: Path, q: Json, qp: Path) -> Json:
        if is_mask(q) and is_secret(here.field):
            return copy_json(p)
        p_pin, p_value = unpinned(pp, p)
        q_pin, q_value = unpinned(qp, q)
        if q_value is None and not q_pin:
            return self.replaced(p_value, None)
        inner = self.inner(here, p_value, pp, q_value, qp)
        return {PIN: inner} if p_pin or q_pin else inner

    def into_built(self, here: Place, p: Json, pp: Path, q: Json, qp: Path) -> Json:
        self.built += 1
        try:
            return self.value(here, p, pp, q, qp)
        finally:
            self.built -= 1

    def field(
        self,
        at: tuple[Place, Field],
        first: tuple[Json, Path],
        then: tuple[Json, Path],
        *,
        governed: bool,
    ) -> Json:
        (within, named), (p, pp), (q, qp) = at, first, then
        here = field_place(within, named)
        inherits = layers.kind(named) == "inheritable"
        merged = (self.inherited if inherits else self.value)(here, p, pp, q, qp)
        if governed and self.flag_lost(at, first, then, merged):
            raise self.refuse(qp, pp)
        return merged

    def flag_lost(
        self,
        at: tuple[Place, Field],
        first: tuple[Json, Path],
        then: tuple[Json, Path],
        merged: Json,
    ) -> bool:
        (within, named), (p, pp), (q, qp) = at, first, then
        if self.built:
            return _governed_change(within, named, p, merged)
        here = field_place(within, named)
        try:
            back = _Composer(self.root, self.inheritable).value(here, q, qp, p, pp)
        except DocumentError:
            return True
        return _governed_change(within, named, back, merged)

    def inner(self, here: Place, p: Json, pp: Path, q: Json, qp: Path) -> Json:
        if is_list(q):
            return self.list_value(here, p, pp, q, qp)
        form, at = _dict_form(here, q, p) if is_dict(q) else ("literal", here)
        if form == "literal" or not is_dict(q):
            return self.replaced(p, q)
        if form == "items" and is_list(p):
            return self.onto_list(at, p, pp, q, qp)
        if not is_dict(p):
            raise self.refuse(qp, pp)
        merge = {
            "object": self.object,
            "items": self.operations,
            "entries": self.entries,
        }[form]
        return merge(here if form == "object" else at, p, pp, q, qp)

    def object(
        self, here: Place, p: dict[str, Json], pp: Path, q: dict[str, Json], qp: Path
    ) -> Json:
        node = here.node
        tag = node.tag if isinstance(node, Union) else None
        if _kind_change(tag, p, q):
            raise self.refuse(qp, pp)
        chosen = _object_at(here, p, q)
        obj = cast("Object", chosen.node)
        if _flag_off_beside_change(obj, p, q) or _flag_off_beside_change(obj, q, p):
            raise self.refuse(qp, pp)
        governed = layers.governed(obj) if legacy.flag_fields(obj) else ()
        out: dict[str, Json] = {}
        held: dict[str, str] = {}
        for key, value in p.items():
            named = obj.by_key(key)
            if named is None:
                if not _retagged(tag, p, q):
                    out[key] = copy_json(value)
                continue
            held[named.wire] = key
            out[key] = copy_json(value)
        for key, value in q.items():
            named = obj.by_key(key)
            mine = None if named is None else held.get(named.wire)
            if named is None and key in p:
                out[key] = self.replaced(p[key], value)
                continue
            if named is None or mine is None:
                if named is not None and self.built:
                    self.check_new((chosen, named), governed, value, qp, pp)
                out[key] = copy_json(value)
                continue
            step = FieldStep(named.wire)
            out[mine] = self.field(
                (chosen, named),
                (p[mine], pp.child(step)),
                (value, qp.child(step)),
                governed=named in governed,
            )
        self.groups(obj, (p, pp), (q, qp), out)
        return out

    def check_new(
        self,
        at: tuple[Place, Field],
        governed: tuple[Field, ...],
        q: Json,
        qp: Path,
        pp: Path,
    ) -> None:
        within, named = at
        new = named in governed and field_changed(
            within, named, {}, {named.wire: q}, UNSCOPED
        )
        if new or layers.holds_flags(field_place(within, named), q):
            raise self.refuse(qp.child(FieldStep(named.wire)), pp)

    def groups(
        self,
        obj: Object,
        first: tuple[dict[str, Json], Path],
        then: tuple[dict[str, Json], Path],
        out: dict[str, Json],
    ) -> None:
        (p, pp), (q, qp) = first, then
        for group in obj.groups:
            stated = _members(obj, group, q)
            if any(q[key] is None for key in stated):
                out.update(dict.fromkeys(_members(obj, group, out)))
            elif stated and any(p[key] is None for key in _members(obj, group, p)):
                wire = cast("Field", obj.by_key(stated[0])).wire
                raise self.refuse(qp.child(FieldStep(wire)), pp)

    def inherited(self, here: Place, p: Json, pp: Path, q: Json, qp: Path) -> Json:
        q_pin, q_value = unpinned(qp, q)
        if p is None and q_value is not None and not q_pin:
            raise self.refuse(qp, pp)
        outer, self.disagreed = self.disagreed, False
        self.inheritable += 1
        try:
            found = self.value(here, p, pp, q, qp)
        finally:
            self.inheritable -= 1
        disagreed, self.disagreed = self.disagreed, outer or self.disagreed
        if not disagreed or found is None or unpinned(qp, found)[0]:
            return found
        return {PIN: found}

    def list_value(
        self, here: Place, p: Json, pp: Path, q: list[Json], qp: Path
    ) -> Json:
        at = _list_of(here)
        node = None if at is None else at.node
        if (
            at is None
            or not isinstance(node, List)
            or not isinstance(node.identity, Keyed | Positional | ByValue)
            or not node_objects(node.item)
        ):
            return self.replaced(p, q)
        if is_list(p):
            return self.lists(at, p, pp, q, qp)
        if is_dict(p) and _dict_form(here, p, None)[0] == "items":
            return self.operations_then_list(at, p, pp, q, qp)
        raise self.refuse(qp, pp)

    def lists(
        self, at: Place, p: list[Json], pp: Path, q: list[Json], qp: Path
    ) -> Json:
        paired = {j: i for i, j in pair_document(at, p, q, UNSCOPED).pairs}
        out: list[Json] = []
        for j, item in enumerate(q):
            i = paired.get(j)
            where = qp.child(AtStep(j))
            if i is None:
                if _may_pair(at, item):
                    raise self.refuse(where, pp)
                out.append(copy_json(item))
            else:
                out.append(
                    self.into_built(
                        item_place(at, AtStep(j)),
                        p[i],
                        pp.child(AtStep(i)),
                        item,
                        where,
                    )
                )
        return out

    def operations_then_list(
        self, at: Place, p: dict[str, Json], pp: Path, q: list[Json], qp: Path
    ) -> Json:
        if _positional(at) and _reorders(p):
            raise self.refuse(qp, pp)
        out = [copy_json(item) for item in q]
        for selector, value in p.items():
            where = pp.child(selector_step(selector))
            op = op_of(where, value)
            if selector.startswith(NEW):
                continue
            if position_of(selector) is not None:
                raise self.refuse(qp, where)
            found = select_all(at, q, selector, UNSCOPED)
            new = None if op.kind == "delete" else _renamed(at, selector, op.body)
            if new is not None:
                found = select_all(at, q, new, UNSCOPED)
            if op.kind == "delete" or new is not None or len(found) > 1:
                if found:
                    raise self.refuse(qp.child(AtStep(found[0])), where)
                continue
            if found and self.pairs(at, op.body, q[found[0]], qp, where):
                j = found[0]
                if op.kind != "add" and layers.holds_flags(
                    item_place(at, AtStep(j)), op.body
                ):
                    raise self.refuse(qp.child(AtStep(j)), where)
                out[j] = self.into_built(
                    item_place(at, AtStep(j)), op.body, where, q[j], qp.child(AtStep(j))
                )
        return out

    def pairs(self, at: Place, body: Json, item: Json, qp: Path, where: Path) -> bool:
        alt = alt_of(at, item, UNSCOPED)
        if alt is None:
            return True
        mine = alt_of(at, body, UNSCOPED)
        if mine is None:
            raise self.refuse(qp, where)
        return mine == alt

    def created(
        self, at: Place, where: Path, pp: Path, selector: str, body: dict[str, Json]
    ) -> Json:
        node = cast("List", at.node)
        written = written_key(at, selector)
        if written is None or position_of(selector) is not None:
            raise self.refuse(where, pp)
        chains = key_fields(at)
        if chains is not None:
            fold = isinstance(node.identity, Keyed) and node.identity.fold_case
            return keyed_body(where, body, chains, key_parts(written), fold=fold)
        if node_objects(node.item):
            raise self.refuse(where, pp)
        if body:
            raise DocumentError(where, "directive")
        return cast("KeyScalar", written)

    def onto_list(
        self, at: Place, p: list[Json], pp: Path, q: dict[str, Json], qp: Path
    ) -> Json:
        if (
            node_objects(cast("List", at.node).item)
            and _positional(at)
            and _reorders(q)
        ):
            raise self.refuse(qp, pp)
        work = _Worked(p, pp, {i: copy_json(item) for i, item in enumerate(p)})
        for selector, value in q.items():
            self.onto_item(at, work, selector, value, qp.child(selector_step(selector)))
        moved = {slot for slot, _, _ in work.moves}
        order = [i for i in range(len(p)) if i not in work.deleted]
        order.extend(slot for slot in work.added if slot not in moved)
        for slot, position, where in work.moves:
            edge, text = wanted(where, position)
            anchor = (
                None if text is None else _anchor_slot(at, work.values, order, text)
            )
            if text is not None and (anchor is None or anchor == slot):
                raise self.refuse(where, pp)
            place_slot(order, slot, To(edge, anchor))
        return [work.values[slot] for slot in order]

    def onto_item(
        self, at: Place, work: _Worked, selector: str, value: Json, where: Path
    ) -> None:
        op = op_of(where, value)
        new = selector.startswith(NEW)
        found = () if new else select_all(at, work.p, selector, UNSCOPED)
        if len(found) > 1 or (found and op.kind == "add"):
            raise self.refuse(where, work.pp)
        if op.kind == "delete":
            work.deleted.update(found)
            return
        if found:
            slot = found[0]
            work.values[slot] = self.into_built(
                item_place(at, AtStep(slot)),
                work.p[slot],
                work.pp.child(AtStep(slot)),
                op.body,
                where,
            )
        else:
            given = (
                copy_json(op.body)
                if new
                else self.created(at, where, work.pp, selector, op.body)
            )
            if node_objects(cast("List", at.node).item) and _may_pair(at, given):
                raise self.refuse(where, work.pp)
            slot = len(work.p) + len(work.added)
            work.values[slot] = given
            work.added.append(slot)
        if not isinstance(op.position, Absent) and not own_order(at):
            work.moves.append((slot, op.position, where))

    def operations(
        self, at: Place, p: dict[str, Json], pp: Path, q: dict[str, Json], qp: Path
    ) -> Json:
        merged = _Merged(p, pp, {s: copy_json(v) for s, v in p.items()})
        merged.renames(at)
        for selector, value in q.items():
            where = qp.child(selector_step(selector))
            if position_of(selector) is not None and _reorders(p):
                raise self.refuse(where, pp)
            self.merge_item(at, merged, selector, value, where)
        result = merged.entries | merged.later
        self.check_anchors(at, result, qp, pp)
        return result

    def merge_item(
        self, at: Place, merged: _Merged, selector: str, value: Json, where: Path
    ) -> None:
        entries, later = merged.entries, merged.later
        stated = _renamed_anchor(at, value, merged.renamed)
        q_op = op_of(where, stated)
        mine = self.mine(at, merged, selector, where)
        if mine is None:
            if q_op.kind == "add" and isinstance(q_op.position, Absent):
                stated = self.last(merged.p, stated)
            later[_fresh(selector, entries | later)] = copy_json(stated)
            return
        first = merged.pp.child(selector_step(mine))
        found = self.entry(at, mine, p=entries[mine], pp=first, q=stated, qp=where)
        if (
            found is not None
            and found[0] == mine
            and (isinstance(q_op.position, Absent) or q_op.kind == "delete")
        ):
            entries[mine] = found[1]
            return
        del entries[mine]
        if found is None:
            return
        if any(
            (anchor := _anchor_of(other)) is not None and _same_item(at, mine, anchor)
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
            raise self.refuse(where, merged.pp.child(selector_step(merged.away[token])))
        if found is None:
            found = next(
                (s for s in merged.entries if _same_item(at, s, selector)), None
            )
        return found

    @staticmethod
    def last(p: dict[str, Json], value: Json) -> Json:
        if not _reorders(p) or not is_dict(value):
            return value
        return {**value, POSITION: "last"}

    def entry(  # noqa: PLR0913 (the item's place, selector and both sides)
        self, at: Place, mine: str, *, p: Json, pp: Path, q: Json, qp: Path
    ) -> tuple[str, Json] | None:
        p_op, q_op = op_of(pp, p), op_of(qp, q)
        if p_op.kind == "delete":
            if q_op.kind != "delete":
                raise self.refuse(qp, pp)
            return mine, copy_json(p)
        if q_op.kind == "delete":
            if p_op.kind == "add" or mine.startswith(NEW):
                return None
            return mine, {OP: "delete"}
        here = item_place(at, selector_step(mine))
        merge = (
            self.into_built
            if p_op.kind == "add" or mine.startswith(NEW)
            else self.value
        )
        body = merge(here, p_op.body, pp, q_op.body, qp)
        out: dict[str, Json] = {OP: "add"} if p_op.kind == "add" else {}
        if is_dict(body):
            out.update(body)
            new = _renamed(at, mine, body)
            if new is not None and _renamed(at, mine, p_op.body) is None:
                if p_op.kind != "add":
                    raise self.refuse(qp, pp)
                mine = new
        position = (
            q_op.position if not isinstance(q_op.position, Absent) else p_op.position
        )
        if not isinstance(position, Absent):
            out[POSITION] = copy_json(position)
        return mine, out

    def check_anchors(
        self, at: Place, entries: dict[str, Json], qp: Path, pp: Path
    ) -> None:
        deleted = [
            s for s, v in entries.items() if is_dict(v) and v.get(OP) == "delete"
        ]
        for selector, value in entries.items():
            anchor = _anchor_of(value)
            if anchor is not None and any(_same_item(at, d, anchor) for d in deleted):
                raise self.refuse(qp.child(selector_step(selector)), pp)

    def entries(
        self, at: Place, p: dict[str, Json], pp: Path, q: dict[str, Json], qp: Path
    ) -> Json:
        node = cast("Map", at.node)
        out = {key: copy_json(value) for key, value in p.items()}
        for key, value in q.items():
            step = _entry_step(node, key)
            where = qp.child(step)
            if key not in out:
                out[key] = copy_json(value)
                continue
            first = pp.child(step)
            p_op, q_op = op_of(first, out[key]), op_of(where, value)
            if p_op.kind == "delete":
                if q_op.kind != "delete":
                    raise self.refuse(where, first)
                continue
            if q_op.kind == "delete":
                out[key] = {OP: "delete"}
                continue
            merge = self.into_built if p_op.kind == "add" else self.value
            body = merge(entry_place(at, key), p_op.body, first, q_op.body, where)
            out[key] = (
                {OP: "add", **body} if p_op.kind == "add" and is_dict(body) else body
            )
        return out


def _root_document(document: Json) -> dict[str, Json]:
    check_json(document, Path())
    if not is_dict(document):
        raise DocumentError(Path(), "not_json")
    return document


def compose(root: Object, p: Json, q: Json) -> Json:
    first, then = _root_document(p), _root_document(q)
    return _Composer(root).object(root_place(root), first, Path(), then, Path())


@dataclass(frozen=True, slots=True)
class _Conflicts:
    found: list[Path] = field(default_factory=list[Path])

    def value(self, here: Place, p: Json, q: Json, path: Path) -> None:
        _, p_value = unpinned(path, p)
        _, q_value = unpinned(path, q)
        if is_secret(here.field) and (is_mask(p_value) or is_mask(q_value)):
            return
        if is_dict(p_value) and is_dict(q_value):
            form, at = _dict_form(here, q_value, p_value)
            if form == _dict_form(here, p_value, q_value)[0] != "literal":
                self.within(form, at, p_value, q_value, path)
                return
        if not same_json(p_value, q_value):
            self.found.append(path)

    def within(
        self, form: _Form, at: Place, p: dict[str, Json], q: dict[str, Json], path: Path
    ) -> None:
        if form == "object":
            self.object(at, p, q, path)
        elif form == "items":
            self.operations(at, p, q, path)
        else:
            self.entries(at, p, q, path)

    def object(
        self, here: Place, p: dict[str, Json], q: dict[str, Json], path: Path
    ) -> None:
        node = here.node
        tag = node.tag if isinstance(node, Union) else None
        if _kind_change(tag, p, q) or _kind_change(tag, q, p):
            self.found.append(path)
            return
        chosen = _object_at(here, p, q)
        obj = cast("Object", chosen.node)
        held = {f.wire: key for key in p if (f := obj.by_key(key)) is not None}
        for key, value in q.items():
            named = obj.by_key(key)
            if named is None:
                if key in p and not same_json(p[key], value):
                    self.found.append(path.child(FieldStep(key)))
                continue
            if named.wire in held:
                self.value(
                    field_place(chosen, named),
                    p[held[named.wire]],
                    value,
                    path.child(FieldStep(named.wire)),
                )

    def operations(
        self, at: Place, p: dict[str, Json], q: dict[str, Json], path: Path
    ) -> None:
        if not own_order(at) and _places(p) and _places(q):
            self.found.append(path)
        names_p = {s: self.names(at, s, v) for s, v in p.items()}
        names_q = {s: self.names(at, s, v) for s, v in q.items()}
        for mine, p_value in p.items():
            for theirs, q_value in q.items():
                if _same_item(at, mine, theirs):
                    self.item(at, mine, p_value, q_value, path)
                elif (
                    position_of(mine) is not None
                    or position_of(theirs) is not None
                    or names_p[mine] & names_q[theirs]
                ):
                    self.found.append(path.child(selector_step(theirs)))
        self.anchors(at, p, q, path)
        self.anchors(at, q, p, path)

    @staticmethod
    def names(at: Place, selector: str, value: Json) -> set[str]:
        if selector.startswith(NEW):
            return set()
        found = {_token(at, selector)}
        body = value if is_dict(value) else {}
        for read in (key_of, alt_of):
            named = read(at, body, UNSCOPED)
            if named is not None:
                found.add(key_text(named))
        new = _renamed(at, selector, body) if OP not in body else None
        if new is not None:
            found.add(new)
        return found

    def item(self, at: Place, selector: str, p: Json, q: Json, path: Path) -> None:
        where = path.child(selector_step(selector))
        p_op, q_op = op_of(where, p), op_of(where, q)
        if (p_op.kind == "delete") != (q_op.kind == "delete"):
            self.found.append(where)
            return
        if not isinstance(p_op.position, Absent) and not isinstance(
            q_op.position, Absent
        ):
            self.found.append(where)
        self.value(item_place(at, selector_step(selector)), p_op.body, q_op.body, where)

    def anchors(
        self, at: Place, p: dict[str, Json], q: dict[str, Json], path: Path
    ) -> None:
        for selector, value in p.items():
            if not is_dict(value) or value.get(OP) != "delete":
                continue
            if any(
                (anchor := _anchor_of(other)) is not None
                and _same_item(at, selector, anchor)
                for other in q.values()
            ):
                self.found.append(path.child(selector_step(selector)))

    def entries(
        self, at: Place, p: dict[str, Json], q: dict[str, Json], path: Path
    ) -> None:
        node = cast("Map", at.node)
        for key, value in q.items():
            if key not in p:
                continue
            where = path.child(_entry_step(node, key))
            p_op, q_op = op_of(where, p[key]), op_of(where, value)
            if (p_op.kind == "delete") != (q_op.kind == "delete"):
                self.found.append(where)
                continue
            self.value(entry_place(at, key), p_op.body, q_op.body, where)


def conflicts(root: Object, p: Json, q: Json) -> tuple[Path, ...]:
    first, other = _root_document(p), _root_document(q)
    found = _Conflicts()
    found.object(root_place(root), first, other, Path())
    unique = dict.fromkeys(found.found)
    return tuple(sorted(unique, key=lambda path: _wire_text(path, root)))
