import math
from collections.abc import Iterator
from dataclasses import replace
from typing import cast

from pyvelo.engine import choices
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    copy_json,
    is_dict,
    is_list,
)
from pyvelo.engine.layers import null_reads_as
from pyvelo.engine.normalize import fixed_record
from pyvelo.engine.pairing import (
    key_fields,
    label_fields,
    parsed_key,
    position_of,
    written_key,
)
from pyvelo.engine.parsed import (
    FORM,
    Choice,
    Chosen,
    Edge,
    Entries,
    EntryStatement,
    Exact,
    Fields,
    Form,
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
    is_new,
)
from pyvelo.engine.paths import (
    AtStep,
    EntryStep,
    FieldStep,
    ItemStep,
    Path,
)
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    root_place,
    variant,
)
from pyvelo.engine.records import FORM_UNKNOWN, DocumentError, DocumentRule
from pyvelo.engine.schema import (
    VCO_GENERATED,
    Field,
    Keyed,
    List,
    Map,
    Node,
    Object,
    Scalar,
    Union,
    module_of,
    node_objects,
    node_variants,
)
from pyvelo.engine.secrets import MASK, is_held, is_mask, is_reference, is_secret
from pyvelo.engine.text import KeyScalar, KeyValue, key_text

PIN = "_pin"


def list_object_arm(node: Node) -> Object | None:
    """The unambiguous object arm of a union that also accepts list selectors."""
    if isinstance(node, Union):
        objects = node_objects(node)
        if len(objects) == 1 and all(
            isinstance(v, Object | List) for v in node.variants
        ):
            return objects[0]
    return None


def selects_items(node: Union, picked: Place | None, value: dict[str, Json]) -> bool:
    return (
        picked is not None
        and isinstance(picked.node, Object)
        and any(isinstance(v, List) for v in node.variants)
        and (not value or any(picked.node.by_key(key) is None for key in value))
    )


OP = "_op"


POSITION = "_position"


EXACT = "_exact"


WAS = "_was"


def is_complete(document: Json) -> bool:
    return is_dict(document) and document.get(FORM) == "complete"


_DIRECTIVES = frozenset((OP, POSITION))


type _Op = tuple[ItemOp, dict[str, Json], Json | Absent]


def _op_of(value: Json) -> _Op | None:
    if not is_dict(value):
        return None
    body = {k: v for k, v in value.items() if k not in _DIRECTIVES}
    position = value.get(POSITION, ABSENT)
    match value.get(OP, ABSENT):
        case Absent():
            return "merge", body, position
        case "add":
            return "add", body, position
        case "replace":
            return "replace", body, position
        case "delete" if len(value) == 1:
            return "delete", body, position
        case _:
            return None


def _anchor_text(anchor: Json) -> str | None:
    if isinstance(anchor, str):
        return anchor
    if is_list(anchor) and anchor:
        parts = [p for p in anchor if isinstance(p, str | int | float)]
        if len(parts) == len(anchor):
            return key_text(parts[0] if len(parts) == 1 else tuple(parts))
    return None


def _wanted(at: Place, position: Json) -> Position | None:
    match position:
        case "first" | "last":
            return Position(position, None)
        case dict() if len(position) == 1:
            side, anchor = next(iter(position.items()))
            text = _anchor_text(anchor)
            if text is not None and side in ("before", "after"):
                return Position(cast("Edge", side), selector_at(at, text))
            return None
        case _:
            return None


def selector_at(at: Place, text: str) -> Selector:
    index, key = position_of(text), written_key(at, text)
    if is_new(text):
        return Selector(text, "new", index, key)
    if index is not None:
        return Selector(text, "position", index, key)
    return Selector(text, "text" if key is None else "key", index, key)


def writable_selector(at: Place, text: str) -> bool:
    found = selector_at(at, text)
    return found.form != "new" and found.key is not None and key_text(found.key) == text


def _same_part(given: Json, part: KeyScalar, *, fold: bool) -> bool:
    a, b = str(given), str(part)
    return a.casefold() == b.casefold() if fold else a == b


def keyed_body(  # noqa: PLR0913 (the body, its key and how parts compare)
    where: Path,
    body: dict[str, Json],
    chains: tuple[tuple[Field, ...], ...],
    parts: tuple[KeyScalar | None, ...],
    *,
    fold: bool,
    keep: bool = False,
) -> dict[str, Json]:
    result = copy_json(body)
    for chain, part in zip(chains, parts, strict=True):
        if part is None:
            continue
        holder = result
        for parent in chain[:-1]:
            key = parent.held_key(holder) or parent.wire
            child = holder.get(key)
            holder[key] = child = dict(child) if is_dict(child) else {}
            holder = child
        leaf = chain[-1]
        key = leaf.held_key(holder)
        if key is None:
            holder[leaf.wire] = part
        elif not keep and not _same_part(holder[key], part, fold=fold):
            raise DocumentError(where.child(FieldStep(leaf.wire)), "duplicate")
    return result


def key_shown(key: KeyValue) -> str:
    return key_text(key) if isinstance(key, tuple) else str(key)


def key_parts(key: KeyValue) -> tuple[KeyScalar | None, ...]:
    return key if isinstance(key, tuple) else (key,)


def selector_step(selector: str) -> ItemStep | AtStep:
    index = position_of(selector)
    if index is not None:
        return AtStep(index)
    parsed = parsed_key(selector)
    return ItemStep(selector if parsed is None else parsed)


_MAX_DEPTH = 64


def check_json(value: object, path: Path) -> None:
    if value is None or isinstance(value, bool | int | str):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise DocumentError(path, "not_json")
        return
    if not isinstance(value, list | dict) or len(path.steps) >= _MAX_DEPTH:
        raise DocumentError(path, "not_json")
    if isinstance(value, list):
        for index, item in enumerate(cast("list[object]", value)):
            check_json(item, path.child(AtStep(index)))
        return
    for key, item in cast("dict[object, object]", value).items():
        if not isinstance(key, str):
            raise DocumentError(path, "not_json")
        check_json(item, path.child(FieldStep(key)))


def entry_step(node: Map, key: str) -> EntryStep:
    if node.key.types and all(t is int for t in node.key.types) and key.isdigit():
        return EntryStep(int(key))
    return EntryStep(key)


def unmodeled(key: str, value: Json) -> Refused:
    return Refused("directive" if key.startswith("_") else "unknown_key", value, key)


def entry_statement(
    node: Map, key: str, body: Statement, where: Path
) -> EntryStatement | Refused:
    shown = unparse(body)
    if not is_dict(shown):
        return _refused_entry(key, shown)
    return EntryStatement(where.child(entry_step(node, key)), key, "merge", body)


def _refused_entry(selector: str, value: Json) -> Refused:
    return Refused("directive", value, selector)


def _position(at: Place, written: Json | Absent) -> Position | Refused | None:
    if isinstance(written, Absent):
        return None
    return _wanted(at, written) or Refused("directive", written)


def salvaged(at: Place, refused: Refused) -> ItemStatement:
    source = refused.source
    stated = is_dict(source)
    written = source.get(POSITION, ABSENT) if stated else ABSENT
    op: ItemOp = "delete" if stated and source.get(OP) == "delete" else "merge"
    selector = selector_at(at, cast("str", refused.key))
    return ItemStatement(Path(), selector, op, None, _position(at, written))


def _fixed_key(at: Place) -> str | None:
    chains = key_fields(at) or ()
    found = (fixed_record(named) for chain in chains for named in chain)
    return next((record for record in found if record is not None), None)


def _former(node: List, value: dict[str, Json]) -> tuple[str, ...] | DocumentRule:
    identity, was = node.identity, value[WAS]
    if not isinstance(identity, Keyed):
        return "directive"
    if not identity.renames:
        return "substance"
    if OP in value or not is_list(was) or not was:
        return "directive"
    names = tuple(name for name in was if isinstance(name, str))
    return names if len(names) == len(was) else "directive"


def _items(
    place: Place, node: List, document: dict[str, Json], scope: Scope | None
) -> Items:
    at = Place(place.path, node, place.field)
    entries: list[ItemStatement | Refused] = []
    for selector, value in document.items():
        step = selector_step(selector)
        was: tuple[str, ...] = ()
        plain = value
        if is_dict(value) and WAS in value:
            record = _fixed_key(at)
            if record is not None:
                data = (("record", record),)
                entries.append(Refused("record", value, selector, data))
                continue
            former = _former(node, value)
            if isinstance(former, str):
                entries.append(Refused(former, value, selector))
                continue
            was, plain = former, {k: v for k, v in value.items() if k != WAS}
        op = _op_of(plain)
        if op is None:
            entries.append(_refused_entry(selector, value))
            continue
        kind, body, position = op
        parsed = (
            None if kind == "delete" else parse_value(item_place(at, step), body, scope)
        )
        if parsed is not None and is_exact(parsed):
            entries.append(_refused_entry(selector, value))
            continue
        where = place.path.child(step)
        entries.append(
            ItemStatement(
                where,
                selector_at(at, selector),
                kind,
                parsed,
                _position(at, position),
                was,
            )
        )
    return Items(place.path, node, tuple(entries))


def _entries(
    place: Place, node: Map, document: dict[str, Json], scope: Scope | None
) -> Entries:
    at = Place(place.path, node, place.field)
    entries: list[EntryStatement | Refused] = []
    for key, value in document.items():
        step = entry_step(node, key)
        op = _op_of(value)
        if op is None or not isinstance(op[2], Absent):
            entries.append(_refused_entry(key, value))
            continue
        kind, body, _ = op
        parsed = (
            None
            if kind == "delete"
            else parse_value(entry_place(at, step.key), body, scope)
        )
        if parsed is not None and is_exact(parsed):
            entries.append(_refused_entry(key, value))
            continue
        entries.append(EntryStatement(place.path.child(step), key, kind, parsed))
    return Entries(place.path, node, tuple(entries))


def _fields(
    place: Place, obj: Object, document: dict[str, Json], scope: Scope | None
) -> Fields:
    at = Place(place.path, obj, place.field)
    stated: list[Stated | Chosen | Refused] = []
    seen: set[str] = set()
    for key, value in document.items():
        field = obj.by_key(key)
        found = None if field is not None else choices.recognized(at, scope, key, value)
        if found is not None:
            name, entry = found
            stated.append(Refused("duplicate", value, key) if name in seen else entry)
            seen.add(name)
        elif key.startswith("_") or field is None:
            stated.append(unmodeled(key, value))
        elif field.wire in seen:
            stated.append(Refused("duplicate", value, key))
        else:
            seen.add(field.wire)
            there = field_place(at, field)
            stated.append(Stated(key, field, _field(there, field, value, scope)))
    return Fields(place.path, tuple(stated))


def _reading(
    node: Node, place: Place, document: dict[str, Json], scope: Scope | None
) -> Fields | Items | Entries | Given | None:
    at = Place(place.path, node, place.field)
    match node:
        case Object():
            return _fields(at, node, document, scope)
        case List():
            return _items(at, node, document, scope)
        case Map() if node_objects(node.value):
            return _entries(at, node, document, scope)
        case Map():
            return Given(place.path, document)
        case _:
            return None


def pinned(value: Json) -> Json:
    return {PIN: value}


def is_exact(statement: Statement) -> bool:
    match statement:
        case Fields(exact=exact):
            return exact
        case Choice(readings=readings):
            return any(is_exact(read) for _, read in readings)
        case _:
            return False


def exactly(statement: Statement, *, exact: bool = True) -> Statement | None:
    """The object statement made exact or not, or None where no object is exact."""
    match statement:
        case Fields():
            return replace(statement, exact=exact)
        case Choice(readings=readings) if all(
            isinstance(read, Fields) for _, read in readings
        ):
            return Choice(
                statement.path,
                tuple((node, replace(read, exact=exact)) for node, read in readings),
            )
        case _:
            return None if exact else statement


def shown(statement: Statement) -> Json:
    """The statement printed without its exact form."""
    return unparse(cast("Statement", exactly(statement, exact=False)))


def _mapping(place: Place, document: dict[str, Json], scope: Scope | None) -> Statement:
    if len(document) == 1 and is_dict(inner := document.get(EXACT)):
        obj = list_object_arm(place.node)
        if obj is not None:
            return replace(_fields(place, obj, inner, scope), exact=True)
        found = exactly(_mapping(place, inner, scope))
        return Refused("directive", document) if found is None else found
    readings = [
        (node, found)
        for node in node_variants(place.node)
        if (found := _reading(node, place, document, scope)) is not None
    ]
    if all(isinstance(found, Given) for _, found in readings):
        return Given(place.path, document)
    if isinstance(place.node, Union):
        return Choice(place.path, tuple(readings))
    return readings[0][1]


def _sequence(place: Place, given: list[Json], scope: Scope | None) -> Statement:
    lists = [node for node in node_variants(place.node) if isinstance(node, List)]
    if not lists:
        return Given(place.path, given)
    picked = variant(place, given)
    node = picked.node if picked is not None else lists[0]
    node = node if isinstance(node, List) else lists[0]
    at = Place(place.path, node, place.field)
    items = [
        parse_value(item_place(at, AtStep(index)), item, scope)
        for index, item in enumerate(given)
    ]
    return Exact(
        place.path,
        node,
        tuple(
            Refused("directive", item) if is_exact(found) else found
            for found, item in zip(items, given, strict=True)
        ),
    )


def parse_value(place: Place, value: Json, scope: Scope | None) -> Statement:
    if is_dict(value):
        return _mapping(place, value, scope)
    if is_list(value):
        return _sequence(place, value, scope)
    return Given(place.path, value)


def _holds_string(node: Node) -> bool:
    if isinstance(node, Scalar):
        return str in node.types
    return isinstance(node, Union) and any(_holds_string(v) for v in node.variants)


def _secret(place: Place, value: Json) -> Statement | None:
    if is_mask(value):
        return Mask(place.path)
    if is_reference(value):
        node = place.node
        if isinstance(node, Object | Map) or (
            isinstance(node, Union) and not _holds_string(node)
        ):
            return Refused("reference_not_scalar", value)
        return Given(place.path, value)
    return None if is_held(value) else Refused("literal_secret", value)


def _field(
    place: Place,
    field: Field,
    value: Json,
    scope: Scope | None,
    *,
    pinned: bool = False,
) -> Statement:
    if not pinned and is_dict(value) and PIN in value:
        if len(value) != 1:
            return Refused("directive", value)
        return Pin(place.path, _field(place, field, value[PIN], scope, pinned=True))
    if is_secret(field):
        found = _secret(place, value)
        if found is not None:
            return found
    elif is_reference(value):
        return Refused("reference_not_secret", value)
    if value is None:
        return Null(place.path, None if scope is None else null_reads_as(field, scope))
    return parse_value(place, value, scope)


def parse_at(place: Place, value: Json, scope: Scope | None) -> Statement:
    if place.field is None:
        return parse_value(place, value, scope)
    return _field(place, place.field, value, scope)


def check_written(root: Object) -> None:
    """Refuse a document for a module the VCO generates on every save."""
    module = module_of(root)
    if module in VCO_GENERATED:
        raise DocumentError(Path(), "vco_generated", {"module": module})


def parse(root: Object, document: Json, scope: Scope | None) -> Parsed:
    check_written(root)
    check_json(document, Path())
    if not is_dict(document):
        raise DocumentError(Path(), "not_json")
    form, document = split_form(document)
    return Parsed(root, scope, _fields(root_place(root), root, document, scope), form)


def split_form(document: dict[str, Json]) -> tuple[Form, dict[str, Json]]:
    """The form a document's top level states, and the document without it."""
    if FORM not in document:
        return "patch", document
    given = document[FORM]
    if given != "complete":
        data: dict[str, Json] = {"value": given, "why": FORM_UNKNOWN}
        raise DocumentError(Path((FieldStep(FORM),)), "form_unknown", data)
    return "complete", {k: v for k, v in document.items() if k != FORM}


def _mapped(
    item: Stated | Chosen | Refused | ItemStatement | EntryStatement,
) -> tuple[str, Json]:
    match item:
        case Stated(key=key, value=value):
            return key, unparse(value)
        case Chosen(name=name, value=value):
            return name, value
        case Refused(key=str() as key, source=source):
            return key, source
        case Refused():
            raise TypeError("a refusal in a mapping names its key")
        case ItemStatement(
            selector=selector, op=op, body=body, position=position, was=was
        ):
            return selector.text, _operation(op, body, position, was)
        case EntryStatement(key=key, op=op, body=body):
            return key, _operation(op, body, None)


def _operation(
    op: ItemOp,
    body: Statement | None,
    position: Position | Refused | None,
    was: tuple[str, ...] = (),
) -> Json:
    printed: dict[str, Json] = {} if op == "merge" else {OP: op}
    if was:
        printed[WAS] = list(was)
    if body is not None:
        shown = unparse(body)
        if not is_dict(shown):
            raise TypeError("an item body prints as an object")
        printed.update(shown)
    match position:
        case None:
            pass
        case Refused(source=source):
            printed[POSITION] = source
        case Position(edge="first" | "last" as edge):
            printed[POSITION] = edge
        case Position(edge=edge, anchor=anchor):
            printed[POSITION] = {edge: None if anchor is None else anchor.text}
    return printed


def _composite(statement: Pin | Fields | Items | Entries | Choice | Exact) -> Json:
    match statement:
        case Pin(value=value):
            return {PIN: unparse(value)}
        case Fields(stated=entries, exact=True):
            return {EXACT: dict(_mapped(entry) for entry in entries)}
        case Fields(stated=entries) | Items(entries=entries) | Entries(entries=entries):
            return dict(_mapped(entry) for entry in entries)
        case Choice(readings=readings):
            return unparse(readings[0][1])
        case Exact(items=items):
            return [unparse(item) for item in items]


def unparse(statement: Statement | Parsed) -> Json:
    match statement:
        case Parsed(body=body, form="complete"):
            shown = unparse(body)
            return {FORM: "complete", **shown} if is_dict(shown) else shown
        case Parsed(body=body):
            return unparse(body)
        case Given(value=value) | Refused(source=value):
            return value
        case Null():
            return None
        case Mask():
            return MASK
        case _:
            return _composite(statement)


type _Part = (
    Statement | Stated | Chosen | ItemStatement | EntryStatement | Position | None
)


def _below(node: Pin | Fields | Items | Entries | Choice | Exact) -> tuple[_Part, ...]:
    match node:
        case Pin(value=value):
            return (value,)
        case Fields(stated=below) | Items(entries=below) | Entries(entries=below):
            return tuple(below)
        case Choice(readings=readings):
            return tuple(reading for _, reading in readings)
        case Exact(items=items):
            return items


def _walk(node: _Part) -> Iterator[Refused]:
    match node:
        case Refused():
            yield node
        case Stated(value=value) | EntryStatement(body=value):
            yield from _walk(value)
        case ItemStatement(body=body, position=position):
            yield from _walk(body)
            yield from _walk(position)
        case Pin() | Fields() | Items() | Entries() | Choice() | Exact():
            for part in _below(node):
                yield from _walk(part)
        case _:
            return


def wire_json(statement: Statement) -> Json:
    """A statement printed with every field under its wire name."""
    match statement:
        case Fields(stated=entries):
            return {
                e.field.wire: wire_json(e.value)
                for e in entries
                if isinstance(e, Stated)
            }
        case Exact(items=items):
            return [wire_json(item) for item in items]
        case _:
            return unparse(statement)


def refusals(parsed: Parsed | Statement) -> tuple[Refused, ...]:
    return tuple(_walk(parsed.body if isinstance(parsed, Parsed) else parsed))


def labelled(
    place: Place, body: Statement, name: str, scope: Scope | None, where: Path
) -> Statement | None:
    """The body with the list's label set to *name*, or None if the list has none."""
    chain = label_fields(place)
    printed = unparse(body)
    if chain is None or not is_dict(printed):
        return None
    filled = keyed_body(where, printed, (chain,), (name,), fold=False)
    return parse_at(item_place(place, ItemStep(name)), filled, scope)


def keyed(  # noqa: PLR0913 (the list place, the body, its key and where it is)
    place: Place,
    body: Statement,
    parts: tuple[KeyScalar | None, ...],
    scope: Scope | None,
    where: Path,
    *,
    keep: bool = False,
) -> Statement:
    chains = key_fields(place)
    printed = unparse(body)
    if chains is None or not is_dict(printed):
        return body
    node = place.node
    fold = (
        isinstance(node, List)
        and isinstance(node.identity, Keyed)
        and node.identity.fold_case
    )
    filled = keyed_body(where, printed, chains, parts, fold=fold, keep=keep)
    only = parts[0] if len(parts) == 1 else None
    step = ItemStep(only if only is not None else parts)
    return parse_at(item_place(place, step), filled, scope)
