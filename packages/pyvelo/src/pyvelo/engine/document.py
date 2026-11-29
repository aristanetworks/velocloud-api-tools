import math
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Literal, cast, get_args, get_origin

from pyvelo.engine import layers, legacy
from pyvelo.engine.diff import (
    Add,
    Edit,
    Replace,
    Set,
    apply,
    diff,
    diff_at,
    longest_run,
)
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.names import (
    NameLookup,
    NameNotFound,
    NamesNotLoaded,
    canonical_key,
    fill_named,
    is_name,
    resolve_text,
)
from pyvelo.engine.normalize import (
    canon,
    default_of,
    is_owned,
    new_item_id_field,
    own_order,
    strip_owned,
)
from pyvelo.engine.pairing import (
    ListKeys,
    Selection,
    alt_of,
    close_names,
    holding,
    item_step,
    key_fields,
    key_of,
    pair_document,
    pair_items,
    parsed_key,
    position_of,
    select,
    select_all,
    selection,
    selector_of,
    typed_text,
    value_at,
    written_key,
)
from pyvelo.engine.paths import (
    AtStep,
    EntryStep,
    FieldStep,
    ItemStep,
    Path,
    PathError,
    Step,
    parse,
    render,
)
from pyvelo.engine.places import (
    Layer,
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    object_children,
    root_place,
    tuple_place,
)
from pyvelo.engine.places import variant as place_variant
from pyvelo.engine.schema import (
    MODULE_NAMES,
    ByValue,
    Field,
    Group,
    Keyed,
    List,
    Map,
    Node,
    Object,
    Opaque,
    Positional,
    Scalar,
    Tag,
    Tuple,
    Union,
    Whole,
    check_value,
)
from pyvelo.engine.secrets import MASK, is_mask, is_secret, masked
from pyvelo.engine.text import KeyScalar, KeyValue, key_text

type DocumentRule = Literal[
    "not_json",
    "unknown_key",
    "directive",
    "duplicate",
    "null_refused",
    "masked_secret",
    "server_owned",
    "layer",
    "invalid",
    "names",
    "exists",
    "no_item",
    "several_items",
    "anchor",
    "anchor_profile",
    "nothing_to_delete",
    "close_name",
    "owns_place",
    "address",
    "compose",
    "not_expressible",
    "flag_contradicts",
]

type NoteRule = Literal["nothing_to_delete", "close_name", "not_idempotent"]


class DocumentError(ValueError):
    path: Path
    rule: DocumentRule
    data: Mapping[str, Json]

    def __init__(
        self, path: Path, rule: DocumentRule, data: Mapping[str, Json] | None = None
    ) -> None:
        super().__init__(f"{rule} at {path.steps}")
        self.path = path
        self.rule = rule
        self.data = {} if data is None else data


@dataclass(frozen=True, slots=True)
class Note:
    path: Path
    rule: NoteRule
    names: tuple[str, ...] = ()


def new_uuid() -> Json:
    return str(uuid.uuid4())


_UNSCOPED = Scope()


@dataclass(frozen=True, slots=True)
class Context:
    scope: Scope = _UNSCOPED
    profile: Value = ABSENT
    names: NameLookup | None = None
    new_id: Callable[[], Json] = field(default=new_uuid, compare=False)


_NO_CONTEXT = Context()


@dataclass(frozen=True, slots=True)
class Reading:
    value: Json
    notes: tuple[Note, ...] = ()
    pins: tuple[Path, ...] = ()
    reached: tuple[Path, ...] = ()
    ordered: tuple[Path, ...] = ()


@dataclass(frozen=True, slots=True)
class AnyItem:
    pass


type PatternStep = Step | AnyItem


@dataclass(frozen=True, slots=True)
class OwnedPattern:
    steps: tuple[PatternStep, ...]


type Owns = tuple[OwnedPattern, ...]


def _step_name(step: Step) -> str:
    match step:
        case FieldStep(wire):
            return wire
        case ItemStep(key):
            return key_text(key)
        case AtStep(index):
            return f"#{index}"
        case EntryStep(key):
            return str(key)


def nest(path: Path, document: Json) -> Json:
    nested: Json = document
    for step in reversed(path.steps):
        nested = {_step_name(step): nested}
    return nested


def address(root: Object, at: str | Path | None) -> Path:
    if at is None:
        return Path()
    if isinstance(at, Path):
        return at
    try:
        return parse(at, root, "shown")
    except PathError:
        pass
    try:
        return parse(at, root, "wire")
    except PathError:
        raise DocumentError(Path(), "address", {"at": at}) from None


def configuration_documents(document: Json) -> dict[str, Json]:
    if not is_dict(document):
        raise DocumentError(Path(), "not_json")
    vco_names = set(MODULE_NAMES.values())
    split: dict[str, Json] = {}
    for key, value in document.items():
        here = Path((FieldStep(key),))
        module = MODULE_NAMES.get(key, key)
        if module not in vco_names:
            raise DocumentError(here, "unknown_key")
        if module in split:
            raise DocumentError(here, "duplicate")
        if not is_dict(value):
            raise DocumentError(here, "not_json")
        split[module] = value
    return split


def _brackets(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    index = 0
    quoted = False
    start = -1
    while index < len(text):
        char = text[index]
        if quoted:
            if char == "\\":
                index += 1
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == "[" and start < 0:
            start = index
        elif char == "]" and start >= 0:
            spans.append((start, index + 1))
            start = -1
        index += 1
    return spans


def _star_positions(text: str) -> tuple[list[int], str]:
    stars: list[int] = []
    pieces: list[str] = []
    last = 0
    for number, (start, end) in enumerate(_brackets(text)):
        if text[start:end] == "[*]":
            stars.append(number)
            pieces.extend((text[last:start], "[#0]"))
            last = end
    pieces.append(text[last:])
    return stars, "".join(pieces)


def _variants(node: Node) -> tuple[Node, ...]:
    return node.variants if isinstance(node, Union) else (node,)


def _below(node: Node, step: Step) -> list[Node]:
    found: list[Node] = []
    for variant in _variants(node):
        if isinstance(step, FieldStep) and isinstance(variant, Object):
            member = variant.by_key(step.wire)
            if member is not None:
                found.append(member.node)
        elif isinstance(step, ItemStep | AtStep) and isinstance(variant, List):
            found.append(variant.item)
        elif (
            isinstance(step, AtStep)
            and isinstance(variant, Tuple)
            and step.index < len(variant.items)
        ):
            found.append(variant.items[step.index])
        elif isinstance(step, EntryStep) and isinstance(variant, Map):
            found.append(variant.value)
    return found


def _ends(root: Object, path: Path) -> list[Node]:
    nodes: list[Node] = [root]
    for step in path.steps:
        nodes = [below for node in nodes for below in _below(node, step)]
    return [variant for node in nodes for variant in _variants(node)]


def _end_fields(root: Object, path: Path) -> list[tuple[Object, Field]]:
    if not path.steps or not isinstance(path.steps[-1], FieldStep):
        return []
    wire = path.steps[-1].wire
    parents = [p for p in _ends(root, Path(path.steps[:-1])) if isinstance(p, Object)]
    return [(p, f) for p in parents if (f := p.by_key(wire)) is not None]


def _ownable_end(root: Object, path: Path) -> bool:
    if any(isinstance(end, List) for end in _ends(root, path)):
        return True
    return any(
        layers.kind(field) == "inheritable" or layers.group_of(obj, field) is not None
        for obj, field in _end_fields(root, path)
    )


def _below_inheritable(root: Object, path: Path) -> bool:
    return any(
        layers.kind(field) == "inheritable"
        for end in range(1, len(path.steps))
        for _, field in _end_fields(root, Path(path.steps[:end]))
    )


def parse_owned(text: str, root: Object, layer: Layer | None = None) -> OwnedPattern:
    stars, replaced = _star_positions(text)
    path = address(root, replaced)
    steps: list[PatternStep] = []
    number = 0
    for step in path.steps:
        if isinstance(step, ItemStep | AtStep):
            steps.append(AnyItem() if number in stars else step)
            number += 1
        else:
            steps.append(step)
    if not _ownable_end(root, path) or (
        layer == "edge" and _below_inheritable(root, path)
    ):
        raise DocumentError(path, "owns_place", {"at": text})
    return OwnedPattern(tuple(steps))


def _pattern_path(pattern: OwnedPattern) -> Path:
    return Path(
        tuple(AtStep(0) if isinstance(s, AnyItem) else s for s in pattern.steps)
    )


def _check_owns(root: Object, owns: Owns, layer: Layer | None) -> None:
    if layer != "edge":
        return
    for pattern in owns:
        path = _pattern_path(pattern)
        if _below_inheritable(root, path):
            raise DocumentError(path, "owns_place")


def _step_matches(pattern_step: PatternStep, step: Step) -> bool:
    if isinstance(pattern_step, AnyItem):
        return isinstance(step, ItemStep | AtStep)
    return pattern_step == step


def _agree(pattern: OwnedPattern, path: Path) -> bool:
    return all(
        _step_matches(p, s) for p, s in zip(pattern.steps, path.steps, strict=False)
    )


def matches(pattern: OwnedPattern, path: Path) -> bool:
    return len(pattern.steps) == len(path.steps) and _agree(pattern, path)


def covers(pattern: OwnedPattern, path: Path) -> bool:
    return len(pattern.steps) <= len(path.steps) and _agree(pattern, path)


def under(path: Path, pattern: OwnedPattern) -> bool:
    return len(path.steps) <= len(pattern.steps) and _agree(pattern, path)


def _object_variant(
    place: Place, field: Field, value: Json
) -> tuple[Place, Object] | None:
    chosen = place_variant(field_place(place, field), value)
    if chosen is None or not isinstance(chosen.node, Object):
        return None
    return chosen, chosen.node


def _field_changed(
    place: Place,
    field: Field,
    before: dict[str, Json],
    after: dict[str, Json],
    scope: Scope,
) -> bool:
    old = before.get(field.wire, ABSENT)
    new = after.get(field.wire, ABSENT)
    if is_dict(old) and is_dict(new):
        inner = _object_variant(place, field, old)
        if inner is not None and inner == _object_variant(place, field, new):
            return changed(inner[1], old, new, scope, place=inner[0])
    was = {} if isinstance(old, Absent) else {field.wire: old}
    now = {} if isinstance(new, Absent) else {field.wire: new}
    return bool(diff_at(place, was, now, scope))


def changed(
    obj: Object,
    before: Value,
    after: dict[str, Json],
    scope: Scope,
    *,
    place: Place | None = None,
) -> bool:
    here = root_place(obj) if place is None else place
    held = before if is_dict(before) else {}
    flags = legacy.flag_fields(obj)
    return any(
        _field_changed(here, field, held, after, scope)
        for field in obj.fields
        if field not in flags
        and not legacy.is_edge_local(field)
        and layers.kind(field) != "inheritable"
    )


def turn_on_flags(  # noqa: PLR0913 (the place is optional, as in changed)
    obj: Object,
    before: Value,
    after: dict[str, Json],
    scope: Scope,
    *,
    rebuilt: bool = False,
    place: Place | None = None,
) -> dict[str, Json]:
    flags = tuple(
        flag
        for flag in legacy.flag_fields(obj)
        if not is_dict(before)
        or not isinstance(legacy.context_default(flag, scope.layer), Absent)
    )
    if not flags or not (rebuilt or changed(obj, before, after, scope, place=place)):
        return after
    turned = copy_json(after)
    for flag in flags:
        turned[flag.wire] = True
    return turned


_MAX_DEPTH = 64
_PIN = "_pin"


@dataclass(frozen=True, slots=True)
class _Keep:
    pass


_KEEP = _Keep()

type _Outcome = Json | Absent | _Keep


def _check_json(value: object, path: Path) -> None:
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
            _check_json(item, path.child(AtStep(index)))
        return
    for key, item in cast("dict[object, object]", value).items():
        if not isinstance(key, str):
            raise DocumentError(path, "not_json")
        _check_json(item, path.child(FieldStep(key)))


def _stated(
    place: Place, obj: Object, doc: dict[str, Json]
) -> dict[str, tuple[Field, Json]]:
    found: dict[str, tuple[Field, Json]] = {}
    for key, value in doc.items():
        here = place.path.child(FieldStep(key))
        if key.startswith("_"):
            raise DocumentError(here, "directive")
        named = obj.by_key(key)
        if named is None:
            raise DocumentError(here, "unknown_key")
        if named.wire in found:
            raise DocumentError(here, "duplicate")
        found[named.wire] = (named, value)
    return found


def _unpinned(at: Path, value: Json) -> tuple[bool, Json]:
    if not is_dict(value) or _PIN not in value:
        return False, value
    if len(value) != 1:
        raise DocumentError(at, "directive")
    return True, value[_PIN]


def _assembled(
    obj: Object, held: dict[str, Json], outcomes: dict[str, _Outcome]
) -> dict[str, Json] | None:
    changes: list[tuple[str, Json | Absent]] = []
    for wire, out in outcomes.items():
        if isinstance(out, _Keep):
            continue
        key = obj.by_wire_or_key[wire].held_key(held)
        if isinstance(out, Absent):
            if key is not None:
                changes.append((key, out))
        elif key is None or held[key] is not out:
            changes.append((wire if key is None else key, out))
    if not changes:
        return None
    result = {key: copy_json(value) for key, value in held.items()}
    for key, out in changes:
        if isinstance(out, Absent):
            del result[key]
        else:
            result[key] = out
    return result


def _context_free(
    obj: Object, result: dict[str, Json], layer: Layer | None
) -> dict[str, Json] | None:
    filled = dict(result)
    flags = legacy.flag_fields(obj)
    for named in obj.fields:
        if named in flags:
            continue
        default = default_of(named, Scope())
        if (
            named.wire not in filled
            and isinstance(legacy.context_default(named, layer), Absent)
            and not isinstance(default, Absent)
        ):
            filled[named.wire] = copy_json(default)
    return filled if len(filled) > len(result) else None


def _selects_items(node: Union, picked: Place | None, value: dict[str, Json]) -> bool:
    return (
        picked is not None
        and isinstance(picked.node, Object)
        and any(isinstance(v, List) for v in node.variants)
        and any(picked.node.by_key(key) is None for key in value)
    )


def _choose(
    here: Place, value: dict[str, Json], old: Value
) -> tuple[Place | None, bool]:
    node = here.node
    if not isinstance(node, Union):
        return here, False
    stored = place_variant(here, old) if is_dict(old) else None
    if stored is None or not isinstance(stored.node, Object) or not is_dict(old):
        picked = place_variant(here, value)
        if is_list(old) and _selects_items(node, picked, value):
            return None, False
        return picked, False
    if node.tag is not None:
        picked = place_variant(here, {**old, **_wired(node, value)})
        if picked is not None and picked.node != stored.node:
            return picked, True
    other = _other_kind(node, stored.node, value, old)
    if other is None:
        return stored, False
    return Place(here.path, other, here.field), True


def _wired(node: Union, value: dict[str, Json]) -> dict[str, Json]:
    wired: dict[str, Json] = {}
    for key, item in value.items():
        found = next(
            (f for v in _variant_objects(node) if (f := v.by_key(key)) is not None),
            None,
        )
        wired[key if found is None else found.wire] = item
    return wired


def _shared(held: Object, other: Object, old: dict[str, Json]) -> dict[str, Json]:
    return {
        key: item
        for key, item in old.items()
        if (field := held.by_key(key)) is not None
        and (found := other.by_key(field.wire)) is not None
        and found.attr == field.attr
    }


def _other_kind(
    node: Union, held: Object, value: dict[str, Json], old: dict[str, Json]
) -> Object | None:
    objects = _variant_objects(node)
    known = [key for key in value if any(v.by_key(key) for v in objects)]
    if all(held.by_key(key) is not None for key in known):
        return None
    found = [
        v
        for v in objects
        if v != held
        and all(v.by_key(key) is not None for key in known)
        and (
            node.tag is None
            or node.tag.read({**_shared(held, v, old), **_wired(node, value)})
            == node.variants.index(v)
        )
    ]
    return found[0] if len(found) == 1 else None


def _variant_objects(node: Union) -> list[Object]:
    return [v for v in node.variants if isinstance(v, Object)]


def _refused_literal(node: Node, value: Json) -> bool:
    return (
        isinstance(node, Scalar)
        and all(get_origin(tp) is Literal for tp in node.types)
        and not any(value in get_args(tp) for tp in node.types)
    )


def _holds_bool(tp: object) -> bool:
    if get_origin(tp) is Literal:
        return any(isinstance(arg, bool) for arg in get_args(tp))
    return tp is bool


def _takes_bool(node: Node) -> bool:
    scalars = [v for v in _variants(node) if isinstance(v, Scalar)]
    if not scalars or any(isinstance(v, Opaque) for v in _variants(node)):
        return True
    return any(_holds_bool(tp) for v in scalars for tp in v.types)


def _typed(node: Node, text: str) -> Json:
    if not all(isinstance(v, Scalar) for v in _variants(node)):
        return text
    typed = typed_text(text, node)
    held = {tp for v in _variants(node) if isinstance(v, Scalar) for tp in v.types}
    return typed if type(typed) in held else text


def _refuse_selector_entry(
    where: Path, key: str, op: "_Op", stored: dict[str, Json]
) -> None:
    if key in stored or op.kind == "delete":
        return
    if key.startswith(_NEW):
        raise DocumentError(where, "directive")
    if position_of(key) is not None:
        raise DocumentError(where, "no_item")


def _names_nothing(place: Place, selector: str, written: KeyValue | None) -> bool:
    if written is not None or position_of(selector) is not None:
        return False
    node = place.node
    identity = node.identity if isinstance(node, List) else None
    if isinstance(identity, Positional):
        return identity.declared
    return key_fields(place) is not None


def _added_key(place: Place, item: Json, scope: Scope) -> KeyValue | None:
    key = key_of(place, item, scope)
    chains = key_fields(place)
    if key is not None or chains is None or not is_dict(item):
        return key
    filled = dict(item)
    for chain in chains:
        if len(chain) == 1 and chain[0].wire not in filled:
            default = default_of(chain[0], scope)
            if not isinstance(default, Absent):
                filled[chain[0].wire] = default
    return key_of(place, filled, scope)


def _absent_or_null(value: Value) -> bool:
    return value is None or isinstance(value, Absent)


def _step_of(node: Node, part: str | int) -> tuple[Step, Node] | None:
    match node, part:
        case Object() as obj, str():
            found = obj.by_key(part)
            return None if found is None else (FieldStep(found.wire), found.node)
        case List(item), int():
            return AtStep(part), item
        case Tuple(items), int() if part < len(items):
            return AtStep(part), items[part]
        case Map(_, value), _:
            return EntryStep(part), value
        case _:
            return None


def _loc_path(root: Object, loc: Sequence[str | int]) -> Path:
    steps: list[Step] = []
    nodes: list[Node] = [root]
    for part in loc:
        moves = [
            move
            for node in nodes
            for choice in _variants(node)
            if (move := _step_of(choice, part)) is not None
        ]
        if moves:
            step = moves[0][0]
            steps.append(step)
            nodes = [below for taken, below in moves if taken == step]
    return Path(tuple(steps))


def _check_valid(
    root: Object, value: Json, stored: Json, layer: Literal["edge", "profile"] | None
) -> None:
    errors = check_value(root, value, layer)
    if not errors:
        return
    known = set(check_value(root, stored, layer))
    for loc, kind_of in errors:
        if (loc, kind_of) not in known:
            raise DocumentError(_loc_path(root, loc), "invalid", {"type": kind_of})


_OP = "_op"
_POSITION = "_position"
_DIRECTIVES = frozenset((_OP, _POSITION))
_NEW = "+"

type _Kind = Literal["plain", "add", "delete"]
type _Edge = Literal["first", "last", "before", "after"]


@dataclass(frozen=True, slots=True)
class _Op:
    kind: _Kind
    body: dict[str, Json]
    position: Json | Absent


@dataclass(frozen=True, slots=True)
class _To:
    edge: _Edge
    anchor: int | None = None


@dataclass(frozen=True, slots=True)
class _Entry:
    where: Path
    op: _Op
    slot: int
    new: bool
    key: KeyValue | None = None
    to: _To | None = None


def _op_of(where: Path, value: Json) -> _Op:
    if not is_dict(value):
        raise DocumentError(where, "directive")
    body = {k: v for k, v in value.items() if k not in _DIRECTIVES}
    position = value.get(_POSITION, ABSENT)
    match value.get(_OP, ABSENT):
        case Absent():
            return _Op("plain", body, position)
        case "add":
            return _Op("add", body, position)
        case "delete" if len(value) == 1:
            return _Op("delete", body, position)
        case _:
            raise DocumentError(where, "directive")


def _anchor_text(where: Path, anchor: Json) -> str:
    if isinstance(anchor, str):
        return anchor
    if is_list(anchor) and anchor:
        parts = [p for p in anchor if isinstance(p, str | int | float)]
        if len(parts) == len(anchor):
            return key_text(parts[0] if len(parts) == 1 else tuple(parts))
    raise DocumentError(where, "directive")


def _side(where: Path, position: dict[str, Json]) -> tuple[_Edge, str | None]:
    side, anchor = next(iter(position.items()))
    match side:
        case "before" | "after" if len(position) == 1:
            return side, _anchor_text(where, anchor)
        case _:
            raise DocumentError(where, "directive")


def _wanted(where: Path, position: Json) -> tuple[_Edge, str | None]:
    match position:
        case "first" | "last":
            return position, None
        case dict() if position:
            return _side(where, position)
        case _:
            raise DocumentError(where, "directive")


def _has_place(order: list[int], slot: int, to: _To) -> bool:
    at = order.index(slot)
    match to.edge:
        case "first":
            return at == 0
        case "last":
            return at == len(order) - 1
        case "before":
            return at + 1 < len(order) and order[at + 1] == to.anchor
        case "after":
            return at > 0 and order[at - 1] == to.anchor


def _index_for(order: list[int], to: _To) -> int:
    match to.edge:
        case "first":
            return 0
        case "last":
            return len(order)
        case "before":
            return order.index(cast("int", to.anchor))
        case "after":
            return order.index(cast("int", to.anchor)) + 1


def _placed(order: list[int], slot: int, to: _To) -> None:
    if slot in order:
        if _has_place(order, slot, to):
            return
        order.remove(slot)
    order.insert(_index_for(order, to), slot)


def _objects(node: Node) -> list[Object]:
    return [v for v in _variants(node) if isinstance(v, Object)]


def _same_part(given: Json, part: KeyScalar, *, fold: bool) -> bool:
    a, b = str(given), str(part)
    return a.casefold() == b.casefold() if fold else a == b


def _keyed_body(  # noqa: PLR0913 (the body, its key and how parts compare)
    where: Path,
    body: dict[str, Json],
    chains: tuple[tuple[Field, ...], ...],
    parts: tuple[KeyScalar, ...],
    *,
    fold: bool,
    keep: bool = False,
) -> dict[str, Json]:
    result = copy_json(body)
    for chain, part in zip(chains, parts, strict=True):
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


def _shown(key: KeyValue) -> str:
    return key_text(key) if isinstance(key, tuple) else str(key)


def _step_text(step: Step) -> str:
    return _shown(step.key) if isinstance(step, ItemStep) else ""


def _list_result(old: Value, stored: list[Json], result: list[Json]) -> Json:
    if (
        is_list(old)
        and len(result) == len(stored)
        and all(a is b for a, b in zip(result, stored, strict=True))
    ):
        return old
    kept = {id(item) for item in stored}
    return [copy_json(item) if id(item) in kept else item for item in result]


def _parts(key: KeyValue) -> tuple[KeyScalar, ...]:
    return key if isinstance(key, tuple) else (key,)


def _selector_step(selector: str) -> ItemStep | AtStep:
    index = position_of(selector)
    if index is not None:
        return AtStep(index)
    parsed = parsed_key(selector)
    return ItemStep(selector if parsed is None else parsed)


@dataclass(frozen=True, slots=True)
class _Within:
    place: Place
    obj: Object
    held: dict[str, Json]
    profile: Value


@dataclass(frozen=True, slots=True)
class _Slot:
    here: Place
    named: Field
    old: Value
    profile: Value


@dataclass(slots=True)
class _Reader:
    ctx: Context
    strict_names: bool = False
    owns: Owns = ()
    pins: list[Path] = field(default_factory=list[Path])
    reached: list[Path] = field(default_factory=list[Path])
    ordered: list[Path] = field(default_factory=list[Path])
    notes: list[Note] = field(default_factory=list[Note])
    building: int = 0

    @property
    def scope(self) -> Scope:
        return self.ctx.scope

    def owns_place(self, path: Path) -> bool:
        return any(matches(pattern, path) for pattern in self.owns)

    def leads_to_owned(self, path: Path) -> bool:
        return any(under(path, pattern) for pattern in self.owns)

    def whole(self, within: _Within, named: Field) -> bool:
        if self.owns_place(within.place.path.child(FieldStep(named.wire))):
            return True
        group = (
            layers.group_of(within.obj, named) if self.scope.layer == "edge" else None
        )
        return group is not None and self.owned_group(within, group)

    def owned_group(self, within: _Within, group: Group) -> bool:
        return any(
            self.owns_place(
                within.place.path.child(FieldStep(within.obj.field(attr).wire))
            )
            for attr in group.members
        )

    def with_owned(
        self, within: _Within, stated: dict[str, tuple[Field, Json]]
    ) -> dict[str, tuple[Field, Json]]:
        if not self.owns:
            return stated
        result = dict(stated)
        for named in within.obj.fields:
            path = within.place.path.child(FieldStep(named.wire))
            if named.wire in stated or not self.leads_to_owned(path):
                continue
            value = self.unstated(within, named, path, stated)
            if not isinstance(value, Absent):
                result[named.wire] = (named, value)
        return result

    def unstated(
        self,
        within: _Within,
        named: Field,
        path: Path,
        stated: dict[str, tuple[Field, Json]],
    ) -> Value:
        old = named.held_value(within.held)
        if not self.owns_place(path):
            return {} if is_dict(old) or is_list(old) else ABSENT
        self.reached.append(path)
        if self.scope.layer == "edge":
            group = layers.group_of(within.obj, named)
            if group is not None:
                wires = {within.obj.field(attr).wire for attr in group.members}
                return ABSENT if wires & stated.keys() else None
            if layers.kind(named) == "inheritable":
                return None
        if isinstance(old, Absent) or not any(
            isinstance(v, List) for v in _variants(named.node)
        ):
            return ABSENT
        return []

    def object(
        self, place: Place, doc: dict[str, Json], stored: Value, profile: Value
    ) -> Json:
        obj = place.node
        if not isinstance(obj, Object):
            raise TypeError(f"{type(obj).__name__} has no fields")
        stated = _stated(place, obj, doc)
        within = _Within(place, obj, stored if is_dict(stored) else {}, profile)
        stated = self.with_owned(within, stated)
        outcomes: dict[str, _Outcome] = {}
        if self.scope.layer == "edge":
            for group in obj.groups:
                outcomes.update(self.group(within, group, stated))
        for wire, (named, value) in stated.items():
            if wire not in outcomes:
                outcomes[wire] = self.field(
                    within, named, value, built=not is_dict(stored)
                )
        result = self.assembled(place, obj, stored, outcomes)
        if result is None:
            return stored if is_dict(stored) else {}
        turned = (
            result
            if self.building
            else turn_on_flags(obj, stored, result, self.scope, place=place)
        )
        if turned is not result:
            for flag in legacy.flag_fields(obj):
                at = place.path.child(FieldStep(flag.wire))
                if flag.wire in stated and result.get(flag.wire) is not True:
                    raise DocumentError(at, "flag_contradicts")
                self.reached.append(at)
        return turned

    def assembled(
        self,
        place: Place,
        obj: Object,
        stored: Value,
        outcomes: dict[str, _Outcome],
    ) -> dict[str, Json] | None:
        result = _assembled(obj, stored if is_dict(stored) else {}, outcomes)
        if is_dict(stored) or place.field is None:
            return result
        return _context_free(obj, result or {}, self.scope.layer) or result

    def slot(self, within: _Within, named: Field) -> _Slot:
        profile = layers.profile_counterpart(
            within.place, within.profile, FieldStep(named.wire), None, self.scope
        )
        return _Slot(
            field_place(within.place, named),
            named,
            named.held_value(within.held),
            profile,
        )

    def field(
        self, within: _Within, named: Field, value: Json, *, built: bool
    ) -> _Outcome:
        slot = self.slot(within, named)
        pinned, value = _unpinned(slot.here.path, value)
        if pinned or not is_dict(value):
            self.reached.append(slot.here.path)
        outcome = self.value(
            slot, value, pinned=pinned, whole=self.whole(within, named)
        )
        if not pinned and not built and self.same(within.place, slot, outcome):
            outcome = _KEEP
        if layers.kind(named) != "unconverted" and not layers.writable(
            named, self.scope.layer
        ):
            if isinstance(outcome, _Keep):
                return _KEEP
            raise DocumentError(slot.here.path, "layer")
        if pinned:
            self.pins.append(slot.here.path)
        return outcome

    def same(self, place: Place, slot: _Slot, new: _Outcome) -> bool:
        if isinstance(new, _Keep):
            return True
        wire = slot.named.wire
        was = {} if isinstance(slot.old, Absent) else {wire: slot.old}
        now = {} if isinstance(new, Absent) else {wire: new}
        return not diff_at(place, was, now, self.scope)

    def value(
        self, slot: _Slot, value: Json, *, pinned: bool, whole: bool = False
    ) -> _Outcome:
        named = slot.named
        if is_secret(named) and is_mask(value):
            return self.mask(slot, pinned=pinned)
        if isinstance(value, bool) and not _takes_bool(slot.here.node):
            raise DocumentError(slot.here.path, "invalid", {"type": "bool_as_number"})
        if isinstance(value, str):
            value = _typed(slot.here.node, value)
        if isinstance(value, str) and is_name(named, value):
            value = self.resolved(slot, value)
        if is_owned(slot.here, self.scope):
            return self.owned(slot, value)
        if value is None:
            return self.null(slot, pinned=pinned)
        inherits = layers.inherits_here(named, self.scope)
        if inherits and (whole or not layers.is_local(named, slot.old)):
            return self.inherited(slot, value, pinned=pinned, whole=whole)
        new = self.plain(slot.here, value, slot.old, slot.profile)
        return layers.make_local(named, new) if pinned and inherits else new

    @staticmethod
    def mask(slot: _Slot, *, pinned: bool) -> _Outcome:
        if _absent_or_null(slot.old):
            raise DocumentError(slot.here.path, "masked_secret")
        return slot.old if pinned else _KEEP

    def resolved(self, slot: _Slot, text: str) -> Json:
        try:
            return resolve_text(slot.named, text, self.ctx.names)
        except (NameNotFound, NamesNotLoaded) as error:
            data: dict[str, Json] = {"identity": error.identity.__name__, "text": text}
        raise DocumentError(slot.here.path, "names", data)

    def owned(self, slot: _Slot, value: Json) -> _Outcome:
        old = slot.old
        if not isinstance(old, Absent) and same_json(
            canon(slot.here, value, self.scope), canon(slot.here, old, self.scope)
        ):
            return _KEEP
        shown: Json = None if isinstance(old, Absent) else old
        if is_secret(slot.named) and shown is not None:
            shown = MASK
        raise DocumentError(slot.here.path, "server_owned", {"stored": shown})

    def null(self, slot: _Slot, *, pinned: bool) -> _Outcome:
        named = slot.named
        match layers.null_reads_as(named, self.scope):
            case "inherit" if not pinned:
                if layers.runs_local(named, slot.old):
                    return layers.inherit(named, slot.old)
                return _KEEP
            case "null":
                return None
            case "remove":
                return ABSENT
            case _:
                raise DocumentError(slot.here.path, "null_refused")

    def base(self, slot: _Slot, *, whole: bool) -> Value:
        edge = ABSENT if whole else slot.old
        return layers.localize_base(slot.here, edge, slot.profile, self.scope)

    def inherited(
        self, slot: _Slot, value: Json, *, pinned: bool, whole: bool = False
    ) -> _Outcome:
        local = layers.is_local(slot.named, slot.old)
        if is_dict(value) and not value and not pinned and not local:
            return _KEEP
        if is_dict(value):
            base = self.base(slot, whole=whole)
            new = self.plain(slot.here, value, base, slot.profile)
        else:
            new = self.plain(slot.here, value, ABSENT, slot.profile)
        if not pinned and self.runs_as(slot, new):
            return _KEEP
        self.reached.append(slot.here.path)
        key = layers.flag_key(slot.named)
        if key is not None and _states_false(slot.named, value, key):
            raise DocumentError(
                slot.here.path.child(FieldStep(key)), "flag_contradicts"
            )
        return layers.make_local(slot.named, new)

    def runs_as(self, slot: _Slot, new: Json) -> bool:
        runs = layers.runs_with(slot.named, slot.old, slot.profile, self.scope)
        if isinstance(runs, Absent):
            return False
        was = layers.make_local(slot.named, runs)
        now = layers.make_local(slot.named, new)
        return not diff_at(slot.here, was, now, self.scope)

    def plain(self, here: Place, value: Json, old: Value, profile: Value) -> Json:
        if is_dict(value):
            chosen, rebuilt = _choose(here, value, old)
            if chosen is not None and isinstance(chosen.node, Object):
                if rebuilt or not is_dict(old):
                    self.reached.append(here.path)
                if rebuilt and is_dict(old):
                    return self.rebuilt(here, chosen, value, old, profile)
                return self.object(chosen, value, old, profile)
        if any(isinstance(v, List | Map) for v in _variants(here.node)):
            return self.collection(here, value, old, profile)
        self.reached.append(here.path)
        return copy_json(value)

    def collection(self, here: Place, value: Json, old: Value, profile: Value) -> Json:
        if is_list(value):
            chosen = place_variant(here, value)
            if chosen is not None and isinstance(chosen.node, List):
                return self.list_value(chosen, value, old, profile)
        elif is_dict(value) and is_list(old) and old:
            chosen = place_variant(here, old)
            if chosen is not None and isinstance(chosen.node, List):
                return _Items(self, chosen, old, profile).read(value, old)
        for node in _variants(here.node):
            at = Place(here.path, node, here.field)
            if isinstance(node, List) and is_list(value):
                return self.list_value(at, value, old, profile)
            if isinstance(node, List) and is_dict(value):
                return _Items(self, at, old if is_list(old) else [], profile).read(
                    value, old
                )
            if isinstance(node, Map) and is_dict(value):
                return self.map_value(at, value, old, profile)
        self.reached.append(here.path)
        return copy_json(value)

    def note(self, where: Path, rule: NoteRule, names: tuple[str, ...] = ()) -> None:
        if self.strict_names and rule != "not_idempotent":
            raise DocumentError(where, rule, {"names": list(names)})
        self.notes.append(Note(where, rule, names))

    def scalar(self, here: Place, value: Json, named: Field | None) -> Json:
        if isinstance(value, bool) and not _takes_bool(here.node):
            raise DocumentError(here.path, "invalid", {"type": "bool_as_number"})
        if named is None or not isinstance(value, str):
            return copy_json(value)
        item = replace(named, node=here.node)
        if not is_name(item, value):
            return value
        return self.resolved(_Slot(here, item, ABSENT, ABSENT), value)

    def scalars(self, here: Place, given: list[Json]) -> Json:
        return [
            self.scalar(item_place(here, AtStep(index)), item, here.field)
            for index, item in enumerate(given)
        ]

    def item(self, here: Place, body: Json, old: Json, profile: Value) -> Json:
        if not _objects(here.node):
            if body:
                raise DocumentError(here.path, "directive")
            return old
        return self.plain(here, body, old, profile)

    def built(
        self, here: Place, given: Json, profile: Value, text: str, *, whole: bool = True
    ) -> Json:
        if not is_dict(given):
            return self.scalar(here, given, None)
        self.building += whole
        try:
            value = self.plain(here, given, ABSENT, profile)
        finally:
            self.building -= whole
        chosen = place_variant(here, value)
        if chosen is None or not isinstance(chosen.node, Object) or not is_dict(value):
            return value
        defaulted = self.defaulted(chosen.node, value)
        filled = self.filled(here, chosen.node, defaulted, text)
        id_field = new_item_id_field(chosen.node)
        if id_field is not None and id_field.held_key(filled) is None:
            filled[id_field.wire] = self.ctx.new_id()
        return filled

    def defaulted(self, obj: Object, value: dict[str, Json]) -> dict[str, Json]:
        result = dict(value)
        for named in obj.fields:
            found = legacy.context_default(named, self.scope.layer)
            if (
                found is not None
                and not isinstance(found, Absent)
                and named.held_key(result) is None
            ):
                result[named.wire] = copy_json(found)
        return result

    def filled(
        self, here: Place, obj: Object, value: dict[str, Json], text: str
    ) -> dict[str, Json]:
        try:
            return fill_named(obj, value, self.ctx.names)
        except (NameNotFound, NamesNotLoaded) as error:
            shown = error.text if isinstance(error, NameNotFound) else text
            data: dict[str, Json] = {"identity": error.identity.__name__, "text": shown}
        raise DocumentError(here.path, "names", data)

    def close(self, here: Place, where: Path, value: Json, stored: list[Json]) -> None:
        key = key_of(here, value, self.scope)
        if key is None:
            return
        keys = [
            k for item in stored if (k := key_of(here, item, self.scope)) is not None
        ]
        names = close_names(_shown(key), [_shown(k) for k in keys])
        if names:
            self.note(where, "close_name", names)

    def refuse_repeats(
        self, here: Place, given: list[Json], paired: Mapping[int, int]
    ) -> None:
        keys = {
            key_text(key)
            for index in paired
            if (key := key_of(here, given[index], self.scope)) is not None
        }
        alts: set[str] = set()
        steps = ListKeys(here, given, self.scope)
        for index, item in enumerate(given):
            where = here.path.child(steps.step(given, index))
            alt = alt_of(here, item, self.scope)
            key = None if index in paired else key_of(here, item, self.scope)
            for found, seen in ((alt, alts), (key, keys)):
                if found is None:
                    continue
                if key_text(found) in seen:
                    raise DocumentError(where, "duplicate")
                seen.add(key_text(found))

    def list_value(
        self, here: Place, given: list[Json], old: Value, profile: Value
    ) -> Json:
        node = here.node
        if not isinstance(node, List):
            raise TypeError(f"{type(node).__name__} has no items")
        if isinstance(node.identity, Whole) or not _objects(node.item):
            return self.scalars(here, given)
        self.reached.append(here.path)
        stored = old if is_list(old) else []
        matching = pair_document(here, stored, given, self.scope)
        paired = {j: i for i, j in matching.pairs}
        self.refuse_repeats(here, given, paired)
        result: list[Json] = []
        keys = ListKeys(here, given, self.scope)
        for index, item in enumerate(given):
            step = keys.step(given, index)
            at = item_place(here, step)
            was = paired.get(index)
            edge_item = item if was is None else stored[was]
            prof = layers.profile_counterpart(
                here, profile, step, edge_item, self.scope
            )
            if was is None:
                result.append(self.built(at, item, prof, _step_text(step)))
                self.close(here, at.path, result[-1], stored)
                if _unkeyed(node, here, result[-1], self.scope):
                    self.note(at.path, "not_idempotent")
            else:
                result.append(self.item(at, item, stored[was], prof))
        return _list_result(old, stored, result)

    def map_value(
        self, here: Place, doc: dict[str, Json], old: Value, profile: Value
    ) -> Json:
        node = here.node
        if not isinstance(node, Map) or not _objects(node.value):
            self.reached.append(here.path)
            return copy_json(doc)
        if not is_dict(old):
            self.reached.append(here.path)
        stored = old if is_dict(old) else {}
        result = dict(stored)
        unstated = {
            key: {}
            for key in stored
            if key not in doc and self.leads_to_owned(here.path.child(EntryStep(key)))
        }
        for key, value in (doc | unstated).items():
            at = entry_place(here, key)
            op = _op_of(at.path, value)
            if not isinstance(op.position, Absent):
                raise DocumentError(at.path, "directive")
            _refuse_selector_entry(at.path, key, op, stored)
            prof = layers.profile_counterpart(
                here, profile, EntryStep(key), None, self.scope
            )
            if op.kind == "delete":
                if result.pop(key, ABSENT) is ABSENT:
                    self.note(at.path, "nothing_to_delete", close_names(key, stored))
                else:
                    self.reached.append(at.path)
            elif key in stored:
                if op.kind == "add":
                    raise DocumentError(at.path, "exists")
                result[key] = self.item(at, op.body, stored[key], prof)
            else:
                self.reached.append(at.path)
                result[key] = self.built(at, op.body, prof, key)
        if result.keys() == stored.keys() and all(
            result[k] is v for k, v in stored.items()
        ):
            return old if is_dict(old) else result
        return {k: copy_json(v) if v is stored.get(k) else v for k, v in result.items()}

    def goes_with_old_kind(
        self, was: Place, after: Object, key: str, item: Json, old: dict[str, Json]
    ) -> bool:
        before = was.node
        then = before.by_key(key) if isinstance(before, Object) else None
        if then is None or after.by_key(key) is not None or then.wire not in old:
            return False
        if is_secret(then) and is_mask(item):
            return True
        held = old[then.wire]
        trial = _Reader(self.ctx, owns=self.owns, building=self.building)
        try:
            read = trial.plain(field_place(was, then), item, held, ABSENT)
        except DocumentError:
            return False
        return same_json(read, held)

    def rebuilt(
        self,
        here: Place,
        chosen: Place,
        value: dict[str, Json],
        old: dict[str, Json],
        profile: Value,
    ) -> Json:
        obj = chosen.node
        was = place_variant(here, old)
        if not isinstance(obj, Object):
            return self.object(chosen, value, ABSENT, profile)
        if was is not None:
            value = {
                key: item
                for key, item in value.items()
                if not self.goes_with_old_kind(was, obj, key, item, old)
            }
        body = self.object(chosen, value, ABSENT, profile)
        if not is_dict(body):
            return body
        before = was.node if was is not None and isinstance(was.node, Object) else obj
        stated = {f.wire for key in value if (f := obj.by_key(key)) is not None}
        result = dict(body)
        for key, item in old.items():
            then, now = before.by_key(key), obj.by_key(key)
            if (
                then is not None
                and now is not None
                and then.wire == now.wire
                and now.wire not in stated
                and now.wire not in result
                and not _refused_literal(now.node, item)
            ):
                result[now.wire] = copy_json(item)
        return turn_on_flags(obj, old, result, self.scope, rebuilt=True, place=chosen)

    def group(
        self, within: _Within, group: Group, stated: dict[str, tuple[Field, Json]]
    ) -> dict[str, _Outcome]:
        members = [within.obj.field(attr) for attr in group.members]
        given = {m.wire: stated[m.wire][1] for m in members if m.wire in stated}
        if not given:
            return {}
        if any(value is None for value in given.values()):
            return self.inherit_group(within, group, members, given)
        whole = self.owned_group(within, group)
        anchor = within.obj.field(group.anchor)
        if not whole and layers.is_local(anchor, anchor.held_value(within.held)):
            return {}
        return self.localize_group(within, group, members, given, whole=whole)

    def inherit_group(
        self,
        within: _Within,
        group: Group,
        members: list[Field],
        given: dict[str, Json],
    ) -> dict[str, _Outcome]:
        valued = [wire for wire, value in given.items() if value is not None]
        if valued:
            here = within.place.path.child(FieldStep(valued[0]))
            raise DocumentError(here, "layer", {"group": group.name})
        outcomes: dict[str, _Outcome] = {}
        for member in members:
            slot = self.slot(within, member)
            local = layers.is_local(member, slot.old)
            outcomes[member.wire] = layers.inherit(member, slot.old) if local else _KEEP
            self.reached.append(slot.here.path)
        return outcomes

    def stated_member(
        self, slot: _Slot, value: Json, *, whole: bool
    ) -> tuple[_Outcome, bool]:
        pinned, value = _unpinned(slot.here.path, value)
        if pinned:
            self.pins.append(slot.here.path)
        out = self.value(slot, value, pinned=True, whole=whole)
        equal = not pinned and (
            isinstance(out, _Keep)
            or (not isinstance(out, Absent) and self.runs_as(slot, out))
        )
        return out, equal

    def localize_group(
        self,
        within: _Within,
        group: Group,
        members: list[Field],
        given: dict[str, Json],
        *,
        whole: bool = False,
    ) -> dict[str, _Outcome]:
        slots = [self.slot(within, member) for member in members]
        read = {
            slot.named.wire: self.stated_member(
                slot, given[slot.named.wire], whole=whole
            )
            for slot in slots
            if slot.named.wire in given
        }
        anchor = within.obj.field(group.anchor)
        local = layers.is_local(anchor, anchor.held_value(within.held))
        if not local and all(equal for _, equal in read.values()):
            return dict.fromkeys(given, _KEEP)
        if not local:
            _ = self.source(next(s for s in slots if s.named is anchor), group)
        outcomes: dict[str, _Outcome] = {}
        for slot in slots:
            out = read.get(slot.named.wire, (_KEEP, True))[0]
            if slot.named.wire not in given and whole:
                out = self.copied(replace(slot, old=ABSENT), group)
            elif isinstance(out, _Keep) and not layers.is_local(slot.named, slot.old):
                out = self.copied(slot, group)
            if self.same(within.place, slot, out):
                out = _KEEP
            outcomes[slot.named.wire] = out
            self.reached.append(slot.here.path)
        return outcomes

    def source(self, slot: _Slot, group: Group) -> Json:
        member = slot.named
        source = layers.runs_with(member, slot.old, slot.profile, self.scope)
        if _absent_or_null(source):
            source = default_of(member, Scope("profile", self.scope.module))
        if isinstance(source, Absent) or source is None:
            raise DocumentError(slot.here.path, "layer", {"group": group.name})
        return source

    def copied(self, slot: _Slot, group: Group) -> Json:
        source = self.source(slot, group)
        return layers.make_local(slot.named, strip_owned(slot.here, source, self.scope))


@dataclass(slots=True)
class _Items:
    reader: _Reader
    here: Place
    stored: list[Json]
    profile: Value
    values: dict[int, Json] = field(default_factory=dict[int, Json])
    entries: list[_Entry] = field(default_factory=list[_Entry])
    named: dict[int, Path] = field(default_factory=dict[int, Path])
    keys: dict[str, Path] = field(default_factory=dict[str, Path])
    added: list[int] = field(default_factory=list[int])

    @property
    def scope(self) -> Scope:
        return self.reader.scope

    def read(self, ops: dict[str, Json], old: Value) -> Json:
        if self.whole:
            self.reader.reached.append(self.here.path)
        for selector, value in ops.items():
            self.entry(selector, value)
        self.reach_owned()
        self.check()
        return self.result(old)

    @property
    def whole(self) -> bool:
        return self.reader.owns_place(self.here.path)

    def reach_owned(self) -> None:
        if not self.reader.owns or self.whole:
            return
        for index in range(len(self.stored)):
            step = item_step(self.here, self.stored, index, self.scope)
            if index not in self.named and self.reader.leads_to_owned(
                self.here.path.child(step)
            ):
                self.existing(index, _Op("plain", {}, ABSENT), unstable=False)

    def deleted(self) -> set[int]:
        deleted = {e.slot for e in self.entries if e.op.kind == "delete"}
        if self.whole:
            deleted.update(i for i in range(len(self.stored)) if i not in self.named)
        return deleted

    def entry(self, selector: str, value: Json) -> None:
        where = self.here.path.child(_selector_step(selector))
        op = _op_of(where, value)
        if self.reader.building and op.kind != "add":
            raise DocumentError(where, "directive")
        if selector.startswith(_NEW):
            if op.kind != "add":
                raise DocumentError(where, "directive")
            self.reader.note(where, "not_idempotent")
            self.add(where, op, op.body, selector)
            return
        found = self.find(self.stored, selector)
        if op.kind == "add" and found.by == "label":
            found = Selection(())
        if len(found.positions) > 1:
            data: dict[str, Json] = {"positions": list(found.positions)}
            raise DocumentError(where, "several_items", data)
        if found.positions:
            unstable = found.by in {"position", "alt"}
            self.existing(found.positions[0], op, unstable=unstable)
            if op.kind == "delete":
                self.reader.reached.append(self.named[found.positions[0]])
            elif not isinstance(op.position, Absent):
                self.reader.ordered.append(self.here.path)
        elif self.find(self.added_values(), selector).positions:
            raise DocumentError(where, "duplicate")
        else:
            self.missing(where, selector, op)

    def existing(self, index: int, op: _Op, *, unstable: bool) -> None:
        step = item_step(self.here, self.stored, index, self.scope)
        where = self.here.path.child(step)
        if op.kind == "add":
            raise DocumentError(where, "exists")
        if index in self.named:
            raise DocumentError(where, "duplicate")
        if op.kind == "plain" and isinstance(op.position, Absent) and not self.objects:
            raise DocumentError(where, "directive")
        self.named[index] = where
        if unstable:
            self.reader.note(where, "not_idempotent")
        to = self.to(where, op, index)
        self.entries.append(_Entry(where, op, index, new=False, to=to))

    def missing(self, where: Path, selector: str, op: _Op) -> None:
        written = written_key(self.here, selector)
        if _names_nothing(self.here, selector, written):
            raise DocumentError(where, "no_item")
        if op.kind == "delete":
            names = close_names(selector, self.stored_names())
            self.reader.note(where, "nothing_to_delete", names)
            return
        if written is None or position_of(selector) is not None:
            raise DocumentError(where, "no_item")
        where = self.here.path.child(ItemStep(written))
        chains = key_fields(self.here)
        if chains is not None:
            parts = _parts(written)
            given: Json = _keyed_body(where, op.body, chains, parts, fold=self.fold)
        elif self.objects:
            raise DocumentError(where, "no_item")
        elif op.body:
            raise DocumentError(where, "directive")
        else:
            given = cast("KeyScalar", written)
        self.add(where, op, given, selector)

    @property
    def objects(self) -> bool:
        node = self.here.node
        return isinstance(node, List) and bool(_objects(node.item))

    @property
    def fold(self) -> bool:
        node = self.here.node
        return (
            isinstance(node, List)
            and isinstance(node.identity, Keyed)
            and node.identity.fold_case
        )

    def add(self, where: Path, op: _Op, given: Json, text: str) -> None:
        slot = len(self.stored) + len(self.added)
        step = where.steps[-1]
        at = item_place(self.here, step if isinstance(step, ItemStep) else AtStep(slot))
        prof = layers.profile_counterpart(
            self.here, self.profile, AtStep(slot), given, self.scope
        )
        if _objects(at.node):
            value = self.reader.built(at, given, prof, text, whole=op.kind == "add")
        elif is_dict(given):
            raise DocumentError(where, "directive")
        else:
            value = self.reader.scalar(at, given, self.here.field)
        key = _added_key(self.here, value, self.scope)
        if key is not None:
            if key_text(key) in self.keys:
                raise DocumentError(where, "duplicate")
            self.keys[key_text(key)] = where
            self.reader.close(self.here, where, value, self.stored)
        to = self.to(where, op, slot)
        self.reader.ordered.append(self.here.path)
        self.values[slot] = value
        self.added.append(slot)
        self.entries.append(_Entry(where, op, slot, new=True, key=key, to=to))

    def added_values(self) -> list[Json]:
        return [self.values[slot] for slot in self.added]

    def stored_names(self) -> list[str]:
        return [
            _shown(key)
            for item in self.stored
            if (key := key_of(self.here, item, self.scope)) is not None
        ]

    def canonical(self, selector: str) -> str | None:
        chains = key_fields(self.here)
        written = written_key(self.here, selector)
        if chains is None or len(chains) != 1 or written is None:
            return None
        try:
            return canonical_key(chains[0][-1], str(written), self.reader.ctx.names)
        except NamesNotLoaded as error:
            data: dict[str, Json] = {
                "identity": error.identity.__name__,
                "text": selector,
            }
        raise DocumentError(self.here.path, "names", data)

    def find(self, items: list[Json], selector: str) -> Selection:
        found = selection(self.here, items, selector, self.scope)
        if found.positions:
            return found
        name = self.canonical(selector)
        if name is None:
            return found
        return selection(self.here, items, key_text(name), self.scope)

    def to(self, where: Path, op: _Op, slot: int) -> _To | None:
        if isinstance(op.position, Absent):
            return None
        edge, anchor = _wanted(where, op.position)
        if own_order(self.here):
            return None
        if anchor is None:
            return _To(edge)
        return _To(edge, self.anchor(where, anchor, slot))

    def anchor(self, where: Path, text: str, slot: int) -> int:
        found = self.find(self.stored, text).positions
        if not found:
            added = self.find(self.added_values(), text).positions
            found = tuple(self.added[k] for k in added)
        if (
            not found
            and self.scope.layer == "edge"
            and is_list(self.profile)
            and self.find(self.profile, text).positions
        ):
            raise DocumentError(where, "anchor_profile", {"anchor": text})
        if len(found) != 1 or found[0] == slot:
            raise DocumentError(where, "anchor", {"anchor": text})
        return found[0]

    def check(self) -> None:
        deleted = self.deleted()
        for entry in self.entries:
            held = (
                ()
                if entry.key is None
                else holding(
                    self.here, self.stored, entry.key, self.scope, by_alt=False
                )
            )
            if entry.new and held:
                rule: DocumentRule = "duplicate" if deleted & set(held) else "exists"
                raise DocumentError(entry.where, rule)
            if entry.to is not None and entry.to.anchor in deleted:
                raise DocumentError(entry.where, "anchor")

    def change(self, entry: _Entry) -> Json:
        item = self.stored[entry.slot]
        step = entry.where.steps[-1]
        prof = layers.profile_counterpart(
            self.here, self.profile, step, item, self.scope
        )
        at = item_place(self.here, cast("ItemStep | AtStep", step))
        value = self.reader.item(at, entry.op.body, item, prof)
        renamed = key_of(self.here, value, self.scope)
        if renamed != key_of(self.here, item, self.scope):
            self.reader.ordered.append(self.here.path)
            if renamed is not None:
                self.reader.reached.append(self.here.path.child(ItemStep(renamed)))
            if Note(entry.where, "not_idempotent") not in self.reader.notes:
                self.reader.note(entry.where, "not_idempotent")
        return value

    def ids(self, item: Json) -> tuple[str | None, str | None]:
        key = key_of(self.here, item, self.scope)
        alt = alt_of(self.here, item, self.scope)
        return (
            None if key is None else key_text(key),
            None if alt is None else key_text(alt),
        )

    def refuse_taken(self, values: Mapping[int, Json]) -> None:
        ids = {slot: self.ids(value) for slot, value in values.items()}
        deleted = self.deleted()
        for entry in self.entries:
            if entry.op.kind == "delete":
                continue
            mine = ids[entry.slot]
            was = (None, None) if entry.new else self.ids(self.stored[entry.slot])
            for part in (0, 1):
                found = mine[part]
                if found is None or found == was[part]:
                    continue
                if any(
                    other[part] == found
                    for slot, other in ids.items()
                    if slot != entry.slot and not (entry.new and slot in deleted)
                ):
                    raise DocumentError(entry.where, "exists")

    def result(self, old: Value) -> Json:
        values = dict(enumerate(self.stored)) | self.values
        for entry in self.entries:
            if not entry.new and entry.op.kind != "delete":
                values[entry.slot] = self.change(entry)
        self.refuse_taken(values)
        deleted = self.deleted()
        order = [i for i in range(len(self.stored)) if i not in deleted]
        order.extend(e.slot for e in self.entries if e.new and e.to is None)
        placed = [e for e in self.entries if e.to is not None]
        for index, entry in enumerate(placed):
            to = cast("_To", entry.to)
            if to.anchor is not None and any(
                later.slot == to.anchor for later in placed[index + 1 :]
            ):
                self.reader.note(entry.where, "not_idempotent")
            _placed(order, entry.slot, to)
        return _list_result(old, self.stored, [values[slot] for slot in order])


def read_document(  # noqa: PLR0913 (the reading's inputs, as target takes them)
    root: Object,
    document: Json,
    stored: Json,
    *,
    owns: Owns = (),
    ctx: Context = _NO_CONTEXT,
    at: str | Path | None = None,
    strict_names: bool = False,
) -> Reading:
    _check_owns(root, owns, ctx.scope.layer)
    where = address(root, at)
    _check_json(document, where)
    doc = nest(where, document)
    if not is_dict(doc):
        raise DocumentError(Path(), "not_json")
    reader = _Reader(ctx, strict_names=strict_names, owns=owns)
    value = reader.object(root_place(root), doc, stored, ctx.profile)
    if value is not stored:
        _check_valid(root, value, stored, ctx.scope.layer)
    return Reading(
        value,
        notes=tuple(reader.notes),
        pins=tuple(reader.pins),
        reached=tuple(dict.fromkeys(reader.reached)),
        ordered=tuple(dict.fromkeys(reader.ordered)),
    )


def target(  # noqa: PLR0913 (the reading's inputs)
    root: Object,
    document: Json,
    stored: Json,
    *,
    owns: Owns = (),
    ctx: Context = _NO_CONTEXT,
    at: str | Path | None = None,
) -> Json:
    return read_document(root, document, stored, owns=owns, ctx=ctx, at=at).value


def _within(path: Path, outer: Path) -> bool:
    return path.steps[: len(outer.steps)] == outer.steps


def _carries(edit: Edit, pin: Path) -> bool:
    if _within(edit.path, pin):
        return True
    return isinstance(edit, Set | Add | Replace) and _within(pin, edit.path)


def plan_edits(
    root: Object, stored: Json, reading: Reading, scope: Scope
) -> tuple[Edit, ...]:
    edits = diff(root, stored, reading.value, scope)
    pinned = [
        Set(pin, ABSENT, value_at(root, reading.value, pin, scope=scope))
        for pin in reading.pins
        if not any(_carries(edit, pin) for edit in edits)
        and isinstance(value_at(root, stored, pin, scope=scope), Absent)
    ]
    return (*edits, *pinned)


def _key_paths(place: Place, item: Path) -> frozenset[Path]:
    chains = key_fields(place) or ()
    return frozenset(
        Path((*item.steps, *(FieldStep(f.wire) for f in chain[: depth + 1])))
        for chain in chains
        for depth in range(len(chain))
    )


def _named_item(
    place: Place, index: int, item: Json, scope: Scope, kept: frozenset[Path]
) -> Json:
    at = item_place(place, AtStep(index))
    return _named(at, item, scope, kept | _key_paths(place, at.path))


def _unkeyed(node: List, here: Place, item: Json, scope: Scope) -> bool:
    return isinstance(node.identity, Keyed) and key_of(here, item, scope) is None


def _states_false(named: Field, value: Json, key: str) -> bool:
    node = named.node
    if not isinstance(node, Object) or not is_dict(value):
        return False
    return any(
        (f := node.by_key(k)) is not None and f.wire == key and v is not True
        for k, v in value.items()
    )


def _derived_flags(place: Place, obj: Object, scope: Scope) -> frozenset[str]:
    flags = {f.wire for f in legacy.flag_fields(obj)}
    here = place.field
    key = None if here is None else layers.flag_key(here)
    if here is not None and key is not None and layers.inherits_here(here, scope):
        flags.add(key)
    return frozenset(flags)


def _unstatable_null(named: Field, value: Json, scope: Scope) -> bool:
    return value is None and layers.null_reads_as(named, scope) not in {
        "inherit",
        "null",
    }


def _named(place: Place, value: Json, scope: Scope, kept: frozenset[Path]) -> Json:
    chosen = place_variant(place, value)
    if chosen is None:
        return copy_json(value)
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        out: dict[str, Json] = {}
        derived = _derived_flags(chosen, node, scope)
        for key, child in object_children(chosen, value):
            if (
                child.field is not None
                and child.field.held_key(value) == key
                and child.field.wire not in derived
                and (child.path in kept or not is_owned(child, scope))
                and not _unstatable_null(child.field, value[key], scope)
            ):
                out[child.field.attr] = _named(child, value[key], scope, kept)
        return out
    if isinstance(node, List) and is_list(value):
        return [
            _named_item(chosen, index, item, scope, kept)
            for index, item in enumerate(value)
        ]
    if isinstance(node, Tuple) and is_list(value):
        return [
            _named(tuple_place(chosen, index), item, scope, kept)
            if index < len(node.items)
            else copy_json(item)
            for index, item in enumerate(value)
        ]
    if isinstance(node, Map) and is_dict(value):
        return {
            key: _named(entry_place(chosen, key), item, scope, kept)
            for key, item in value.items()
        }
    return copy_json(value)


def named(root: Object, value: Json, scope: Scope) -> Json:
    return _named(root_place(root), masked(root, value, scope), scope, frozenset())


def _removal(child: Place, scope: Scope) -> Json:
    named = child.field
    if named is None:
        raise DocumentError(child.path, "not_expressible")
    reading = layers.null_reads_as(named, scope)
    if reading == "inherit":
        return None
    default = default_of(named, scope)
    if not isinstance(default, Absent):
        return copy_json(default)
    if reading != "remove":
        raise DocumentError(child.path, "not_expressible")
    return None


def _identity_attrs(place: Place, item_at: Place, item: Json) -> list[str]:
    node = place.node
    attrs: list[str] = []
    if isinstance(node, List) and isinstance(node.identity, Keyed):
        attrs.extend(node.identity.key)
        if node.identity.alt is not None:
            attrs.append(node.identity.alt)
    chosen = place_variant(item_at, item)
    if chosen is not None and isinstance(chosen.node, Object):
        id_field = new_item_id_field(chosen.node)
        if id_field is not None:
            attrs.append(id_field.attr)
    return attrs


def _put_attr(place: Place, item: Json, dotted: str, out: dict[str, Json]) -> None:
    here, value, holder = place, item, out
    attrs = dotted.split(".")
    for depth, attr in enumerate(attrs):
        chosen = place_variant(here, value)
        if chosen is None or not isinstance(chosen.node, Object) or not is_dict(value):
            return
        named = next((f for f in chosen.node.fields if f.attr == attr), None)
        key = None if named is None else named.held_key(value)
        if named is None or key is None:
            return
        if depth == len(attrs) - 1:
            holder[key] = copy_json(value[key])
            return
        below = holder.setdefault(key, {})
        if not is_dict(below):
            return
        here, value, holder = field_place(chosen, named), value[key], below


def _merged(base: dict[str, Json], over: dict[str, Json]) -> dict[str, Json]:
    result = dict(base)
    for key, value in over.items():
        held = result.get(key)
        result[key] = (
            _merged(held, value) if is_dict(held) and is_dict(value) else value
        )
    return result


@dataclass(frozen=True, slots=True)
class _Writer:
    scope: Scope

    def changed(self, place: Place, a: Json, b: Json, *, exact: bool) -> bool:
        return bool(diff_at(place, a, b, self.scope, "exact" if exact else "vco"))

    def whole(self, place: Place, value: Json) -> Json:
        return strip_owned(place, value, self.scope)

    def at(self, place: Place, items: list[Json], index: int) -> Place:
        return item_place(place, item_step(place, items, index, self.scope))

    def value(self, place: Place, a: Json, b: Json, *, exact: bool = False) -> Value:
        if not self.changed(place, a, b, exact=exact):
            return ABSENT
        if isinstance(place.node, Union):
            return self.union(place, a, b, exact=exact)
        return self.within(place, a, b, exact=exact)

    def union(self, place: Place, a: Json, b: Json, *, exact: bool) -> Json:
        node = cast("Union", place.node)
        was, now = place_variant(place, a), place_variant(place, b)
        if was is None or now is None:
            return self.whole(place, b)
        if not (isinstance(was.node, Object) and isinstance(now.node, Object)):
            if was.node == now.node:
                return self.within(now, a, b, exact=exact)
            return self.whole(now, b)
        if not is_dict(a) or not is_dict(b):
            return self.whole(now, b)
        if was.node != now.node:
            out = None if node.tag is None else self.rebuilt(was, now, a, b)
            picked = None if out is None else place_variant(place, {**a, **out})
            if out is None or picked is None or picked.node != now.node:
                raise DocumentError(place.path, "not_expressible")
            return out
        replaced = any(
            isinstance(e, Replace) and e.path == place.path
            for e in diff_at(place, a, b, self.scope)
        )
        return self.object(was, a, b, exact=exact or replaced)

    def rebuilt(
        self, was: Place, now: Place, a: dict[str, Json], b: dict[str, Json]
    ) -> dict[str, Json]:
        out = cast("dict[str, Json]", self.whole(now, b))
        before, after = cast("Object", was.node), cast("Object", now.node)
        stated = {f.wire for key in b if (f := after.by_key(key)) is not None}
        for key in a:
            then, new = before.by_key(key), after.by_key(key)
            if then is None or new is None or then.wire != new.wire:
                continue
            child = field_place(now, new)
            if new.wire not in stated and not is_owned(child, self.scope):
                out[new.wire] = _removal(child, self.scope)
        return out

    def within(self, place: Place, a: Json, b: Json, *, exact: bool) -> Json:
        node = place.node
        if isinstance(node, Object) and is_dict(a) and is_dict(b):
            return self.object(place, a, b, exact=exact)
        if isinstance(node, List) and is_list(a) and is_list(b):
            return self.in_list(place, node, a, b)
        if isinstance(node, Map) and is_dict(a) and is_dict(b):
            return self.in_map(place, node, a, b, exact=exact)
        return self.whole(place, b)

    def object(
        self, place: Place, a: dict[str, Json], b: dict[str, Json], *, exact: bool
    ) -> dict[str, Json]:
        out: dict[str, Json] = {}
        keys: dict[str, Json] = dict.fromkeys([*b, *(k for k in a if k not in b)])
        for key, child in object_children(place, keys):
            if is_owned(child, self.scope):
                continue
            found = self.field(
                place, key, child, a.get(key, ABSENT), b.get(key, ABSENT), exact=exact
            )
            if not isinstance(found, Absent):
                out[key] = found
        return out

    def field(  # noqa: PLR0913 (the field's place, key and both values)
        self,
        place: Place,
        key: str,
        child: Place,
        before: Value,
        after: Value,
        *,
        exact: bool,
    ) -> Value:
        named = child.field
        inherits = named is not None and layers.inherits_here(named, self.scope)
        if isinstance(after, Absent):
            return self.removed(place, key, child, before, exact=exact)
        if inherits:
            return self.inheritable(place, key, child, before, after, exact=exact)
        if isinstance(before, Absent):
            if not self.changed(place, {}, {key: after}, exact=exact):
                return ABSENT
            return self.whole(child, after)
        return self.value(child, before, after, exact=exact)

    def removed(
        self, place: Place, key: str, child: Place, before: Value, *, exact: bool
    ) -> Value:
        if isinstance(before, Absent) or not self.changed(
            place, {key: before}, {}, exact=exact
        ):
            return ABSENT
        removal = _removal(child, self.scope)
        if is_dict(before) and is_dict(removal):
            found = self.value(child, before, removal, exact=exact)
            return removal if isinstance(found, Absent) else found
        return removal

    def inheritable(  # noqa: PLR0913 (as field)
        self,
        place: Place,
        key: str,
        child: Place,
        before: Value,
        after: Json,
        *,
        exact: bool,
    ) -> Value:
        named = cast("Field", child.field)
        was = {} if isinstance(before, Absent) else {key: before}
        if not self.changed(place, was, {key: after}, exact=exact):
            return ABSENT
        local = layers.is_local(named, before)
        if local and not layers.is_local(named, after):
            return None
        if local and not isinstance(before, Absent):
            return self.value(child, before, after, exact=exact)
        base = layers.localize_base(child, before, ABSENT, self.scope)
        if is_dict(base) and is_dict(after):
            found = self.value(child, base, after, exact=exact)
            if not isinstance(found, Absent):
                return found
        return self.whole(child, after)

    def in_list(self, place: Place, node: List, a: list[Json], b: list[Json]) -> Json:
        if isinstance(node.identity, Whole) or not _objects(node.item):
            return copy_json(b)
        if isinstance(node.identity, Keyed):
            ops = self.items(place, a, b)
            if ops is not None:
                return ops
        return self.list_value(place, node, a, b)

    def added(self, place: Place, a: list[Json], b: list[Json], j: int) -> str | None:
        chains = key_fields(place)
        key = key_of(place, b[j], self.scope)
        if chains is None or key is None:
            return None
        item_at = item_place(place, AtStep(j))
        for chain in chains:
            here = item_at
            for named in chain:
                here = field_place(here, named)
            if is_owned(here, self.scope):
                return None
        text = key_text(key)
        written = written_key(place, text)
        if (
            text.startswith(_NEW)
            or written is None
            or key_text(written) != text
            or select(place, b, text, self.scope) != j
            or selection(place, a, text, self.scope).positions
            or holding(place, a, key, self.scope)
        ):
            return None
        return text

    def items(self, place: Place, a: list[Json], b: list[Json]) -> Json | None:
        matching = pair_items(place, a, b, self.scope)
        if matching.whole:
            return None
        paired = {j: i for i, j in matching.pairs}
        texts: dict[int, str] = {}
        for j in matching.only_b:
            text = self.added(place, a, b, j)
            if text is None:
                return None
            texts[j] = text
        for j, i in paired.items():
            texts[j] = selector_of(place, a, i, self.scope)
        ops: dict[str, Json] = {
            selector_of(place, a, i, self.scope): {_OP: "delete"}
            for i in matching.only_a
        }
        ordered = own_order(place)
        staying = (
            set()
            if ordered
            else longest_run([paired[j] for j in range(len(b)) if j in paired])
        )
        for j, item in enumerate(b):
            i = paired.get(j)
            if i is None:
                body = self.whole(item_place(place, AtStep(j)), item)
            else:
                inner = self.value(self.at(place, a, i), a[i], item)
                body = {} if isinstance(inner, Absent) else inner
            if not is_dict(body):
                return None
            if not ordered and (i is None or i not in staying):
                where: Json = "first" if j == 0 else {"after": texts[j - 1]}
                body = {**body, _POSITION: where}
            if i is None or body:
                ops[texts[j]] = body
        return ops

    def list_value(
        self, place: Place, node: List, a: list[Json], b: list[Json]
    ) -> Json:
        bodies = [
            self.whole(item_place(place, AtStep(j)), item) for j, item in enumerate(b)
        ]
        if isinstance(node.identity, ByValue):
            return bodies
        pairs = pair_document(place, a, b, self.scope).pairs
        paired = {j for _, j in pairs}
        for _, j in pair_document(place, a, bodies, self.scope).pairs:
            if j not in paired:
                raise DocumentError(self.at(place, b, j).path, "not_expressible")
        for i, j in pairs:
            inner = self.value(self.at(place, a, i), a[i], b[j])
            if isinstance(inner, Absent):
                inner = {}
            if not is_dict(inner):
                continue
            item_at = item_place(place, AtStep(j))
            identity: dict[str, Json] = {}
            for attr in _identity_attrs(place, item_at, b[j]):
                _put_attr(item_at, b[j], attr, identity)
            bodies[j] = _merged(identity, inner)
        return bodies

    def in_map(
        self,
        place: Place,
        node: Map,
        a: dict[str, Json],
        b: dict[str, Json],
        *,
        exact: bool,
    ) -> Json:
        if not _objects(node.value):
            return copy_json(b)
        out: dict[str, Json] = {}
        for key in [*b, *(k for k in a if k not in b)]:
            child = entry_place(place, key)
            if key not in b:
                out[key] = {_OP: "delete"}
            elif b[key] is None:
                raise DocumentError(child.path, "not_expressible")
            elif key not in a:
                out[key] = self.whole(child, b[key])
            else:
                found = self.value(child, a[key], b[key], exact=exact)
                if not isinstance(found, Absent):
                    out[key] = found
        return out


def document(root: Object, edits: Sequence[Edit], stored: Json, scope: Scope) -> Json:
    after = apply(root, edits, stored, scope)
    written = _Writer(scope).value(root_place(root), stored, after)
    return {} if isinstance(written, Absent) else written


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
        _objects(here.node),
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
    if _objects(node):
        picked = place_variant(here, value)
        if not (
            isinstance(node, Union)
            and is_list(under)
            and _selects_items(node, picked, value)
        ):
            return "object", here
    for choice in _variants(node):
        at = Place(here.path, choice, here.field)
        if isinstance(choice, List):
            return "items", at
        if isinstance(choice, Map) and _objects(choice.value):
            return "entries", at
    return "literal", here


def _list_of(here: Place) -> Place | None:
    for choice in _variants(here.node):
        if isinstance(choice, List):
            return Place(here.path, choice, here.field)
    return None


def _token(at: Place, selector: str) -> str:
    if selector.startswith(_NEW) or position_of(selector) is not None:
        return selector
    written = written_key(at, selector)
    return selector if written is None else key_text(written)


def _same_item(at: Place, a: str, b: str) -> bool:
    if a.startswith(_NEW) or b.startswith(_NEW):
        return False
    return _token(at, a) == _token(at, b)


def _renamed(at: Place, selector: str, body: dict[str, Json]) -> str | None:
    chains = key_fields(at)
    written = written_key(at, selector)
    if chains is None or written is None or position_of(selector) is not None:
        return None
    filled = _keyed_body(at.path, body, chains, _parts(written), fold=False, keep=True)
    new = key_of(at, filled, _UNSCOPED)
    if new is None or key_text(new) == key_text(written):
        return None
    return key_text(new)


def _reorders(ops: dict[str, Json]) -> bool:
    return any(
        selector.startswith(_NEW)
        or (is_dict(value) and (_POSITION in value or _OP in value))
        for selector, value in ops.items()
    )


def _places(ops: dict[str, Json]) -> bool:
    return any(
        selector.startswith(_NEW)
        or (is_dict(value) and (_POSITION in value or value.get(_OP) == "add"))
        for selector, value in ops.items()
    )


def _anchor_of(value: Json) -> str | None:
    if not is_dict(value):
        return None
    position = value.get(_POSITION)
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


def _positional(at: Place) -> bool:
    return isinstance(at.node, List) and isinstance(at.node.identity, Positional)


def _may_pair(at: Place, item: Json) -> bool:
    node = at.node
    if not isinstance(node, List) or isinstance(node.identity, Positional):
        return True
    if isinstance(node.identity, Keyed):
        return (
            key_of(at, item, _UNSCOPED) is not None
            or alt_of(at, item, _UNSCOPED) is not None
        )
    return False


def _anchor_slot(
    at: Place, values: dict[int, Json], order: list[int], text: str
) -> int | None:
    slots = [slot for slot in sorted(values) if slot in order]
    found = select_all(at, [values[slot] for slot in slots], text, _UNSCOPED)
    return slots[found[0]] if len(found) == 1 else None


def _renamed_anchor(at: Place, value: Json, renamed: Mapping[str, str]) -> Json:
    anchor = _anchor_of(value)
    if anchor is None or _token(at, anchor) not in renamed or not is_dict(value):
        return value
    position = cast("dict[str, Json]", value[_POSITION])
    side = next(iter(position))
    return {**value, _POSITION: {side: renamed[_token(at, anchor)]}}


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
            op = _op_of(self.pp.child(_selector_step(selector)), value)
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

    def replaced(self, p: Json, q: Json) -> Json:
        if self.inheritable and not same_json(p, q):
            self.disagreed = True
        return copy_json(q)

    def refuse(self, at: Path, first: Path) -> DocumentError:
        return DocumentError(at, "compose", {"first": _wire_text(first, self.root)})

    def value(self, here: Place, p: Json, pp: Path, q: Json, qp: Path) -> Json:
        if is_mask(q) and is_secret(here.field):
            return copy_json(p)
        p_pin, p_value = _unpinned(pp, p)
        q_pin, q_value = _unpinned(qp, q)
        if q_value is None and not q_pin:
            return self.replaced(p_value, None)
        inner = self.inner(here, p_value, pp, q_value, qp)
        return {_PIN: inner} if p_pin or q_pin else inner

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
                out[key] = copy_json(value)
                continue
            step = FieldStep(named.wire)
            inherits = layers.kind(named) == "inheritable"
            merge = self.inherited if inherits else self.value
            out[mine] = merge(
                field_place(chosen, named),
                p[mine],
                pp.child(step),
                value,
                qp.child(step),
            )
        self.groups(obj, (p, pp), (q, qp), out)
        return out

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
        q_pin, q_value = _unpinned(qp, q)
        if p is None and q_value is not None and not q_pin:
            raise self.refuse(qp, pp)
        outer, self.disagreed = self.disagreed, False
        self.inheritable += 1
        try:
            found = self.value(here, p, pp, q, qp)
        finally:
            self.inheritable -= 1
        disagreed, self.disagreed = self.disagreed, outer or self.disagreed
        if not disagreed or found is None or _unpinned(qp, found)[0]:
            return found
        return {_PIN: found}

    def list_value(
        self, here: Place, p: Json, pp: Path, q: list[Json], qp: Path
    ) -> Json:
        at = _list_of(here)
        node = None if at is None else at.node
        if (
            at is None
            or not isinstance(node, List)
            or not isinstance(node.identity, Keyed | Positional | ByValue)
            or not _objects(node.item)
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
        paired = {j: i for i, j in pair_document(at, p, q, _UNSCOPED).pairs}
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
                    self.value(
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
            where = pp.child(_selector_step(selector))
            op = _op_of(where, value)
            if selector.startswith(_NEW):
                continue
            if position_of(selector) is not None:
                raise self.refuse(qp, where)
            found = select_all(at, q, selector, _UNSCOPED)
            new = None if op.kind == "delete" else _renamed(at, selector, op.body)
            if new is not None:
                found = select_all(at, q, new, _UNSCOPED)
            if op.kind == "delete" or new is not None or len(found) > 1:
                if found:
                    raise self.refuse(qp.child(AtStep(found[0])), where)
                continue
            if found and self.pairs(at, op.body, q[found[0]], qp, where):
                j = found[0]
                out[j] = self.value(
                    item_place(at, AtStep(j)), op.body, where, q[j], qp.child(AtStep(j))
                )
        return out

    def pairs(self, at: Place, body: Json, item: Json, qp: Path, where: Path) -> bool:
        alt = alt_of(at, item, _UNSCOPED)
        if alt is None:
            return True
        mine = alt_of(at, body, _UNSCOPED)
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
            return _keyed_body(where, body, chains, _parts(written), fold=fold)
        if _objects(node.item):
            raise self.refuse(where, pp)
        if body:
            raise DocumentError(where, "directive")
        return cast("KeyScalar", written)

    def onto_list(
        self, at: Place, p: list[Json], pp: Path, q: dict[str, Json], qp: Path
    ) -> Json:
        if _objects(cast("List", at.node).item) and _positional(at) and _reorders(q):
            raise self.refuse(qp, pp)
        work = _Worked(p, pp, {i: copy_json(item) for i, item in enumerate(p)})
        for selector, value in q.items():
            self.onto_item(
                at, work, selector, value, qp.child(_selector_step(selector))
            )
        moved = {slot for slot, _, _ in work.moves}
        order = [i for i in range(len(p)) if i not in work.deleted]
        order.extend(slot for slot in work.added if slot not in moved)
        for slot, position, where in work.moves:
            edge, text = _wanted(where, position)
            anchor = (
                None if text is None else _anchor_slot(at, work.values, order, text)
            )
            if text is not None and (anchor is None or anchor == slot):
                raise self.refuse(where, pp)
            _placed(order, slot, _To(edge, anchor))
        return [work.values[slot] for slot in order]

    def onto_item(
        self, at: Place, work: _Worked, selector: str, value: Json, where: Path
    ) -> None:
        op = _op_of(where, value)
        new = selector.startswith(_NEW)
        found = () if new else select_all(at, work.p, selector, _UNSCOPED)
        if len(found) > 1 or (found and op.kind == "add"):
            raise self.refuse(where, work.pp)
        if op.kind == "delete":
            work.deleted.update(found)
            return
        if found:
            slot = found[0]
            work.values[slot] = self.value(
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
            if _objects(cast("List", at.node).item) and _may_pair(at, given):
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
            where = qp.child(_selector_step(selector))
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
        q_op = _op_of(where, stated)
        mine = self.mine(at, merged, selector, where)
        if mine is None:
            if q_op.kind == "add" and isinstance(q_op.position, Absent):
                stated = self.last(merged.p, stated)
            later[_fresh(selector, entries | later)] = copy_json(stated)
            return
        first = merged.pp.child(_selector_step(mine))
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
            raise self.refuse(
                where, merged.pp.child(_selector_step(merged.away[token]))
            )
        if found is None:
            found = next(
                (s for s in merged.entries if _same_item(at, s, selector)), None
            )
        return found

    @staticmethod
    def last(p: dict[str, Json], value: Json) -> Json:
        if not _reorders(p) or not is_dict(value):
            return value
        return {**value, _POSITION: "last"}

    def entry(  # noqa: PLR0913 (the item's place, selector and both sides)
        self, at: Place, mine: str, *, p: Json, pp: Path, q: Json, qp: Path
    ) -> tuple[str, Json] | None:
        p_op, q_op = _op_of(pp, p), _op_of(qp, q)
        if p_op.kind == "delete":
            if q_op.kind != "delete":
                raise self.refuse(qp, pp)
            return mine, copy_json(p)
        if q_op.kind == "delete":
            if p_op.kind == "add" or mine.startswith(_NEW):
                return None
            return mine, {_OP: "delete"}
        here = item_place(at, _selector_step(mine))
        body = self.value(here, p_op.body, pp, q_op.body, qp)
        out: dict[str, Json] = {_OP: "add"} if p_op.kind == "add" else {}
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
            out[_POSITION] = copy_json(position)
        return mine, out

    def check_anchors(
        self, at: Place, entries: dict[str, Json], qp: Path, pp: Path
    ) -> None:
        deleted = [
            s for s, v in entries.items() if is_dict(v) and v.get(_OP) == "delete"
        ]
        for selector, value in entries.items():
            anchor = _anchor_of(value)
            if anchor is not None and any(_same_item(at, d, anchor) for d in deleted):
                raise self.refuse(qp.child(_selector_step(selector)), pp)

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
            p_op, q_op = _op_of(first, out[key]), _op_of(where, value)
            if p_op.kind == "delete":
                if q_op.kind != "delete":
                    raise self.refuse(where, first)
                continue
            if q_op.kind == "delete":
                out[key] = {_OP: "delete"}
                continue
            body = self.value(entry_place(at, key), p_op.body, first, q_op.body, where)
            out[key] = (
                {_OP: "add", **body} if p_op.kind == "add" and is_dict(body) else body
            )
        return out


def _root_document(document: Json) -> dict[str, Json]:
    _check_json(document, Path())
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
        _, p_value = _unpinned(path, p)
        _, q_value = _unpinned(path, q)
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
                    self.found.append(path.child(_selector_step(theirs)))
        self.anchors(at, p, q, path)
        self.anchors(at, q, p, path)

    @staticmethod
    def names(at: Place, selector: str, value: Json) -> set[str]:
        if selector.startswith(_NEW):
            return set()
        found = {_token(at, selector)}
        body = value if is_dict(value) else {}
        for read in (key_of, alt_of):
            named = read(at, body, _UNSCOPED)
            if named is not None:
                found.add(key_text(named))
        new = _renamed(at, selector, body) if _OP not in body else None
        if new is not None:
            found.add(new)
        return found

    def item(self, at: Place, selector: str, p: Json, q: Json, path: Path) -> None:
        where = path.child(_selector_step(selector))
        p_op, q_op = _op_of(where, p), _op_of(where, q)
        if (p_op.kind == "delete") != (q_op.kind == "delete"):
            self.found.append(where)
            return
        if not isinstance(p_op.position, Absent) and not isinstance(
            q_op.position, Absent
        ):
            self.found.append(where)
        self.value(
            item_place(at, _selector_step(selector)), p_op.body, q_op.body, where
        )

    def anchors(
        self, at: Place, p: dict[str, Json], q: dict[str, Json], path: Path
    ) -> None:
        for selector, value in p.items():
            if not is_dict(value) or value.get(_OP) != "delete":
                continue
            if any(
                (anchor := _anchor_of(other)) is not None
                and _same_item(at, selector, anchor)
                for other in q.values()
            ):
                self.found.append(path.child(_selector_step(selector)))

    def entries(
        self, at: Place, p: dict[str, Json], q: dict[str, Json], path: Path
    ) -> None:
        node = cast("Map", at.node)
        for key, value in q.items():
            if key not in p:
                continue
            where = path.child(_entry_step(node, key))
            p_op, q_op = _op_of(where, p[key]), _op_of(where, value)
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
