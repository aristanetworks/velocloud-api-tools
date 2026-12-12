import functools
import json
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Literal, cast, get_args, get_origin

from pyvelo.engine import choices, export, layers, membership
from pyvelo.engine.annotations import (
    DEAD_FIELD,
    AddedHolds,
    BelongsTo,
    Generated,
    ProfileItemsReturn,
    ProfileRefreshes,
)
from pyvelo.engine.derive import named_ref_key, row_type
from pyvelo.engine.diff import (
    differs,
)
from pyvelo.engine.fallbacks import (
    baseline,
    fallback,
    sections_with_baseline_markers,
)
from pyvelo.engine.grammar import (
    exactly,
    is_exact,
    key_parts,
    key_shown,
    keyed,
    labelled,
    parse_at,
    parse_value,
    selector_at,
    selector_step,
    selects_items,
    unparse,
    wire_json,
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
    HubNotServed,
    NameAmbiguous,
    NameNotFound,
    NamesNotLoaded,
    canonical_key,
    fill_named,
    hub_entries,
    id_text,
    is_loaded,
    is_name,
    is_named_attribute,
    loaded,
    names_of,
    record_of,
    resolve_text,
    service_named,
)
from pyvelo.engine.normalize import (
    canon,
    default_of,
    fixed_change,
    fixed_record,
    is_dead,
    is_new_item_id,
    is_owned,
    new_item_id_field,
    omits_empty,
    own_order,
    written_form,
)
from pyvelo.engine.owned import OwnedIndex, Owns, owned_index
from pyvelo.engine.pairing import (
    CloseNames,
    ListKeys,
    Selection,
    alt_fields,
    alt_of,
    by_former_name,
    by_lasting_id,
    in_id_form,
    key_fields,
    key_of,
    lasting,
    named_by,
    pair_document,
    pair_items,
    position_of,
    read_attr,
    selection,
    selector_fields,
    selects_record,
    typed_text,
)
from pyvelo.engine.parsed import (
    NEW,
    Choice,
    Chosen,
    Edge,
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
    EntryStep,
    FieldStep,
    ItemStep,
    Path,
    Step,
)
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    field_place,
    fits_better,
    item_place,
    kind_change,
    root_place,
    tuple_place,
)
from pyvelo.engine.places import variant as place_variant
from pyvelo.engine.records import (
    DEFAULT_REPLACES_PROFILE,
    FLAG_CONTRADICTS,
    FLAG_OFF_BESIDE_VALUES,
    ID_FREED_AND_TAKEN,
    ITEM_DROPS_EDGE_VALUES,
    ITEM_MOVES_FIELDS,
    ITEM_STARTS_FROM_DEFAULT,
    ITEM_STATED_UNFIT,
    MARKER_STATED,
    NO_ITEMS,
    NOTHING_TO_INHERIT,
    PROFILE_ITEM_RETURNS,
    PROFILE_LIST_CLEARED,
    PROFILE_NEEDED,
    PROFILE_NEEDED_TO_OVERRIDE,
    PROFILE_REFRESHES,
    RESET_BY_TAKE_OVER,
    UNSTATED_WITHOUT_DEFAULT,
    Context,
    DocumentError,
    DocumentRule,
    ItemNames,
    Note,
    Reading,
    ReadingNote,
)
from pyvelo.engine.schema import (
    Field,
    Group,
    HubIdentity,
    Keyed,
    List,
    Map,
    NetworkServiceIdentity,
    Node,
    Object,
    Opaque,
    Positional,
    Scalar,
    SegmentIdentity,
    Tuple,
    Union,
    Whole,
    check_value,
    node_objects,
    node_variants,
    section_flag,
)
from pyvelo.engine.secrets import (
    MASK,
    SecretRun,
    is_mask,
    is_secret,
    reference_key,
    unreferenced,
)
from pyvelo.engine.segment_ids import segment_of
from pyvelo.engine.stated import places_at
from pyvelo.engine.templates import (
    dropped_of,
    family_changed,
    held_at,
    held_family,
    item_own_wires,
    left_out_template,
    take_over_base,
    taken_over_row,
    templated,
)
from pyvelo.engine.text import KeyScalar, KeyValue, key_text
from pyvelo.engine.validate import (
    RULE_REPAIRS,
    item_lookup,
    item_names,
    memberships,
    missing_required,
    names_items,
    section_off,
    switched_fields,
    switched_near,
    too_many,
)
from pyvelo.engine.writing import within


def _object_variant(
    place: Place, field: Field, value: Json
) -> tuple[Place, Object] | None:
    chosen = place_variant(field_place(place, field), value)
    if chosen is None or not isinstance(chosen.node, Object):
        return None
    return chosen, chosen.node


def _judged_changed(
    place: Place,
    judged: layers.Judged,
    before: dict[str, Json],
    after: dict[str, Json],
    scope: Scope,
) -> bool:
    field, kept, only, items = judged
    old = before.get(field.wire, ABSENT)
    new = after.get(field.wire, ABSENT)
    if items and is_list(old) and is_list(new):
        return _judged_items_changed(field_place(place, field), judged, old, new, scope)
    narrowed = bool(kept) or only is not None
    if (is_dict(old) or narrowed) and (is_dict(new) or narrowed):
        was = _object_variant(place, field, old) if is_dict(old) else None
        now = _object_variant(place, field, new) if is_dict(new) else None
        inner = was or now
        if inner is not None and (was is None or now is None or was == now):
            held = old if is_dict(old) else {}
            made = new if is_dict(new) else {}
            return any(
                _judged_changed(inner[0], below, held, made, scope)
                for below in layers.judged_below(inner[1], kept, only)
            )
    was_held = {} if isinstance(old, Absent) else {field.wire: old}
    now_held = {} if isinstance(new, Absent) else {field.wire: new}
    return differs(place, was_held, now_held, scope)


def _judged_items_changed(
    place: Place, judged: layers.Judged, old: list[Json], new: list[Json], scope: Scope
) -> bool:
    if same_json(old, new):
        return False
    paired = pair_items(place, old, new, scope)
    if paired.whole or paired.only_a or paired.only_b:
        return True
    for i, j in paired.pairs:
        was, now = old[i], new[j]
        at = item_place(place, AtStep(i))
        a, b = place_variant(at, was), place_variant(at, now)
        if (
            a is not None
            and a == b
            and isinstance(a.node, Object)
            and is_dict(was)
            and is_dict(now)
        ):
            if any(
                _judged_changed(a, below, was, now, scope)
                for below in layers.judged_below(a.node, judged.kept, judged.only)
            ):
                return True
        elif differs(at, was, now, scope):
            return True
    return False


def changed(  # noqa: PLR0913 (the place and profile copy are optional)
    obj: Object,
    before: Value,
    after: dict[str, Json],
    scope: Scope,
    *,
    place: Place | None = None,
    by: Value = ABSENT,
) -> bool:
    """Whether *after* differs from *before* outside the flags and kept paths."""
    here = root_place(obj) if place is None else place
    held = before if is_dict(before) else {}
    return any(
        _judged_changed(here, judged, held, after, scope)
        for judged in layers.judged_fields(obj, by)
    )


def _made_local(obj: Object, before: dict[str, Json], after: dict[str, Json]) -> bool:
    return any(
        not isinstance(now := f.held_value(after), Absent)
        and f.held_value(before) != now
        for f in layers.inheritable_children(obj)
    )


def turn_on_flags(  # noqa: PLR0913 (the place and base are optional)
    obj: Object,
    before: Value,
    after: dict[str, Json],
    scope: Scope,
    *,
    place: Place | None = None,
    base: Value = None,
    by: Value = ABSENT,
) -> dict[str, Json]:
    """*after* with its flags on when an edge document creates or changes it."""
    flags = layers.flag_fields(obj)
    if scope.layer != "edge" or not flags:
        return after
    compared = before if base is None else base
    if (
        is_dict(before)
        and not changed(obj, compared, after, scope, place=place, by=by)
        and not _made_local(obj, before, after)
    ):
        return after
    turned = copy_json(after)
    for flag in flags:
        turned[flag.wire] = True
    return turned


@dataclass(frozen=True, slots=True)
class To:
    edge: Edge
    anchor: int | None = None


@dataclass(frozen=True, slots=True)
class Entry:
    where: Path
    statement: ItemStatement
    slot: int
    new: bool
    key: KeyValue | None = None
    to: To | None = None
    kept: bool = False
    exact: bool = False


def _index_for(order: list[int], to: To) -> int:
    match to.edge:
        case "first":
            return 0
        case "last":
            return len(order)
        case "before":
            return order.index(cast("int", to.anchor))
        case "after":
            return order.index(cast("int", to.anchor)) + 1


def place_slot(order: list[int], slot: int, to: To) -> None:
    if slot in order:
        order.remove(slot)
    order.insert(_index_for(order, to), slot)


def placing(placed: Sequence[tuple[int, int | None]]) -> list[tuple[int, bool]]:
    """Each placement after the one of its anchor; True marks one made before it."""
    moving = {slot for slot, _ in placed}
    waiting, done = list(range(len(placed))), set[int]()
    out: list[tuple[int, bool]] = []
    while waiting:
        ready = next(
            (k for k in waiting if placed[k][1] not in moving or placed[k][1] in done),
            None,
        )
        k = waiting[0] if ready is None else ready
        waiting.remove(k)
        done.add(placed[k][0])
        out.append((k, ready is None))
    return out


def anchor_cycle(placed: Sequence[tuple[int, int | None]]) -> set[int]:
    at = {slot: k for k, (slot, _) in enumerate(placed)}
    found: set[int] = set()
    for start in range(len(placed)):
        chain: list[int] = []
        k: int | None = start
        while k is not None and k not in chain:
            chain.append(k)
            anchor = placed[k][1]
            k = None if anchor is None else at.get(anchor)
        if k is not None:
            found.update(chain[chain.index(k) :])
    return found


def step_text(step: Step) -> str:
    return key_shown(step.key) if isinstance(step, ItemStep) else ""


def list_result(old: Value, stored: list[Json], result: list[Json]) -> Json:
    if (
        is_list(old)
        and len(result) == len(stored) == len(old)
        and all(a is b for a, b in zip(result, stored, strict=True))
    ):
        return old
    kept = {id(item) for item in stored}
    return [copy_json(item) if id(item) in kept else item for item in result]


@dataclass(frozen=True, slots=True)
class _Keep:
    pass


_KEEP = _Keep()


type _Outcome = Json | Absent | _Keep

type _Given = dict[str, tuple[Field, Statement]]
type _SwitchView = tuple[tuple[dict[str, Json], ...], tuple[Collection[str], ...]]


def _kept_left_out(there: Place, held: Json, scope: Scope) -> bool:
    named = cast("Field", there.field)
    return (
        is_new_item_id(named)
        or fixed_record(named) is not None
        or export.unstatable_null(named, held, scope)
        or layers.refused_at(there, scope) is not None
    )


def _with_given(held: dict[str, Json], stated: _Given) -> dict[str, Json]:
    view = dict(held)
    for wire, (_, value) in stated.items():
        if isinstance(value, Given):
            view[wire] = value.value
    return view


def _is_mapping(stmt: Statement) -> bool:
    return isinstance(stmt, Fields | Choice | Items | Entries) or (
        isinstance(stmt, Given) and is_dict(stmt.value)
    )


def _blank(stmt: Statement) -> bool:
    match stmt:
        case Fields(stated=held) | Items(entries=held) | Entries(entries=held):
            return not held
        case Choice(readings=readings):
            return _blank(readings[0][1])
        case Given(value=value):
            return is_dict(value) and not value
        case _:
            return False


def _without_pin(path: Path, stmt: Statement) -> tuple[bool, Statement]:
    if isinstance(stmt, Refused):
        raise DocumentError(path, stmt.rule)
    return (True, stmt.value) if isinstance(stmt, Pin) else (False, stmt)


def _only_kept(
    stated: Sequence[Stated | Chosen | Refused],
    kept: tuple[tuple[str, ...], ...],
    held: Json,
) -> bool:
    """Whether *stated* names only kept paths or restates what *held* holds."""
    for entry in stated:
        if not isinstance(entry, Stated):
            return False
        wire = entry.field.wire
        value = held.get(wire, ABSENT) if is_dict(held) else ABSENT
        if (wire,) in kept or (
            not isinstance(value, Absent) and same_json(unparse(entry.value), value)
        ):
            continue
        below = tuple(path[1:] for path in kept if len(path) > 1 and path[0] == wire)
        inner = entry.value
        if not below or not isinstance(inner, Fields):
            return False
        if not _only_kept(inner.stated, below, value if is_dict(value) else {}):
            return False
    return True


def _refuse_markers(place: Place, given: _Given) -> None:
    for wire, (named, _) in given.items():
        if layers.is_marker(named):
            raise DocumentError(
                place.path.child(FieldStep(wire)),
                "marker_stated",
                {"why": MARKER_STATED},
            )


def _key_leaves(here: Place, item: Path) -> list[Path]:
    """The key fields of a stored item a document selected, kept as stored."""
    return [
        Path((*item.steps, *(FieldStep(f.wire) for f in chain)))
        for chain in key_fields(here) or ()
    ]


def _as_stored(entry: Refused, stored: Value) -> bool:
    """Whether a pin restates a key the model does not know as *stored* holds it."""
    key = entry.key
    return (
        entry.rule in ("unknown_key", "directive")
        and isinstance(key, str)
        and is_dict(stored)
        and key in stored
        and same_json(stored[key], entry.source)
    )


def _given(place: Place, fields: Fields, stored: Value = ABSENT) -> _Given:
    for entry in fields.stated:
        if isinstance(entry, Refused) and not _as_stored(entry, stored):
            here = place.path.child(FieldStep(cast("str", entry.key)))
            raise DocumentError(here, entry.rule, dict(entry.data))
    return {
        e.field.wire: (e.field, e.value) for e in fields.stated if isinstance(e, Stated)
    }


def _reading_of(stmt: Statement, node: Node) -> Fields:
    found = stmt
    if isinstance(stmt, Choice):
        found = next(read for variant, read in stmt.readings if variant is node)
    if not isinstance(found, Fields):
        raise TypeError("an object place reads a set of fields")
    return found


def _placed(
    wire: str, key: str | None, held: dict[str, Json], out: Json | Absent
) -> tuple[tuple[str, Json | Absent], ...]:
    """Where *out* goes: a changed value under another spelling moves to *wire*."""
    if isinstance(out, Absent):
        return () if key is None else ((key, out),)
    if key is None:
        return ((wire, out),)
    if held[key] is out:
        return ()
    if key == wire or same_json(held[key], out):
        return ((key, out),)
    return ((key, ABSENT), (wire, out))


def _assembled(
    obj: Object, held: dict[str, Json], outcomes: dict[str, _Outcome]
) -> dict[str, Json] | None:
    changes: list[tuple[str, Json | Absent]] = []
    for wire, out in outcomes.items():
        if not isinstance(out, _Keep):
            key = obj.by_wire_or_key[wire].held_key(held)
            changes.extend(_placed(wire, key, held, out))
    if not changes:
        return None
    result = {key: copy_json(value) for key, value in held.items()}
    for key, out in changes:
        if isinstance(out, Absent):
            del result[key]
        else:
            result[key] = out
    return result


def _object_place(there: Place, value: Value) -> Place | None:
    chosen = place_variant(there, value) if is_dict(value) else None
    if chosen is None or not isinstance(chosen.node, Object):
        return None
    return chosen


def _with_held_unknown(at: Place, item: Json, value: Json) -> Json:
    was, now = place_variant(at, item), place_variant(at, value)
    if (
        not is_dict(item)
        or not is_dict(value)
        or was is None
        or now is None
        or not isinstance(now.node, Object)
        or was.node != now.node
    ):
        return value
    result = value | {
        key: copy_json(held)
        for key, held in item.items()
        if key not in value and now.node.by_key(key) is None
    }
    picked = place_variant(at, result)
    return result if picked is not None and picked.node == now.node else value


def _choose(here: Place, stmt: Statement, old: Value) -> tuple[Place | None, bool]:
    node = here.node
    if not isinstance(node, Union):
        return here, False
    if isinstance(stmt, Items):
        return Place(here.path, stmt.node, here.field), False
    value = cast("dict[str, Json]", unparse(stmt))
    stored = place_variant(here, old) if is_dict(old) else None
    if stored is None or not isinstance(stored.node, Object) or not is_dict(old):
        picked = place_variant(here, value)
        if (
            is_list(old)
            and not isinstance(stmt, Fields)
            and selects_items(node, picked, value)
        ):
            return None, False
        return picked, False
    moved = kind_change(here, value, old)
    return (stored, False) if moved is None else (moved, True)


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
    scalars = [v for v in node_variants(node) if isinstance(v, Scalar)]
    if not scalars or any(isinstance(v, Opaque) for v in node_variants(node)):
        return True
    return any(_holds_bool(tp) for v in scalars for tp in v.types)


def _typed(node: Node, text: str) -> Json:
    if isinstance(node, List) and isinstance(node.item, Scalar):
        node = node.item
    if not all(isinstance(v, Scalar) for v in node_variants(node)):
        return text
    typed = typed_text(text, node)
    held = {tp for v in node_variants(node) if isinstance(v, Scalar) for tp in v.types}
    return typed if type(typed) in held else text


def _refuse_selector_entry(
    where: Path, key: str, op: ItemOp, stored: dict[str, Json]
) -> None:
    if key in stored or op == "delete":
        return
    if key.startswith(NEW):
        raise DocumentError(where, "directive")
    if position_of(key) is not None:
        raise DocumentError(where, "no_item")


def _names_refused(
    path: Path, error: NameNotFound | NamesNotLoaded, text: str
) -> DocumentError:
    data: dict[str, Json] = {"identity": error.identity.__name__, "text": text}
    if isinstance(error, NameNotFound) and error.types:
        data["types"] = list(error.types)
    return DocumentError(path, "names", data)


def _holder(held: dict[str, Json], stated: "_Given") -> dict[str, Json]:
    given = {
        wire: stmt.value
        for wire, (_, stmt) in stated.items()
        if isinstance(stmt, Given)
    }
    return {**held, **given}


def _stated_name(fields: Fields) -> str:
    for entry in fields.stated:
        if isinstance(entry, Stated) and entry.field.wire == "segment":
            stated = unparse(entry.value)
            name = stated.get("name") if is_dict(stated) else None
            return name if isinstance(name, str) else ""
    return ""


def _has_segment_id(obj: Object) -> bool:
    named = obj.by_key("segment")
    inner = [] if named is None else node_objects(named.node)
    return len(inner) == 1 and inner[0].by_key("segmentId") is not None


def _names_nothing(place: Place, selector: Selector) -> bool:
    if selector.key is not None or selector.index is not None:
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


def _held_secret(run: SecretRun, path: Path, key: str, stored: Value) -> bool:
    if run.missing(key):
        raise DocumentError(path, "secret_unavailable", {"key": key})
    if run.unreadable(key, stored):
        raise DocumentError(path, "secret_unreadable", {"key": key})
    return run.same(key, stored)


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
            for choice in node_variants(node)
            if (move := _step_of(choice, part)) is not None
        ]
        if moves:
            step = moves[0][0]
            steps.append(step)
            nodes = [below for taken, below in moves if taken == step]
    return Path(tuple(steps))


def _carried(  # noqa: PLR0913 (the walk's inputs and its pairing cache)
    root: Object,
    loc: Sequence[str | int],
    stored: Json,
    value: Json,
    scope: Scope,
    *,
    paired_at: dict[tuple[str | int, ...], dict[int, int]],
) -> tuple[str | int, ...] | None:
    """*loc* of a stored error moved to its item's place in *value*; None if gone."""
    place = root_place(root)
    a, b = stored, value
    out: list[str | int] = []
    for at, part in enumerate(loc):
        chosen = place_variant(place, a)
        if chosen is None:
            out.append(part)
            continue
        match chosen.node, part:
            case Object() as obj, str() if (
                is_dict(a) and is_dict(b) and (found := obj.by_key(part)) is not None
            ):
                place = field_place(chosen, found)
                a, b = a.get(found.wire), b.get(found.wire)
            case List(), int() if is_list(a) and is_list(b) and 0 <= part < len(a):
                prefix = tuple(loc[:at])
                pairs = paired_at.get(prefix)
                if pairs is None:
                    pairs = paired_at[prefix] = dict(
                        pair_items(chosen, a, b, scope).pairs
                    )
                paired = pairs.get(part)
                if paired is None:
                    return None
                place, a, b = item_place(chosen, AtStep(part)), a[part], b[paired]
                out.append(paired)
                continue
            case Tuple(items), int() if (
                is_list(a) and is_list(b) and part < min(len(items), len(a), len(b))
            ):
                place, a, b = tuple_place(chosen, part), a[part], b[part]
            case Map(), _ if is_dict(a) and is_dict(b) and str(part) in a:
                if str(part) not in b:
                    return None
                place, a, b = entry_place(chosen, part), a[str(part)], b[str(part)]
            case _:
                pass
        out.append(part)
    return tuple(out)


def check_valid(root: Object, value: Json, stored: Json, scope: Scope) -> None:
    errors = check_value(root, unreferenced(value), scope.layer)
    if not errors:
        return
    stored_errors = check_value(root, stored, scope.layer)
    known = set(stored_errors)
    moved: set[tuple[tuple[str | int, ...], str]] | None = None
    for loc, kind_of in errors:
        if (loc, kind_of) in known:
            continue
        if moved is None:
            paired_at: dict[tuple[str | int, ...], dict[int, int]] = {}
            moved = {
                (carried, kind)
                for at, kind in stored_errors
                if (
                    carried := _carried(
                        root, at, stored, value, scope, paired_at=paired_at
                    )
                )
                is not None
            }
        if (loc, kind_of) not in moved:
            raise DocumentError(_loc_path(root, loc), "invalid", {"type": kind_of})


@dataclass(frozen=True, slots=True)
class _Within:
    place: Place
    obj: Object
    held: dict[str, Json]
    profile: Value


def _moved_items(dotted: str | None, read: Mapping[str, _Outcome]) -> list[Json]:
    """The items of the list at *dotted* in what this write reads into the holder."""
    if dotted is None:
        return []
    first, _, rest = dotted.partition(".")
    above = read.get(first, ABSENT)
    if isinstance(above, _Keep):
        return []
    found = layers.wire_value(above, rest) if rest else above
    return list(found) if is_list(found) else []


@dataclass(frozen=True, slots=True)
class _Slot:
    here: Place
    named: Field
    old: Value
    profile: Value


@dataclass(frozen=True, slots=True)
class _Reached:
    places: frozenset[Path]
    owned: Callable[[Path], bool]

    def __contains__(self, path: object) -> bool:
        return isinstance(path, Path) and (path in self.places or self.owned(path))


def _own_markers(obj: Object, stored: Value) -> dict[str, Json]:
    """The item's own top-level markers as *stored* holds them."""
    if not is_dict(stored):
        return {}
    return {
        key: stored[key]
        for f in layers.flag_fields(obj)
        if layers.is_marker(f) and (key := f.held_key(stored)) is not None
    }


@dataclass(slots=True)
class Reader:
    ctx: Context
    owns: Owns = ()
    applied: bool = False
    complete: bool = False
    complete_at: frozenset[tuple[Step, ...]] = frozenset({()})
    cleared_at: set[tuple[Step, ...]] = field(default_factory=set[tuple[Step, ...]])
    as_stored: set[Path] = field(default_factory=set[Path])
    inherit_forms: set[Path] = field(default_factory=set[Path])
    own_items: set[Path] = field(default_factory=set[Path])
    templates: dict[Path, Json] = field(default_factory=dict[Path, Json])
    dropped: set[Path] = field(default_factory=set[Path])
    pins: list[Path] = field(default_factory=list[Path])
    pinning: int = 0
    notes: list[Note] = field(default_factory=list[Note])
    segments: list[int | None] = field(default_factory=list[int | None])
    building: int = 0
    index: OwnedIndex | None = None
    exact_lists: set[Path] = field(default_factory=set[Path])
    operation_lists: set[Path] = field(default_factory=set[Path])
    left: dict[Path, list[Json]] = field(default_factory=dict[Path, list[Json]])
    rebuilds: dict[Path, Json] = field(default_factory=dict[Path, Json])
    reset_copies: dict[Path, tuple[Value, ...]] = field(
        default_factory=dict[Path, tuple[Value, ...]]
    )
    items: ItemNames = NO_ITEMS
    holders: list[tuple[dict[str, Json], "_Given"]] = field(
        default_factory=list[tuple[dict[str, Json], "_Given"]]
    )

    @property
    def scope(self) -> Scope:
        return self.ctx.scope

    @property
    def owned_at(self) -> OwnedIndex:
        if self.index is None:
            self.index = owned_index(self.owns)
        return self.index

    def completes(self, path: Path) -> bool:
        steps = path.steps
        return any(
            (self.complete and steps[:size] in self.complete_at)
            or steps[:size] in self.cleared_at
            for size in range(len(steps) + 1)
        )

    def owns_place(self, path: Path) -> bool:
        return bool(self.owns) and self.owned_at.pattern(path)

    def place_owned(self, path: Path) -> bool:
        return bool(self.owns) and self.owned_at.place(path)

    def leads_to_owned(self, path: Path) -> bool:
        return bool(self.owns) and self.owned_at.leads(path)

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

    def with_owned(self, within: _Within, stated: _Given) -> _Given:
        if not self.owns:
            return stated
        result = dict(stated)
        for named in within.obj.fields:
            path = within.place.path.child(FieldStep(named.wire))
            if named.wire in stated or not self.leads_to_owned(path):
                continue
            there = field_place(within.place, named)
            if self.place_owned(path):
                found = self.left_out(within, named, there, stated)
                if found is not None:
                    result[named.wire] = (named, found)
                continue
            value = self.unstated(within, named, path, stated)
            if not isinstance(value, Absent):
                held = named.held_value(within.held)
                variant = (
                    place_variant(there, held)
                    if is_dict(value) and is_list(held)
                    else None
                )
                result[named.wire] = (
                    named,
                    parse_at(variant or there, value, self.scope),
                )
        return result

    def with_fallbacks(self, within: _Within, fields: Fields, stated: _Given) -> _Given:
        """Every field a complete document leaves out, read as its baseline."""
        place, obj = within.place, within.obj
        if self.inherited_copy(place, within.held) or place.path in self.inherit_forms:
            return stated
        template = left_out_template(place, self.scope, unparse(fields))
        if template is not None:
            self.templates[place.path] = template
            self.dropped.update(dropped_of(place, self.scope, unparse(fields)))
        reach = choices.reach(place, self.scope, fields, within.held)
        self.as_stored.update(reach.places, reach.fills, reach.emptied)
        if place.path.steps and Path(place.path.steps[:-1]) not in self.own_items:
            self.as_stored.update(
                export.profile_taken(place, within.held, self.scope, by=within.profile)
            )
        flags = {
            *export.derived_flags(place, obj, self.scope),
            *(f.wire for f in layers.flag_fields(obj)),
        }
        result = dict(stated)
        for named in obj.fields:
            held = named.held_value(within.held)
            if isinstance(held, Absent):
                continue
            there = field_place(place, named)
            kept = (
                named.wire in flags
                or there.path in self.as_stored
                or _kept_left_out(there, held, self.scope)
            )
            if named.wire in stated:
                if kept and isinstance(stated[named.wire][1], Items):
                    self.operation_lists.add(there.path)
            elif not kept:
                found = self.fallen_back(within, named, there, held, stated)
                if found is not None:
                    result[named.wire] = (named, found)
        return result

    def with_switched_off(self, within: _Within, stated: _Given) -> _Given:
        """Each place a stated switch turns off that a patch leaves out, cleared."""
        obj = within.obj
        if not switched_near(obj):
            return stated
        view: _SwitchView | None = None
        result = dict(stated)
        for named in obj.fields:
            held = named.held_value(within.held)
            if named.wire in stated or isinstance(held, Absent):
                continue
            there = field_place(within.place, named)
            below = _object_place(there, held)
            inner = None if below is None else cast("Object", below.node)
            if named not in switched_fields(obj) and not (
                inner is not None and switched_fields(inner)
            ):
                continue
            view = view or self.switch_view(within, stated)
            holders, given = view
            if inner is not None and named not in switched_fields(obj):
                value = cast("dict[str, Json]", held)
                if any(
                    section_off(
                        child,
                        (inner, value),
                        (*holders, value),
                        self.scope,
                        (*given, ()),
                    )
                    for child in switched_fields(inner)
                ):
                    result[named.wire] = (named, parse_value(there, {}, self.scope))
            elif section_off(
                named, (obj, holders[-1]), holders, self.scope, given
            ) and not _kept_left_out(there, held, self.scope):
                self.cleared_at.add(there.path.steps)
                found = self.fallen_back(within, named, there, held, stated)
                if found is not None:
                    result[named.wire] = (named, found)
        return result

    def inherited_copy(self, place: Place, held: Json) -> bool:
        """Whether *held* is an edge copy that inherits, so its fields do not run."""
        named = place.field
        return (
            self.scope.layer == "edge"
            and named is not None
            and layers.inherit_removes(named)
            and is_dict(held)
            and not layers.is_local(named, held)
        )

    def switch_view(self, within: _Within, stated: _Given) -> _SwitchView:
        """The objects holding *within* as read, and the fields each states."""
        holders = (
            *(_with_given(h, given) for h, given in self.holders),
            _with_given(within.held, stated),
        )
        return holders, (*(given.keys() for _, given in self.holders), stated.keys())

    def fallen_back(
        self, within: _Within, named: Field, there: Place, held: Json, stated: _Given
    ) -> Statement | None:
        found = baseline(within.obj, named, self.template_at(within.place), self.scope)
        if found.kind == "value" and found.value is None and is_named_attribute(named):
            return parse_at(there, held, self.scope)
        if found.kind == "inherit":
            value = self.unstated(within, named, there.path, stated, owned=True)
            return (
                None
                if isinstance(value, Absent)
                else parse_at(there, value, self.scope)
            )
        if found.kind == "absent":
            return Null(there.path, "remove")
        if _object_place(there, held) is not None:
            if found.kind == "value" and is_dict(found.value):
                self.templates[there.path] = found.value
            return parse_value(there, {}, self.scope)
        if found.kind == "value":
            return parse_at(there, found.value, self.scope)
        raise self.unstated_refusal(named, there)

    def unstated_refusal(self, named: Field, there: Place) -> DocumentError:
        why = layers.retained(named) or UNSTATED_WITHOUT_DEFAULT
        data: dict[str, Json] = {"field": named.attr, "why": why}
        return DocumentError(there.path, "unstated_without_default", data)

    def template_at(self, place: Place) -> Value:
        """The template value at *place*, inside an item a complete document states."""
        steps = place.path.steps
        for size in range(len(steps), 0, -1):
            value: Value = self.templates.get(Path(steps[:size]), ABSENT)
            if isinstance(value, Absent):
                continue
            for step in steps[size:]:
                if not (isinstance(step, FieldStep) and is_dict(value)):
                    return ABSENT
                value = value.get(step.wire, ABSENT)
            return value
        return ABSENT

    def left_out(
        self, within: _Within, named: Field, there: Place, stated: _Given
    ) -> Statement | None:
        """What a stored field the before stated and the after leaves out reads as."""
        if isinstance(named.held_value(within.held), Absent):
            return None
        if layers.refused_at(there, self.scope) is not None:
            return None
        found = fallback(within.obj, named, self.scope)
        match found.kind:
            case "inherit":
                value = self.unstated(within, named, there.path, stated, owned=True)
                if isinstance(value, Absent):
                    return None
                return parse_at(there, value, self.scope)
            case "value":
                return parse_at(there, found.value, self.scope)
            case "none":
                _ = layers.removal_reset(named, there.path)
            case "absent":
                pass
        self.notes.append(Note(there.path, "released"))
        return None

    def unstated(
        self,
        within: _Within,
        named: Field,
        path: Path,
        stated: _Given,
        *,
        owned: bool = False,
    ) -> Value:
        old = named.held_value(within.held)
        if not owned and not self.owns_place(path):
            return {} if is_dict(old) or is_list(old) else ABSENT
        if self.scope.layer == "edge":
            group = layers.group_of(within.obj, named)
            if group is not None:
                wires = {within.obj.field(attr).wire for attr in group.members}
                return ABSENT if wires & stated.keys() else None
            if layers.kind(named) == "inheritable":
                return None
        if isinstance(old, Absent) or not any(
            isinstance(v, List) for v in node_variants(named.node)
        ):
            return ABSENT
        return []

    def object(
        self, place: Place, fields: Fields, stored: Value, profile: Value
    ) -> Json:
        obj = place.node
        entry = isinstance(obj, Object) and _has_segment_id(obj)
        if entry:
            try:
                found = self.segment_id(cast("Object", obj), fields, stored)
            except NamesNotLoaded as error:
                text = _stated_name(fields)
                raise _names_refused(place.path, error, text) from None
            self.segments.append(found)
        try:
            return self.read_object(place, fields, stored, profile)
        finally:
            if entry:
                self.segments.pop()

    def segment_id(self, obj: Object, fields: Fields, stored: Value) -> int | None:
        held = held_at(obj, stored, ("segment",))
        found = segment_of(held if is_dict(held) else None)
        if isinstance(found, int):
            return found
        for entry in fields.stated:
            if isinstance(entry, Stated) and entry.field.wire == "segment":
                stated = unparse(entry.value)
                return self.stated_segment(stated) if is_dict(stated) else None
        return None

    def stated_segment(self, stated: dict[str, Json]) -> int | None:
        found = segment_of(stated)
        if isinstance(found, int):
            return found
        name = stated.get("name")
        names = self.ctx.names
        if not isinstance(name, str) or names is None:
            return None
        loaded(names, SegmentIdentity, tolerate_absent=True)
        try:
            return names.lookup(SegmentIdentity, name).segment_id
        except NamesNotLoaded:
            raise
        except LookupError:
            return None

    def read_object(
        self, place: Place, fields: Fields, stored: Value, profile: Value
    ) -> Json:
        form = self.stated_inheriting(place, fields, (stored, profile))
        return (
            self.read_fields(place, fields, stored, profile) if form is None else form
        )

    def read_fields(
        self, place: Place, fields: Fields, stored: Value, profile: Value
    ) -> Json:
        obj = place.node
        if not isinstance(obj, Object):
            raise TypeError(f"{type(obj).__name__} has no fields")
        runs = self.runs_with(place, obj, stored, profile)
        original = stored
        stored = self.cleared(place, obj, fields, stored if runs is None else runs)
        within = _Within(place, obj, stored if is_dict(stored) else {}, profile)
        given = _given(place, fields, original if self.pinning else ABSENT)
        _refuse_markers(place, given)
        if not is_dict(original):
            self.rebuilding_below(place, obj)
        stated = self.with_owned(within, given)
        if self.completes(place.path):
            stated = self.with_fallbacks(within, fields, stated)
        else:
            stated = self.with_switched_off(within, stated)
        stated = self.with_removal_resets(within, stated, original, exact=fields.exact)
        outcomes: dict[str, _Outcome] = {}
        if self.scope.layer == "edge":
            for group in obj.groups:
                outcomes.update(self.group(within, group, stated))
        read = self.read_stated(within, stated, outcomes, built=not is_dict(stored))
        outcomes.update((wire, read[wire]) for wire in stated if wire in read)
        result = self.assembled(place, obj, stored, outcomes)
        result = self.chosen(place, fields, stored, result)
        if result is None and runs is None:
            return stored if is_dict(stored) else {}
        if result is None:
            result = dict(cast("dict[str, Json]", stored))
        result = self.belonging(place, obj, original, result)
        result = self.members(place, obj, (original, profile), stated, result)
        result = self.stubbed(obj, original, result)
        return self.flagged(place, obj, stated, (original, profile), result)

    def stated_inheriting(
        self, place: Place, fields: Fields, held: tuple[Value, Value]
    ) -> Json | None:
        """The UI's inheriting form of an edge item whose marker is stated off."""
        obj = place.node
        if not isinstance(obj, Object) or self.scope.layer != "edge":
            return None
        declared = layers.inherit_form(obj)
        if declared is None or place.field is not None:
            return None
        flag, _ = declared
        original, profile = held
        given = _given(place, fields, original if self.pinning else ABSENT)
        stated = given.get(flag.wire)
        if stated is None or not (
            isinstance(stated[1], Given) and stated[1].value is False
        ):
            return None
        at = place.path.child(FieldStep(flag.wire))
        base = layers.inherit_row(place, original, profile, self.scope)
        if base is None and isinstance(self.ctx.profile, Absent):
            raise DocumentError(at, "profile_needed", {"why": PROFILE_NEEDED})
        if base is None:
            raise DocumentError(at, "nothing_to_inherit", {"why": NOTHING_TO_INHERIT})
        rest = tuple(
            e for e in fields.stated if not (isinstance(e, Stated) and e.field is flag)
        )
        kept = tuple(tuple(path.split(".")) for path in layers.kept_paths(obj, profile))
        if not _only_kept(rest, kept, base):
            raise DocumentError(at, "flag_contradicts", {"why": FLAG_OFF_BESIDE_VALUES})
        self.inherit_forms.add(place.path)
        return self.read_fields(place, replace(fields, stated=rest), base, profile)

    def with_removal_resets(
        self, within: _Within, stated: _Given, original: Value, *, exact: bool
    ) -> _Given:
        replaced = original if exact else ABSENT
        if not is_dict(original):
            replaced = self.rebuilds.get(within.place.path, ABSENT)
        if not is_dict(replaced):
            return stated
        result = dict(stated)
        for named in within.obj.fields:
            if named.wire in stated or named.held_key(replaced) is None:
                continue
            child = field_place(within.place, named)
            reset = layers.removal_reset(named, child.path)
            if not isinstance(reset, Absent):
                result[named.wire] = (named, parse_at(child, reset, self.scope))
        return result

    def read_stated(
        self,
        within: _Within,
        stated: _Given,
        outcomes: Mapping[str, _Outcome],
        *,
        built: bool,
    ) -> dict[str, _Outcome]:
        """Each stated field of *within* not in *outcomes*, read."""
        read: dict[str, _Outcome] = {}
        self.holders.append((within.held, stated))
        try:
            for wire, (named, value) in sorted(
                stated.items(), key=lambda entry: not names_items(entry[1][0])
            ):
                if wire not in outcomes:
                    read[wire] = self.field(within, named, value, built=built)
            for wire, (named, _) in stated.items():
                if wire in read:
                    read[wire] = self.list_written(within, named, read[wire], read=read)
        finally:
            self.holders.pop()
        return read

    def list_written(
        self,
        within: _Within,
        named: Field,
        outcome: _Outcome,
        *,
        read: Mapping[str, _Outcome],
    ) -> _Outcome:
        """*outcome* refused when it drops a profile item, and absent when empty."""
        if self.scope.layer != "edge" or not is_list(outcome):
            return outcome
        returns = named.annotation(ProfileItemsReturn)
        if returns is not None:
            slot = self.slot(within, named)
            before = slot.old if layers.is_local(named, slot.old) else slot.profile
            moved = _moved_items(returns.moved_to, read)
            if (
                not outcome
                and omits_empty(named)
                and layers.returning_items(
                    slot.here,
                    slot.profile if is_list(slot.profile) else [],
                    moved,
                    slot.profile,
                )
            ):
                raise DocumentError(
                    slot.here.path,
                    "profile_item_returns",
                    {"why": PROFILE_LIST_CLEARED},
                )
            dropped = layers.returning_items(
                slot.here,
                before if is_list(before) else [],
                [*outcome, *moved],
                slot.profile,
            )
            if dropped:
                raise DocumentError(
                    slot.here.path,
                    "profile_item_returns",
                    {"why": PROFILE_ITEM_RETURNS},
                )
        if not outcome and omits_empty(named):
            return ABSENT
        return outcome

    def runs_with(
        self, place: Place, obj: Object, stored: Value, profile: Value
    ) -> Json | None:
        """What an inheriting edge item runs with, read in place of what it stores."""
        if (
            self.scope.layer != "edge"
            or place.field is not None
            or not is_dict(profile)
            or not layers.inherits_item(obj, stored)
        ):
            return None
        return layers.item_runs_with(obj, cast("Json", stored), profile)

    def flagged(
        self,
        place: Place,
        obj: Object,
        stated: _Given,
        held: tuple[Value, Value],
        result: dict[str, Json],
    ) -> dict[str, Json]:
        original, profile = held
        flags = layers.flag_fields(obj)
        base = original if is_dict(original) else self.rebuilds.get(place.path)
        if is_dict(base) and not is_dict(original):
            result = {
                **{f.wire: base[f.wire] for f in flags if f.wire in base},
                **result,
            }
        runs = self.runs_with(place, obj, base, profile)
        turned = turn_on_flags(
            obj, base, result, self.scope, place=place, base=runs, by=profile
        )
        if turned is not result and runs is not None and _states_off(flags, stated):
            turned = turn_on_flags(
                obj, base, result, self.scope, place=place, by=profile
            )
        if (
            turned is result
            and place.field is None
            and is_dict(base)
            and layers.inherits_item(obj, result)
        ):
            kept = (
                result
                if runs is None
                else layers.item_runs_with(obj, result, base, by=profile)
            )
            unset = {f.wire for f in flags if f.wire not in base}
            return {
                k: v
                for k, v in cast("dict[str, Json]", kept).items()
                if not (k in unset and v is False)
            }
        if turned is not result:
            for flag in flags:
                at = place.path.child(FieldStep(flag.wire))
                if flag.wire in stated and result.get(flag.wire) is not True:
                    raise DocumentError(
                        at, "flag_contradicts", {"why": FLAG_CONTRADICTS}
                    )
        if self.scope.layer != "edge":
            return turned
        self.check_refreshed(place, obj, stated, (base, profile), turned)
        return layers.derived_nested(obj, turned, base)

    def check_refreshed(
        self,
        place: Place,
        obj: Object,
        stated: _Given,
        held: tuple[Value, Value],
        result: dict[str, Json],
    ) -> None:
        """Refuse a stated value the profile refreshes that neither copy holds."""
        base, profile = held
        if place.field is not None or not is_dict(profile):
            return
        for named in obj.fields:
            theirs = named.held_value(profile)
            if (
                named.annotation(ProfileRefreshes) is None
                or isinstance(theirs, Absent)
                or named.wire not in stated
            ):
                continue
            mine = named.held_value(result)
            was = named.held_value(base) if is_dict(base) else ABSENT
            if not same_json(mine, theirs) and not same_json(mine, was):
                raise DocumentError(
                    place.path.child(FieldStep(named.wire)),
                    "profile_refreshes",
                    {"why": PROFILE_REFRESHES},
                )

    def stubbed(
        self, obj: Object, original: Value, result: dict[str, Json]
    ) -> dict[str, Json]:
        stub = obj.by_wire_or_key.get("ref")
        if is_dict(original) or stub is None or stub.held_key(result) is not None:
            return result
        name = default_of(stub, self.scope)
        return {**result, stub.wire: name} if isinstance(name, str) and name else result

    def cleared(
        self, place: Place, obj: Object, fields: Fields, stored: Value
    ) -> Value:
        if not fields.exact:
            return stored
        if not is_dict(stored):
            return stored
        flags = layers.flag_fields(obj)
        stated = {e.field.wire for e in fields.stated if isinstance(e, Stated)}
        kept: dict[str, Json] = {}
        for key, value in stored.items():
            named = obj.by_key(key)
            if named is not None and named.wire in stated and _keyed_objects(named):
                self.exact_lists.add(place.path.child(FieldStep(named.wire)))
            elif not (
                named is None
                or named in flags
                or is_owned(field_place(place, named), self.scope)
            ):
                continue
            kept[key] = value
        return kept

    def chosen(
        self,
        place: Place,
        fields: Fields,
        stored: Value,
        result: dict[str, Json] | None,
    ) -> dict[str, Json] | None:
        choices.deprecated_refused(place, self.scope, fields, stored)
        found = choices.chosen_of(place, self.scope, fields)
        picks = {e.name: e.value for e in found}
        family = choices.moved_family(place, self.scope, fields, stored)
        if family is not None and result is not None:
            result = self.family_changed(place, fields, result, family, stored)
        if not picks and (family is None or not choices.has_table(place, self.scope)):
            return result
        resolve = self.resolver(place, found)
        expansion = choices.expand(place, self.scope, picks, fields, stored, resolve)
        base = result if result is not None else stored if is_dict(stored) else {}
        after, _ = choices.applied(place, base, expansion, fields)
        if after is base:
            return result
        return after

    def family_changed(
        self,
        place: Place,
        fields: Fields,
        result: dict[str, Json],
        family: str,
        stored: Value,
    ) -> dict[str, Json]:
        result, _ = family_changed(
            place,
            self.scope,
            result,
            (held_family(place, self.scope, stored), family),
            functools.partial(choices.states, fields),
        )
        return result

    def resolver(
        self, place: Place, found: tuple[Chosen, ...]
    ) -> choices.TargetResolver:
        where = next(
            (e.path for e in found if choices.by_name(place, self.scope, e)),
            place.path,
        )
        segment = self.segments[-1] if self.segments else None

        def resolve(
            target: choices.Target, argument: Json, *, held: bool = False
        ) -> Json | None:
            if held and self.ctx.names is None:
                return None
            shown = (
                argument
                if isinstance(argument, str)
                else ", ".join(cast("list[str]", argument))
            )
            try:
                return self.target_argument(place, target, argument, segment)
            except (NameNotFound, NamesNotLoaded) as error:
                text = error.text if isinstance(error, NameNotFound) else shown
                raise _names_refused(where, error, text) from None
            except NameAmbiguous as error:
                ambiguous: dict[str, Json] = {
                    "identity": error.identity.__name__,
                    "ambiguous": error.text,
                }
                raise DocumentError(where, "names", ambiguous) from None
            except HubNotServed as error:
                data: dict[str, Json] = {"identity": "HubService", "name": error.hub}
                raise DocumentError(where, "names", data) from None

        return resolve

    def target_argument(
        self,
        place: Place,
        target: choices.Target,
        argument: Json,
        segment: int | None,
    ) -> Json:
        names = self.ctx.names
        if target.argument == "service":
            if names is None:
                raise NamesNotLoaded(NetworkServiceIdentity)
            found = cast(
                "NetworkServiceIdentity",
                service_named(
                    names, NetworkServiceIdentity, cast("str", argument), target.types
                ),
            )
            return {
                "logicalId": str(found.logical_id),
                "name": found.name,
                "type": found.type_,
                choices.FAMILY_KEY: found.address_family,
            }
        entry = choices.hub_object(place, self.scope)
        if names is None or entry is None:
            raise NamesNotLoaded(HubIdentity)
        services = self.ctx.route_services

        def served(hub: str) -> str | None:
            if services is None or segment is None:
                return None
            return services.hub_service(segment, hub)

        texts = cast("list[str]", argument)
        return {choices.HUBS_KEY: hub_entries(entry, names, texts, served)}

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
        return layers.with_defaults(obj, result or {}, self.scope) or result

    def slot(self, within: _Within, named: Field) -> _Slot:
        here = field_place(within.place, named)
        if self.scope.layer == "edge" and layers.runs_own_items(
            within.obj, within.held, named
        ):
            self.own_items.add(here.path)
            profile: Value = ABSENT
        else:
            profile = layers.profile_counterpart(
                within.place, within.profile, FieldStep(named.wire), None, self.scope
            )
        return _Slot(here, named, named.held_value(within.held), profile)

    def field(
        self, within: _Within, named: Field, stmt: Statement, *, built: bool
    ) -> _Outcome:
        slot = self.slot(within, named)
        pinned, stmt = _without_pin(slot.here.path, stmt)
        whole = self.whole(within, named)
        pins = len(self.pins)
        outcome = self.pin_value(slot, stmt, pinned=pinned, whole=whole)
        pinned_below = len(self.pins) > pins
        if not (pinned or pinned_below or built) and self.same(
            within.place, slot, outcome
        ):
            outcome = _KEEP
        _refuse_too_many(slot, outcome)
        if names_items(named) and not isinstance(outcome, _Keep | Absent):
            segment = self.segments[-1] if self.segments else None
            found = item_names(slot.here, outcome, self.scope, segment)
            self.items = self.items | found
        if layers.kind(named) != "unconverted" and not layers.writable(
            named, self.scope.layer
        ):
            if isinstance(outcome, _Keep):
                return _KEEP
            if (
                isinstance(outcome, Absent)
                and not isinstance(slot.old, Absent)
                and self.scope.module in RULE_REPAIRS
            ):
                return outcome
            if not (
                layers.kind(named) == "edge_only"
                and isinstance(named.node, List)
                and is_list(outcome)
                and not outcome
            ):
                raise DocumentError(slot.here.path, "layer")
        if pinned:
            self.pins.append(slot.here.path)
        return outcome

    def pin_value(
        self,
        slot: _Slot,
        stmt: Statement,
        *,
        pinned: bool,
        whole: bool,
        local: bool = False,
    ) -> _Outcome:
        self.pinning += pinned
        try:
            return self.value(slot, stmt, pinned=pinned or local, whole=whole)
        finally:
            self.pinning -= pinned

    def same(self, place: Place, slot: _Slot, new: _Outcome) -> bool:
        if isinstance(new, _Keep) or new is slot.old:
            return True
        wire = slot.named.wire
        was = {} if isinstance(slot.old, Absent) else {wire: slot.old}
        now = {} if isinstance(new, Absent) else {wire: new}
        return not differs(place, was, now, self.scope)

    def value(  # noqa: PLR0911 (one case per kind of statement)
        self, slot: _Slot, stmt: Statement, *, pinned: bool, whole: bool = False
    ) -> _Outcome:
        named = slot.named
        if isinstance(stmt, Mask):
            return self.mask(slot, pinned=pinned)
        if is_secret(named) and self.same_secret(slot, stmt):
            return slot.old if pinned else _KEEP
        if isinstance(stmt, Given):
            stmt = Given(stmt.path, self.typed(slot, stmt.value))
        if is_owned(slot.here, self.scope):
            return self.owned(slot, unparse(stmt))
        if isinstance(stmt, Null):
            return self.null(slot, stmt, pinned=pinned)
        inherits = layers.inherits_here(named, self.scope)
        if inherits and layers.inherit_removes(named):
            removed = _removed_by_flag_off(slot, stmt, pinned=pinned)
            if removed is not None:
                return removed
        if inherits and (
            is_exact(stmt)
            or (
                not pinned
                and layers.is_local(named, slot.old)
                and _returns_kept(named, stmt)
            )
        ):
            return self.returned(slot, stmt, pinned=pinned)
        if inherits and (whole or not layers.is_local(named, slot.old)):
            return self.taken_or_inherited(slot, stmt, pinned=pinned, whole=whole)
        new = self.plain(slot.here, stmt, self.created_base(slot, stmt), slot.profile)
        return layers.make_local(named, new) if pinned and inherits else new

    def created_base(self, slot: _Slot, stmt: Statement) -> Value:
        """What a profile section the stored side lacks reads its left-out fields as."""
        if (
            self.scope.layer != "profile"
            or not isinstance(slot.old, Absent)
            or not _is_mapping(stmt)
        ):
            return slot.old
        found = left_out_template(slot.here, self.scope, unparse(stmt), stored=False)
        return (
            slot.old if found is None else layers.without_layer_flags(slot.here, found)
        )

    def same_secret(self, slot: _Slot, stmt: Statement) -> bool:
        """Whether the references *stmt* gives equal the secrets *slot* holds."""
        run = self.ctx.secrets
        if run is None:
            return False
        if isinstance(stmt, Given):
            key = reference_key(stmt.value)
            return key is not None and _held_secret(run, slot.here.path, key, slot.old)
        if not isinstance(stmt, Exact):
            return False
        old = slot.old if is_list(slot.old) else []
        keys = [
            reference_key(item.value) if isinstance(item, Given) else None
            for item in stmt.items
        ]
        if all(key is None for key in keys):
            return False
        equal = [
            _held_secret(
                run,
                stmt.path.child(AtStep(index)),
                key,
                old[index] if index < len(old) else ABSENT,
            )
            if key is not None
            else index < len(old)
            and isinstance(item, Given)
            and same_json(item.value, old[index])
            for index, (item, key) in enumerate(zip(stmt.items, keys, strict=True))
        ]
        return len(old) == len(keys) and all(equal)

    def typed(self, slot: _Slot, value: Json) -> Json:
        if isinstance(value, bool) and not _takes_bool(slot.here.node):
            raise DocumentError(slot.here.path, "invalid", {"type": "bool_as_number"})
        if isinstance(value, str):
            value = _typed(slot.here.node, value)
        elif is_list(value) and isinstance(slot.here.node, Scalar):
            node = slot.here.node
            value = [_typed(node, v) if isinstance(v, str) else v for v in value]
        value = written_form(slot.named, value)
        if isinstance(value, str) and is_name(slot.named, value):
            return self.resolved(slot, value)
        return id_text(slot.named, value)

    @staticmethod
    def mask(slot: _Slot, *, pinned: bool) -> _Outcome:
        if _absent_or_null(slot.old):
            raise DocumentError(slot.here.path, "masked_secret")
        return slot.old if pinned else _KEEP

    def resolved(self, slot: _Slot, text: str) -> Json:
        try:
            types = (wanted,) if (wanted := row_type(slot.named)) else ()
            at = (
                self.segments[-1] if self.segments else None,
                _holder(*self.holders[-1]) if self.holders else {},
            )
            names = item_lookup(slot.named, self.items, self.ctx.names, at)
            return resolve_text(slot.named, text, names, types)
        except (NameNotFound, NamesNotLoaded) as error:
            raise _names_refused(slot.here.path, error, text) from None

    def replaced_value(self, slot: _Slot) -> Value:
        """The value the stored row a replace reads as new holds at *slot*."""
        steps = slot.here.path.steps
        base = self.rebuilds.get(type(slot.here.path)(steps[:-1])) if steps else None
        return slot.named.held_value(base) if is_dict(base) else ABSENT

    def owned(self, slot: _Slot, value: Json) -> _Outcome:
        old = slot.old
        replaced = isinstance(old, Absent)
        if replaced:
            old = self.replaced_value(slot)
        if not isinstance(old, Absent) and same_json(
            canon(slot.here, value, self.scope), canon(slot.here, old, self.scope)
        ):
            return copy_json(old) if replaced else _KEEP
        shown: Json = None if isinstance(old, Absent) else old
        if is_secret(slot.named) and shown is not None:
            shown = MASK
        if is_dead(slot.here):
            raise DocumentError(
                slot.here.path, "dead_field", {"stored": shown, "why": DEAD_FIELD}
            )
        raise DocumentError(slot.here.path, "server_owned", {"stored": shown})

    def null(self, slot: _Slot, stmt: Null, *, pinned: bool) -> _Outcome:
        named = slot.named
        reset = layers.removal_reset(named, slot.here.path)
        if not isinstance(reset, Absent):
            return reset
        match stmt.reading:
            case "inherit" if not pinned:
                if layers.inherit_changes(named, slot.old):
                    return layers.inherit(named, slot.old, slot.profile)
                return _KEEP
            case "null":
                return None
            case "remove":
                return ABSENT
            case _:
                raise DocumentError(slot.here.path, "null_refused")

    def base(self, slot: _Slot) -> Value:
        return layers.localize_base(slot.here, slot.old, slot.profile, self.scope)

    def returned(self, slot: _Slot, stmt: Statement, *, pinned: bool) -> _Outcome:
        """Return the section to its profile, then read the body."""
        back = (
            layers.inherit(slot.named, slot.old, slot.profile)
            if layers.is_local(slot.named, slot.old)
            else slot.old
        )
        body = cast("Statement", exactly(stmt, exact=False))
        if (
            not pinned
            and isinstance(body, Fields)
            and len(body.stated) == 1
            and _returns_kept(slot.named, body)
        ):
            return back
        there = replace(slot, old=back)
        declaration = section_flag(slot.named)
        returning = (
            back is not slot.old and declaration is not None and bool(declaration.keep)
        )
        outcome = self.inherited(
            there,
            body,
            pinned=pinned,
            returning=returning,
            was_local=back is not slot.old,
        )
        if isinstance(outcome, _Keep) and back is not slot.old:
            return back
        if (
            not pinned
            and back is not slot.old
            and not isinstance(outcome, _Keep | Absent)
            and layers.holds_as(slot.here, slot.old, outcome, self.scope)
        ):
            return _KEEP
        return outcome

    def inherited(
        self,
        slot: _Slot,
        stmt: Statement,
        *,
        pinned: bool,
        returning: bool = False,
        was_local: bool = False,
    ) -> _Outcome:
        local = layers.is_local(slot.named, slot.old)
        if (
            _blank(stmt)
            and not pinned
            and not local
            and not _takes_over(slot.named, stmt)
        ):
            return _KEEP
        key = layers.flag_key(slot.named)
        states_false = key is not None and _states_false(slot.named, stmt, key)
        if not pinned and not local and states_false and self.restates(slot, stmt):
            return _KEEP
        base = self.base(slot) if _is_mapping(stmt) else ABSENT
        new = self.plain(slot.here, stmt, base, slot.profile)
        if not pinned and not _takes_over(slot.named, stmt):
            if (
                key is None or states_false or layers.is_local(slot.named, slot.old)
            ) and self.runs_as(slot, new):
                if key is not None and not local and not returning and is_dict(new):
                    return {**new, key: False}
                return _KEEP
            if not local and is_dict(new):
                kept = layers.kept_into(slot.here, slot.old, new, by=slot.profile)
                chosen = place_variant(slot.here, new)
                if (
                    not isinstance(kept, Absent)
                    and chosen is not None
                    and isinstance(chosen.node, Object)
                    and not changed(chosen.node, base, new, self.scope, place=chosen)
                ):
                    if returning and not self.runs_as(replace(slot, old=kept), new):
                        raise DocumentError(
                            slot.here.path,
                            "flag_contradicts",
                            {
                                "why": (
                                    "the edge would drop this edit while returning to "
                                    "the profile because the item belongs only to the "
                                    "profile. Return the section first, then read the "
                                    "inherited configuration and edit the item"
                                )
                            },
                        )
                    return kept
        if key is not None and states_false:
            raise DocumentError(
                slot.here.path.child(FieldStep(key)),
                "flag_contradicts",
                {"why": FLAG_CONTRADICTS},
            )
        out = layers.make_local(slot.named, new)
        self.defaulted(slot, out, _stated_paths(stmt), was_local=local or was_local)
        return out

    def defaulted(
        self, slot: _Slot, copy: Json, stated: frozenset[str], *, was_local: bool
    ) -> None:
        """Warn of each field a take-over moves from the profile to the Default."""
        if (
            was_local
            or self.scope.layer != "edge"
            or isinstance(self.ctx.profile, Absent)
            or not layers.copies_default(slot.named)
        ):
            return
        names = layers.defaulted_fields(
            slot.here, slot.profile, copy, stated, self.scope
        )
        if names:
            self.notes.append(
                Note(
                    slot.here.path,
                    "default_replaces_profile",
                    names,
                    DEFAULT_REPLACES_PROFILE,
                )
            )

    def taken_or_inherited(
        self, slot: _Slot, stmt: Statement, *, pinned: bool, whole: bool
    ) -> _Outcome:
        """An edit of an inheriting section; a partial take-over needs the profile."""
        outcome = self.inherited(slot, stmt, pinned=pinned)
        if (
            not whole
            and isinstance(self.ctx.profile, Absent)
            and not layers.copies_default(slot.named)
            and _is_mapping(stmt)
            and not isinstance(outcome, _Keep | Absent)
            and layers.is_local(slot.named, outcome)
            and not layers.is_local(slot.named, slot.old)
        ):
            raise DocumentError(
                slot.here.path, "profile_needed", {"why": PROFILE_NEEDED_TO_OVERRIDE}
            )
        return outcome

    def restates(self, slot: _Slot, stmt: Statement) -> bool:
        """Whether *stmt* read over the edge's inheriting copy leaves it as stored."""
        if not is_dict(slot.old):
            return False
        notes, pins, exact = len(self.notes), len(self.pins), set(self.exact_lists)
        try:
            held = self.plain(slot.here, stmt, slot.old, slot.profile)
        except DocumentError:
            return False
        finally:
            del self.notes[notes:]
            del self.pins[pins:]
            self.exact_lists = exact
        return layers.holds_as(slot.here, slot.old, held, self.scope)

    def runs_as(self, slot: _Slot, new: Json) -> bool:
        if new == [] and omits_empty(slot.named):
            runs = layers.runs_with(slot.named, slot.old, slot.profile, self.scope)
            if isinstance(runs, Absent):
                return True
        return layers.runs_as(slot.here, slot.old, slot.profile, new, self.scope)

    def plain(self, here: Place, stmt: Statement, old: Value, profile: Value) -> Json:
        if _is_mapping(stmt):
            chosen, rebuilt = _choose(here, stmt, old)
            if chosen is not None and isinstance(chosen.node, Object):
                fields = _reading_of(stmt, chosen.node)
                if rebuilt and is_dict(old):
                    return self.rebuilt(here, chosen, fields, old, profile)
                return self.object(chosen, fields, old, profile)
        if any(isinstance(v, List | Map) for v in node_variants(here.node)):
            return self.collection(here, stmt, old, profile)
        return copy_json(unparse(stmt))

    def collection(
        self, here: Place, stmt: Statement, old: Value, profile: Value
    ) -> Json:
        if isinstance(stmt, Choice):
            stmt = _collected(here, stmt, old)
        if not isinstance(stmt, Exact | Items | Entries):
            return copy_json(unparse(stmt))
        at = Place(here.path, stmt.node, here.field)
        match stmt:
            case Exact():
                return self.list_value(at, stmt, old, profile, kinds=here)
            case Items():
                held = old if is_list(old) else []
                return _Items(self, at, held, profile).read(stmt, old)
            case Entries():
                return self.map_value(at, stmt, old, profile)

    def note(self, where: Path, rule: ReadingNote, names: tuple[str, ...] = ()) -> None:
        self.notes.append(Note(where, rule, names))

    def scalar(self, here: Place, value: Json, named: Field | None) -> Json:
        if isinstance(value, bool) and not _takes_bool(here.node):
            raise DocumentError(here.path, "invalid", {"type": "bool_as_number"})
        if isinstance(value, str):
            value = _typed(here.node, value)
        if named is None or not isinstance(value, str):
            return copy_json(value)
        item = replace(named, node=here.node)
        if not is_name(item, value):
            return value
        return self.resolved(_Slot(here, item, ABSENT, ABSENT), value)

    def item(
        self,
        here: Place,
        body: Statement,
        old: Json,
        profile: Value,
        *,
        within: Place | None = None,
    ) -> Json:
        if not node_objects(here.node):
            if not _blank(body):
                raise DocumentError(here.path, "directive")
            return old
        chosen = place_variant(here, old)
        if (
            chosen is None
            or not self.inheriting_item(here, old)
            or not self.takes_item_over(chosen, body, old, profile, within)
        ):
            return self.plain(here, body, old, profile)
        base = take_over_base(
            chosen,
            old,
            self.scope,
            given=_stated_json(body),
            stated=_stated_paths(body),
        )
        return self.taking_over(
            here,
            (old, profile),
            lambda: self.taken_item(here, body, base, profile, old=old),
        )

    def taking_over(
        self, here: Place, copies: tuple[Value, ...], read: Callable[[], Json]
    ) -> Json:
        """*read*, with the copies of the item a take-over at *here* resets."""
        before = dict(self.reset_copies)
        self.reset_copies[here.path] = copies
        try:
            return read()
        finally:
            self.reset_copies = before

    def reset_entries(self, path: Path) -> list[list[Json]]:
        """The lists at *path* in the copies of the item a take-over above resets."""
        for at, copies in self.reset_copies.items():
            size = len(at.steps)
            rest = path.steps[size:]
            if path.steps[:size] != at.steps or not rest:
                continue
            if not all(isinstance(step, FieldStep) for step in rest):
                continue
            found: list[list[Json]] = []
            for held in copies:
                value = held
                for step in cast("tuple[FieldStep, ...]", rest):
                    value = value.get(step.wire, ABSENT) if is_dict(value) else ABSENT
                if is_list(value):
                    found.append(value)
            return found
        return []

    def takes_item_over(
        self,
        chosen: Place,
        body: Statement,
        old: Json,
        profile: Value,
        within: Place | None,
    ) -> bool:
        """Whether *body* states a field the profile decides on the inheriting *old*."""
        obj = cast("Object", chosen.node)
        given = _stated_json(body)
        flags = {f.wire for f in layers.flag_fields(obj)}
        held = [given.get(wire) for wire in flags] if is_dict(given) else []
        if any(isinstance(value, bool) for value in held):
            return any(value is True for value in held)
        by = layers.with_switches(
            obj,
            profile if is_dict(profile) else old,
            given if is_dict(given) else {},
            _stated_paths(body),
        )
        depth = len(chosen.path.steps)
        identity = (
            frozenset()
            if within is None
            else export.identity_paths(within, chosen, old)
        )
        exempt = (
            flags
            | item_own_wires(chosen, self.scope, by)
            | {
                f.wire
                for f in obj.fields
                if f.required and isinstance(default_of(f, self.scope), Absent)
            }
            | {
                ".".join(cast("FieldStep", s).wire for s in p.steps[depth:])
                for p in identity
            }
        )
        return any(
            path.split(".")[0] not in exempt
            and path not in exempt
            and layers.profile_decides(obj, path, by)
            for path in _stated_leaves(body)
        )

    def inheriting_item(self, here: Place, item: Value) -> bool:
        """Whether *item* is an edge list item that runs its profile counterpart."""
        chosen = place_variant(here, item) if is_dict(item) else None
        obj = None if chosen is None else chosen.node
        if (
            self.scope.layer != "edge"
            or here.field is not None
            or not isinstance(obj, Object)
            or not is_dict(item)
        ):
            return False
        return layers.item_flags_off(obj, item)

    def taken_item(
        self,
        here: Place,
        body: Statement,
        base: Json,
        profile: Value,
        *,
        old: Value = ABSENT,
    ) -> Json:
        """An edge item taken over: *body* read over its copy *base*."""
        value = self.plain(here, body, base, profile)
        self.defaulted_item(here, body, value, profile, old)
        return value

    def defaulted_item(
        self, here: Place, body: Statement, value: Json, profile: Value, old: Value
    ) -> None:
        chosen = place_variant(here, value) if is_dict(value) else None
        if self.scope.layer != "edge" or chosen is None:
            return
        stated = _stated_ends(body)
        moved: tuple[str, ...] = ()
        if is_dict(profile):
            own = stated | item_own_wires(chosen, self.scope, value)
            moved = layers.defaulted_fields(chosen, profile, value, own, self.scope)
        by = profile if is_dict(profile) else old
        obj = cast("Object", chosen.node)
        dropped = layers.dropped_kept(obj, old, value, by, stated)
        groups: list[str] = []
        if moved:
            groups.append(ITEM_MOVES_FIELDS.format(fields=", ".join(moved)))
        unfit = layers.stated_unfit(obj, value, stated)
        if dropped:
            groups.append(_switch_text(ITEM_DROPS_EDGE_VALUES, dropped, value))
        if unfit:
            groups.append(_switch_text(ITEM_STATED_UNFIT, unfit, value))
        if groups:
            why = ITEM_STARTS_FROM_DEFAULT.format(groups=", and ".join(groups))
            names = (*moved, *(path for _, path in (*dropped, *unfit)))
            self.notes.append(Note(here.path, "default_replaces_profile", names, why))

    def built(
        self,
        here: Place,
        given: Statement,
        profile: Value,
        text: str,
        *,
        whole: bool = True,
    ) -> Json:
        if not _is_mapping(given):
            return self.scalar(here, unparse(given), None)
        if self.takes_profile_item(here, profile):
            base = taken_over_row(here, cast("Json", profile), self.scope)
            return self.taking_over(
                here, (profile,), lambda: self.taken_item(here, given, base, profile)
            )
        self.building += whole
        try:
            value = self.plain(here, given, ABSENT, profile)
        finally:
            self.building -= whole
        chosen = place_variant(here, value)
        if chosen is None or not isinstance(chosen.node, Object) or not is_dict(value):
            return value
        places = places_at(here, given, ABSENT, self.scope)
        value = templated(chosen, self.scope, value, _Reached(places, self.owns_place))
        defaulted = (
            layers.with_defaults(chosen.node, value, self.scope, sections=True) or value
        )
        filled = self.filled(here, chosen.node, defaulted, text)
        id_field = new_item_id_field(chosen.node)
        if id_field is not None and id_field.held_key(filled) is None:
            base = self.rebuilds.get(here.path, ABSENT)
            held = id_field.held_value(base) if is_dict(base) else ABSENT
            filled[id_field.wire] = (
                self.ctx.new_id(here.path) if isinstance(held, Absent) else held
            )
        if self.completes(here.path):
            filled = self.with_baselines(chosen, chosen.node, filled)
        stored = self.rebuilds.get(here.path, ABSENT)
        if self.scope.layer == "edge":
            filled = layers.derived_nested(chosen.node, filled, stored)
        else:
            filled = cast("dict[str, Json]", layers.without_markers(chosen, filled))
            filled |= _own_markers(chosen.node, stored)
        return sections_with_baseline_markers(chosen, filled, self.scope, stored)

    def takes_profile_item(self, here: Place, profile: Value) -> bool:
        """Whether a new edge item names a profile item it takes over."""
        chosen = place_variant(here, profile) if is_dict(profile) else None
        if (
            self.scope.layer != "edge"
            or chosen is None
            or not isinstance(chosen.node, Object)
            or here.path in self.rebuilds
        ):
            return False
        return bool(layers.flag_fields(chosen.node))

    def with_baselines(
        self, place: Place, obj: Object, value: dict[str, Json]
    ) -> dict[str, Json]:
        """A new item of a complete document, its left-out fields at their baseline."""
        result = dict(value)
        flags = {
            *export.derived_flags(place, obj, self.scope),
            *(f.wire for f in layers.flag_fields(obj)),
        }
        for named in obj.fields:
            there = field_place(place, named)
            key = named.held_key(result)
            if (
                named.wire in flags
                or there.path in self.as_stored
                or there.path in self.dropped
                or layers.refused_at(there, self.scope) is not None
            ):
                continue
            if key is not None:
                chosen = _object_place(there, result[key])
                if chosen is not None:
                    below = cast("dict[str, Json]", result[key])
                    node = cast("Object", chosen.node)
                    result[key] = self.with_baselines(chosen, node, below)
                continue
            found = baseline(obj, named, ABSENT, self.scope)
            if found.kind == "value":
                result[named.wire] = copy_json(found.value)
            elif found.kind == "none" and isinstance(named.node, Object):
                result[named.wire] = self.with_baselines(there, named.node, {})
            elif found.kind == "none":
                raise self.unstated_refusal(named, there)
        return result

    def rebuilding_below(self, place: Place, obj: Object) -> None:
        base = self.rebuilds.get(place.path)
        if not is_dict(base):
            return
        for named in obj.fields:
            held = named.held_value(base)
            if is_dict(held) or is_list(held):
                self.rebuilds[place.path.child(FieldStep(named.wire))] = held

    def rebuilt_items(
        self, here: Place, old: Value, given: list[Json]
    ) -> dict[int, Json]:
        """The stored item each given item of a rebuilt list replaces, by index."""
        base = self.rebuilds.get(here.path)
        if is_list(old) or not is_list(base):
            return {}
        matching = pair_document(here, base, given, self.scope)
        return {j: base[i] for i, j in matching.pairs}

    def rebuilt_from(self, at: Place, base: Json, build: Callable[[], Json]) -> Json:
        """*build*, with flags judged against *base*, the value it replaces."""
        before = dict(self.rebuilds)
        self.rebuilds[at.path] = base
        try:
            return build()
        finally:
            self.rebuilds = before

    def replaced(
        self, here: Place, at: Place, body: Statement, item: Json, profile: Value
    ) -> Json:
        """Read an item as new from its template and body, keeping its stored IDs."""
        key = key_of(here, item, self.scope)
        chains = key_fields(here)
        owned: list[tuple[Field, ...]] = []
        if key is not None and chains is not None:
            parts = list(key_parts(key))
            for index, chain in enumerate(chains):
                if self.owned_chain(at, item, chain):
                    owned.append(chain)
                    parts[index] = None
            body = keyed(here, body, tuple(parts), self.scope, at.path, keep=True)
        text = step_text(at.path.steps[-1])
        value = self.rebuilt_from(
            at,
            item,
            functools.partial(self.built, at, body, profile, text, whole=False),
        )
        kept = self.left_out_attributes(at, body, item)
        for chain in (*owned, *alt_fields(here, item), *kept):
            value = _restored(value, item, chain)
        return value

    def left_out_attributes(
        self, at: Place, body: Statement | Absent, item: Json
    ) -> list[tuple[Field, ...]]:
        """The named attributes without a default value that *body* leaves out."""
        place = place_variant(at, item)
        if place is None or not isinstance(place.node, Object) or not is_dict(item):
            return []
        stated = (
            {s.field.wire: s.value for s in body.stated if isinstance(s, Stated)}
            if isinstance(body, Fields)
            else None
        )
        if stated is None and not isinstance(body, Absent):
            return []
        found: list[tuple[Field, ...]] = []
        for named in place.node.fields:
            held = named.held_value(item)
            if isinstance(held, Absent):
                continue
            given: Statement | Absent = (
                ABSENT if stated is None else stated.get(named.wire, ABSENT)
            )
            if is_dict(held):
                below = self.left_out_attributes(field_place(place, named), given, held)
                found.extend((named, *chain) for chain in below)
            elif isinstance(given, Absent) and is_named_attribute(named):
                default = baseline(place.node, named, ABSENT, self.scope)
                if default.kind == "value" and default.value is None:
                    found.append((named,))
        return found

    def owned_chain(self, at: Place, item: Json, chain: tuple[Field, ...]) -> bool:
        place: Place | None = place_variant(at, item)
        for named in chain:
            if place is None or not isinstance(place.node, Object):
                return False
            place = field_place(place, named)
        return place is not None and is_owned(place, self.scope)

    def filled(
        self, here: Place, obj: Object, value: dict[str, Json], text: str
    ) -> dict[str, Json]:
        try:
            return fill_named(obj, value, self.ctx.names)
        except (NameNotFound, NamesNotLoaded) as error:
            shown = error.text if isinstance(error, NameNotFound) else text
            raise _names_refused(here.path, error, shown) from None

    def close(
        self, here: Place, where: Path, value: Json, view: Callable[[], CloseNames]
    ) -> None:
        key = key_of(here, value, self.scope)
        if key is None:
            return
        names = view().near(key_shown(key))
        if names:
            self.note(where, "close_name", names)

    def shown_names(self, here: Place, stored: list[Json]) -> CloseNames:
        return CloseNames(
            key_shown(key)
            for item in stored
            if (key := key_of(here, item, self.scope)) is not None
        )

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
        self, here: Place, exact: Exact, old: Value, profile: Value, *, kinds: Place
    ) -> Json:
        node = exact.node
        given = [unparse(item) for item in exact.items]
        if isinstance(node.identity, Whole) or not node_objects(node.item):
            return [
                self.scalar(item_place(here, AtStep(index)), item, here.field)
                for index, item in enumerate(given)
            ]
        stored = old if is_list(old) else []
        kind = place_variant(kinds, stored) if stored else None
        if kind is not None and fits_better(node, kind.node, given):
            stored = []
        matching = pair_document(here, stored, given, self.scope)
        paired = {j: i for i, j in matching.pairs}
        self.refuse_repeats(here, given, paired)
        rebuilt = self.rebuilt_items(here, old, given)
        result: list[Json] = []
        keys = ListKeys(here, given, self.scope)
        stored_keys = functools.cache(lambda: ListKeys(here, stored, self.scope))
        view = functools.cache(lambda: self.shown_names(here, stored))
        for index, item in enumerate(exact.items):
            was = paired.get(index)
            step = (
                keys.step(given, index)
                if was is None
                else stored_keys().step(stored, was)
            )
            at = item_place(here, step)
            edge_item = given[index] if was is None else stored[was]
            prof = layers.profile_counterpart(
                here, profile, step, edge_item, self.scope
            )
            if isinstance(item, Refused):
                raise DocumentError(at.path, item.rule)
            if isinstance(node.identity, Positional) and not self.completes(here.path):
                held = ABSENT if was is None else stored[was]
                self.refuse_incomplete(at, given[index], held)
            if was is None:
                self.refuse_named(here, at.path, stored, given[index], paired)
                # With other stored data this merges, so its lists take operations.
                build = functools.partial(
                    self.built, at, item, prof, step_text(step), whole=False
                )
                was_base = rebuilt.get(index)
                result.append(
                    build()
                    if was_base is None
                    else self.rebuilt_from(at, was_base, build)
                )
                refuse_generated(at, result[-1])
                self.refuse_unrecorded(here, at.path, result[-1])
                self.close(here, at.path, result[-1], view)
                if _unkeyed(node, here, result[-1], self.scope):
                    self.note(at.path, "not_idempotent")
            elif here.path in self.exact_lists:
                replaced = self.replaced(here, at, item, stored[was], prof)
                result.append(_with_held_unknown(at, stored[was], replaced))
                self.refuse_fixed(here, at, stored[was], result[-1])
            else:
                result.append(self.item(at, item, stored[was], prof, within=here))
                self.refuse_fixed(here, at, stored[was], result[-1])
        result.extend(self.left_out_items(here, stored, set(paired.values())))
        return list_result(old, stored, result)

    def refuse_named(
        self,
        here: Place,
        where: Path,
        stored: list[Json],
        item: Json,
        paired: Mapping[int, int],
    ) -> None:
        exact, renamed = named_by(here, stored, item, self.scope)
        taken = set(paired.values())
        found = exact or tuple(i for i in renamed if i not in taken)
        if len(found) > 1:
            raise DocumentError(where, "several_items", {"positions": list(found)})
        if found and (not exact or found[0] in taken):
            raise DocumentError(where, "duplicate")

    def left_out_items(
        self, here: Place, stored: list[Json], paired: set[int]
    ) -> list[Json]:
        left = [i for i in range(len(stored)) if i not in paired]
        return [stored[i] for i in sorted(self.kept_left(here, stored, left))]

    def kept_left(self, here: Place, stored: list[Json], left: list[int]) -> set[int]:
        """The stored items left out of a whole list that stay: the VCO's own."""
        named = here.field
        if named is None:
            return set()
        if named.annotation(BelongsTo) is not None:
            self.left[here.path] = [stored[i] for i in left]
        made = named.annotation(Generated)
        if made is None:
            return set()
        at = item_place(here, AtStep(0))
        return {
            i for i in left if _generated(made, read_attr(at, stored[i], made.field))
        }

    def belonging(
        self, place: Place, obj: Object, stored: Value, result: dict[str, Json]
    ) -> dict[str, Json]:
        """Keep or remove ``BelongsTo`` items with the sibling item they belong to."""
        for named in _belonging_fields(obj):
            declared = cast("BelongsTo", named.annotation(BelongsTo))
            left = self.left.pop(place.path.child(FieldStep(named.wire)), [])
            own = result.get(named.wire)
            if not is_list(own):
                continue
            sibling = obj.field(declared.list)
            at = field_place(place, sibling)
            before = stored.get(sibling.wire) if is_dict(stored) else None
            now = _values_at(at, result.get(sibling.wire), declared.by)
            removed = _values_at(at, before, declared.by) - now
            here = field_place(place, named)
            kept = [
                item
                for item in own
                if _value_at(here, item, declared.by) not in removed
            ]
            kept.extend(
                copy_json(item)
                for item in left
                if _value_at(here, item, declared.by) in now
            )
            if len(kept) != len(own) or left:
                result = {**result, named.wire: kept}
        return result

    def members(
        self,
        place: Place,
        obj: Object,
        held: tuple[Value, Value],
        stated: _Given,
        result: dict[str, Json],
    ) -> dict[str, Json]:
        """*result* with each membership's two sides written together."""
        if not memberships(obj):
            return result
        body = held[0] if is_dict(held[0]) else {}
        said: set[Path] = set()
        for named, statement in stated.values():
            child = field_place(place, named)
            if isinstance(statement, Exact):
                said.add(child.path)
            else:
                said.update(
                    places_at(child, statement, named.held_value(body), self.scope)
                )

        def says(path: Path) -> bool:
            return any(within(path, at) or within(at, path) for at in said)

        known = not isinstance(self.ctx.profile, Absent)
        return membership.written_together(
            place, obj, held, result, says, self.scope, known=known, notes=self.notes
        )

    def refuse_incomplete(self, at: Place, given: Json, stored: Value) -> None:
        """Refuse an item stated whole dropping a required field its stored one held."""
        held = set(missing_required(at, stored, self.scope))
        for wire in missing_required(at, given, self.scope):
            if wire not in held:
                raise DocumentError(at.path, "item_incomplete", {"field": wire})

    def refuse_unrecorded(self, here: Place, where: Path, value: Json) -> None:
        """Refuse a new record selection whose name and ID are not one loaded record."""
        if not selects_record(here):
            return
        match selector_fields(here):
            case ((*_, name_field) as by_name, (*_, id_field) as by_id):
                pass
            case _:
                return
        names, found, given = self.ctx.names, names_of(name_field), names_of(id_field)
        if found is None or given is None or given.attribute is None:
            return
        if names is None or not is_loaded(names, found.identity):
            return
        name, wanted = _along(value, by_name), _along(value, by_id)
        record = None
        if isinstance(name, str):
            record = record_of(names, found.identity, name)
        if record is None or getattr(record, given.attribute) != wanted:
            kind = fixed_record(name_field) or "record"
            raise DocumentError(where, "record", {"record": kind, kind: name})

    def refuse_fixed(self, here: Place, at: Place, stored: Json, value: Json) -> None:
        record = fixed_change(at, stored, value, self.scope)
        if record is None:
            return
        was = key_of(here, stored, self.scope)
        shown: Json = None if was is None else key_shown(was)
        raise DocumentError(at.path, "record", {"record": record, record: shown})

    def map_value(
        self, here: Place, entries: Entries, old: Value, profile: Value
    ) -> Json:
        stored = old if is_dict(old) else {}
        result = dict(stored)
        entry_names = functools.cache(lambda: CloseNames(stored))
        named = {entry.key for entry in entries.entries}
        held = ((key, entry_place(here, key)) for key in stored if key not in named)
        complete = self.completes(here.path)
        owned = [
            EntryStatement(at.path, key, "delete", None)
            if complete or self.place_owned(at.path)
            else EntryStatement(at.path, key, "merge", parse_value(at, {}, self.scope))
            for key, at in held
            if complete or self.leads_to_owned(at.path)
        ]
        for entry in (*entries.entries, *owned):
            key = cast("str", entry.key)
            at = entry_place(here, key)
            if isinstance(entry, Refused):
                raise DocumentError(at.path, entry.rule)
            _refuse_selector_entry(at.path, key, entry.op, stored)
            prof = layers.profile_counterpart(
                here, profile, EntryStep(key), None, self.scope
            )
            if entry.op == "delete":
                if result.pop(key, ABSENT) is ABSENT:
                    self.note(at.path, "nothing_to_delete", entry_names().near(key))
            elif key in stored:
                if entry.op == "add":
                    raise DocumentError(at.path, "exists")
                if entry.op == "replace":
                    body = _body(entry)
                    result[key] = self.rebuilt_from(
                        at,
                        stored[key],
                        functools.partial(self.built, at, body, prof, key, whole=False),
                    )
                else:
                    result[key] = self.item(at, _body(entry), stored[key], prof)
            else:
                whole = entry.op == "add"
                result[key] = self.built(at, _body(entry), prof, key, whole=whole)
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
        trial = Reader(
            self.ctx,
            owns=self.owns,
            complete=self.complete,
            complete_at=self.complete_at,
            cleared_at=self.cleared_at,
            templates=self.templates,
            building=self.building,
            index=self.index,
        )
        there = field_place(was, then)
        try:
            read = trial.plain(
                there, parse_value(there, item, self.scope), held, ABSENT
            )
        except DocumentError:
            return False
        return same_json(read, held)

    def rebuilt(
        self,
        here: Place,
        chosen: Place,
        fields: Fields,
        old: dict[str, Json],
        profile: Value,
    ) -> Json:
        obj = chosen.node
        was = place_variant(here, old)
        if not isinstance(obj, Object):
            return self.object(chosen, fields, ABSENT, profile)
        if was is not None:
            kept = tuple(
                entry
                for entry in fields.stated
                if not (
                    isinstance(entry, Refused)
                    and entry.key is not None
                    and self.goes_with_old_kind(was, obj, entry.key, entry.source, old)
                )
            )
            fields = replace(fields, stated=kept)
        body = self.object(chosen, fields, ABSENT, profile)
        if not is_dict(body) or fields.exact:
            return body
        before = was.node if was is not None and isinstance(was.node, Object) else obj
        stated = {e.field.wire for e in fields.stated if isinstance(e, Stated)}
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
        return result

    def group(
        self, within: _Within, group: Group, stated: _Given
    ) -> dict[str, _Outcome]:
        members = [within.obj.field(attr) for attr in group.members]
        given = {m.wire: stated[m.wire][1] for m in members if m.wire in stated}
        if not given:
            return {}
        if any(isinstance(value, Null) for value in given.values()):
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
        given: dict[str, Statement],
    ) -> dict[str, _Outcome]:
        valued = [wire for wire, value in given.items() if not isinstance(value, Null)]
        if valued:
            here = within.place.path.child(FieldStep(valued[0]))
            raise DocumentError(here, "layer", {"group": group.name})
        outcomes: dict[str, _Outcome] = {}
        for member in members:
            slot = self.slot(within, member)
            local = layers.is_local(member, slot.old)
            outcomes[member.wire] = (
                layers.inherit(member, slot.old, slot.profile) if local else _KEEP
            )
        return outcomes

    def stated_member(
        self, slot: _Slot, stmt: Statement, *, whole: bool
    ) -> tuple[_Outcome, bool]:
        pinned, stmt = _without_pin(slot.here.path, stmt)
        if pinned:
            self.pins.append(slot.here.path)
        pins = len(self.pins)
        out = self.pin_value(slot, stmt, pinned=pinned, whole=whole, local=True)
        equal = (
            not pinned
            and len(self.pins) == pins
            and (
                isinstance(out, _Keep)
                or (not isinstance(out, Absent) and self.runs_as(slot, out))
            )
        )
        return out, equal

    def localize_group(
        self,
        within: _Within,
        group: Group,
        members: list[Field],
        given: dict[str, Statement],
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
        taken = any(
            layers.copies_default(slot.named)
            and _is_mapping(_without_pin(slot.here.path, given[slot.named.wire])[1])
            for slot in slots
            if slot.named.wire in given
        )
        if not local and not taken and all(equal for _, equal in read.values()):
            return dict.fromkeys(given, _KEEP)
        if not local:
            held = next(s for s in slots if s.named is anchor)
            _ = layers.group_source(
                held.here, held.old, held.profile, self.scope, group
            )
        outcomes: dict[str, _Outcome] = {}
        for slot in slots:
            out = read.get(slot.named.wire, (_KEEP, True))[0]
            copied: Json | None = None
            if slot.named.wire not in given and whole:
                out = copied = self.copied(replace(slot, old=ABSENT), group)
            elif isinstance(out, _Keep) and not layers.is_local(slot.named, slot.old):
                out = copied = self.copied(slot, group)
            if self.same(within.place, slot, out):
                out = _KEEP
            elif copied is not None:
                was_local = layers.is_local(slot.named, slot.old)
                self.defaulted(slot, copied, frozenset(), was_local=was_local)
            outcomes[slot.named.wire] = out
        return outcomes

    def copied(self, slot: _Slot, group: Group) -> Json:
        return layers.group_copy(slot.here, slot.old, slot.profile, self.scope, group)


@dataclass(slots=True)
class _Items:
    reader: Reader
    here: Place
    stored: list[Json]
    profile: Value
    values: dict[int, Json] = field(default_factory=dict[int, Json])
    entries: list[Entry] = field(default_factory=list[Entry])
    named: dict[int, Path] = field(default_factory=dict[int, Path])
    by: dict[int, str] = field(default_factory=dict[int, str])
    keys: dict[str, Path] = field(default_factory=dict[str, Path])
    added: list[int] = field(default_factory=list[int])
    left: set[int] = field(default_factory=set[int])
    taken: set[int] = field(default_factory=set[int])
    built: ListKeys | None = None
    shown: CloseNames | None = None
    fresh_values: list[Json] = field(default_factory=list[Json])
    fresh_keys: ListKeys | None = None
    replaced_keys: ListKeys | None = None
    claimed: list[tuple[Path, dict[str, Json], tuple[int, ...]]] = field(
        default_factory=list[tuple[Path, dict[str, Json], tuple[int, ...]]]
    )

    @property
    def scope(self) -> Scope:
        return self.reader.scope

    @property
    def index(self) -> ListKeys:
        if self.built is None:
            self.built = ListKeys(self.here, self.stored, self.scope)
        return self.built

    def read(self, items: Items, old: Value) -> Json:
        for statement in items.entries:
            self.entry(statement)
        self.entries = [
            replace(e, to=self.to(e.where, e.statement.position, e.slot))
            for e in self.entries
        ]
        self.reach_owned()
        self.check()
        if old is None and items.entries and not self.entries and not self.whole:
            return old
        return self.result(old)

    @property
    def whole(self) -> bool:
        return self.reader.owns_place(self.here.path)

    @property
    def exact(self) -> bool:
        path = self.here.path
        return (
            self.reader.completes(path) and path not in self.reader.operation_lists
        ) or path in self.reader.exact_lists

    def reach_owned(self) -> None:
        if not self.reader.owns or self.whole:
            return
        for index in range(len(self.stored)):
            if index in self.named:
                continue
            step = self.index.step(self.stored, index)
            at = item_place(self.here, step)
            if self.reader.place_owned(at.path):
                self.left.add(index)
            elif self.reader.leads_to_owned(at.path):
                body = parse_value(at, {}, self.scope)
                selector = selector_at(self.here, step_text(step))
                nothing = ItemStatement(at.path, selector, "merge", body, None)
                self.existing(index, nothing, unstable=False)

    def deleted(self) -> set[int]:
        deleted = {e.slot for e in self.entries if e.statement.op == "delete"}
        deleted.update(self.left)
        if self.whole:
            deleted.update(i for i in range(len(self.stored)) if i not in self.named)
        elif self.exact:
            left = [i for i in range(len(self.stored)) if i not in self.named]
            deleted.update(
                set(left) - self.reader.kept_left(self.here, self.stored, left)
            )
        return deleted

    def entry(self, statement: ItemStatement | Refused) -> None:
        if isinstance(statement, Refused):
            step = selector_step(cast("str", statement.key))
            where = self.here.path.child(step)
            raise DocumentError(where, statement.rule, dict(statement.data))
        selector = statement.selector
        where = self.here.path.child(selector_step(selector.text))
        if self.reader.building and statement.op != "add":
            raise DocumentError(where, "directive")
        if statement.new:
            self.fresh(where, statement)
            return
        found = self.paired(where, statement)
        if found.by == "name_and_id":
            named: list[Json] = [i for i in found.positions if i not in found.by_id]
            ids: dict[str, Json] = {"by_name": named, "by_id": [*found.by_id]}
            raise DocumentError(where, "name_is_another_id", ids)
        if len(found.positions) > 1:
            data: dict[str, Json] = {"positions": list(found.positions)}
            raise DocumentError(where, "several_items", data)
        if found.positions:
            by_name = found.by in {"was", "stated_id"}
            kept = by_name or (found.by == "alt" and lasting(self.here))
            unstable = (
                found.by == "position"
                or (found.by == "alt" and not kept)
                or bool(found.by_label)
            )
            if by_name:
                statement = self.renamed(statement)
            self.existing(found.positions[0], statement, unstable=unstable, kept=kept)
        elif self.find(self.added_values(), selector).positions:
            raise DocumentError(where, "duplicate")
        else:
            self.unheld(where, statement)

    def unheld(self, where: Path, statement: ItemStatement) -> None:
        """Read a statement that names no item the list holds."""
        self.refuse_reset(where, statement)
        if not self.take_over(statement) and not self.deletes_a_reset_entry(statement):
            self.missing(where, statement)

    def paired(self, where: Path, statement: ItemStatement) -> Selection:
        found = self.find(self.stored, statement.selector)
        if statement.op == "add" and found.by == "label":
            found = Selection(())
        if not found.positions and (statement.op != "add" or self.reader.applied):
            key = named_ref_key(
                self.here, statement.selector.key, self.reader.ctx.names
            )
            if key is not None:
                found = Selection(self.index.holding(self.stored, key), "key")
        if found.positions or statement.op == "add" or statement.body is None:
            pass
        elif ids := by_lasting_id(
            self.here, self.stored, wire_json(statement.body), self.scope
        ):
            return Selection(ids, "stated_id")
        if not statement.was:
            return found
        former = by_former_name(self.here, self.stored, statement.was, self.scope)
        if found.positions:
            other = next((t for t, i in former if i not in found.positions), None)
            if other is None:
                return found
            data: dict[str, Json] = {"name": statement.selector.text, "was": other}
            self.claimed.append((where, data, found.positions))
            former = [(t, i) for t, i in former if i not in found.positions]
        return Selection(tuple(dict.fromkeys(i for _, i in former)), "was")

    def renamed(self, statement: ItemStatement) -> ItemStatement:
        name, where = statement.selector.text, statement.path
        body = labelled(self.here, _body(statement), name, self.scope, where)
        if body is None:
            key = cast("KeyValue", statement.selector.key)
            body = keyed(self.here, _body(statement), key_parts(key), self.scope, where)
        return replace(statement, body=body)

    def fresh(self, where: Path, statement: ItemStatement) -> None:
        if statement.op != "add":
            raise DocumentError(where, "directive")
        held = self.made(statement)
        if len(held) == 1:
            merged = replace(statement, op="merge")
            self.existing(held[0], merged, unstable=False)
            return
        self.refuse_reset(where, statement)
        self.reader.note(where, "not_idempotent")
        self.add(where, statement, _body(statement), statement.selector.text)

    def made(self, statement: ItemStatement) -> tuple[int, ...]:
        """The stored item an applied add of a new-form item made, by its stated key."""
        if not self.reader.applied or statement.body is None:
            return ()
        key = key_of(self.here, wire_json(statement.body), self.scope)
        if key is None:
            return ()
        return self.index.holding(self.stored, key)

    def existing(
        self,
        index: int,
        statement: ItemStatement,
        *,
        unstable: bool,
        kept: bool = False,
    ) -> None:
        step = self.index.step(self.stored, index)
        where = self.here.path.child(step)
        exact = (
            statement.op in {"add", "merge"}
            and self.here.path in self.reader.exact_lists
        )
        if exact:
            statement = replace(statement, op="replace")
        if statement.op == "add" and self.reader.applied:
            statement = replace(statement, op="merge")
        if statement.op == "add":
            raise DocumentError(where, "exists")
        if index in self.named:
            names: list[Json] = [self.by[index], statement.selector.text]
            raise DocumentError(where, "duplicate", {"names": names})
        self.by[index] = statement.selector.text
        if (
            statement.op == "merge"
            and statement.position is None
            and not self.objects
            and self.reader.applied
        ):
            self.named[index] = where
            return
        if statement.op == "merge" and statement.position is None and not self.objects:
            raise DocumentError(where, "directive")
        if statement.op == "replace" and not self.objects:
            raise DocumentError(where, "directive")
        self.named[index] = where
        if unstable:
            self.reader.note(where, "not_idempotent")
        _refuse_position(where, statement)
        self.entries.append(
            Entry(where, statement, index, new=False, kept=kept, exact=exact)
        )

    def missing(self, where: Path, statement: ItemStatement) -> None:
        selector = statement.selector
        if _names_nothing(self.here, selector):
            raise DocumentError(where, "no_item")
        if statement.op == "delete":
            names = self.close_view().near(selector.text)
            self.reader.note(where, "nothing_to_delete", names)
            return
        self.refuse_unseen_profile(where, statement)
        if selector.key is None or selector.index is not None:
            raise DocumentError(where, "no_item")
        if in_id_form(self.here, selector.text):
            raise DocumentError(where, "no_item")
        body = _body(statement)
        if lasting(self.here):
            key = key_of(self.here, wire_json(body), self.scope)
            if key is not None and key_text(key) != key_text(selector.key):
                raise DocumentError(where, "no_item")
        where = self.here.path.child(ItemStep(selector.key))
        if key_fields(self.here) is not None:
            parts = key_parts(selector.key)
            given = keyed(self.here, body, parts, self.scope, where)
        elif self.objects:
            raise DocumentError(where, "no_item")
        elif not _blank(body):
            raise DocumentError(where, "directive")
        else:
            given = Given(where, cast("KeyScalar", selector.key))
        self.add(where, statement, given, selector.text)

    def refuse_reset(self, where: Path, statement: ItemStatement) -> None:
        """Refuse an entry statement in a list whose take-over drops held entries."""
        found = self.reader.reset_entries(self.here.path)
        named = statement.selector if statement.op == "delete" else None
        if any(
            self.dropped(item)
            and (named is None or not self.find([item], named).positions)
            for items in found
            for item in items
        ):
            data: dict[str, Json] = {
                "entry": statement.selector.text,
                "why": RESET_BY_TAKE_OVER,
            }
            raise DocumentError(where, "reset_by_take_over", data)

    def deletes_a_reset_entry(self, statement: ItemStatement) -> bool:
        """Whether a delete names an entry the take-over already resets away."""
        return statement.op == "delete" and any(
            self.find([item], statement.selector).positions
            for items in self.reader.reset_entries(self.here.path)
            for item in items
        )

    def dropped(self, item: Json) -> bool:
        key = key_of(self.here, item, self.scope)
        return key is None or not self.index.holding(self.stored, key)

    def take_over(self, statement: ItemStatement) -> bool:
        """Take over the profile's item a merge names that the edge does not hold."""
        row = self.profile_row(statement)
        key = None if row is None else key_of(self.here, row, self.scope)
        at = None if key is None else item_place(self.here, ItemStep(key))
        chosen = None if at is None else place_variant(at, row)
        if (
            at is None
            or row is None
            or chosen is None
            or not isinstance(chosen.node, Object)
            or not layers.flag_fields(chosen.node)
        ):
            return False
        self.stored = [*self.stored, taken_over_row(at, row, self.scope)]
        self.taken.add(len(self.stored) - 1)
        self.built = None
        self.shown = None
        self.existing(len(self.stored) - 1, statement, unstable=False)
        return True

    def refuse_unseen_profile(self, where: Path, statement: ItemStatement) -> None:
        """Refuse a merge naming an item only the unseen profile could hold."""
        node = self.here.node
        items = node_objects(node.item) if isinstance(node, List) else []
        if (
            statement.op == "merge"
            and self.scope.layer == "edge"
            and isinstance(self.reader.ctx.profile, Absent)
            and key_fields(self.here) is None
            and any(layers.flag_fields(item) for item in items)
        ):
            why: Json = {"why": PROFILE_NEEDED_TO_OVERRIDE}
            raise DocumentError(where, "profile_needed", why)

    def profile_row(self, statement: ItemStatement) -> Json | None:
        if statement.op != "merge" or self.scope.layer != "edge":
            return None
        theirs = cast("list[Json]", self.profile) if is_list(self.profile) else []
        found = self.find(theirs, statement.selector).positions
        return theirs[found[0]] if len(found) == 1 else None

    @property
    def objects(self) -> bool:
        node = self.here.node
        return isinstance(node, List) and bool(node_objects(node.item))

    def add(
        self, where: Path, statement: ItemStatement, given: Statement, text: str
    ) -> None:
        slot = len(self.stored) + len(self.added)
        step = where.steps[-1]
        at = item_place(self.here, step if isinstance(step, ItemStep) else AtStep(slot))
        shown = unparse(given)
        prof = layers.profile_counterpart(
            self.here, self.profile, AtStep(slot), shown, self.scope
        )
        if node_objects(at.node):
            whole = statement.op == "add"
            build = functools.partial(
                self.reader.built, at, given, prof, text, whole=whole
            )
            base = self.replaced_item(given)
            value = (
                build() if base is None else self.reader.rebuilt_from(at, base, build)
            )
            refuse_generated(at, value)
        elif _is_mapping(given):
            raise DocumentError(where, "directive")
        else:
            value = self.reader.scalar(at, shown, self.here.field)
        self.reader.refuse_unrecorded(self.here, where, value)
        key = _added_key(self.here, value, self.scope)
        if key is not None:
            if key_text(key) in self.keys:
                raise DocumentError(where, "duplicate")
            self.keys[key_text(key)] = where
            self.reader.close(self.here, where, value, self.close_view)
        _refuse_position(where, statement)
        self.values[slot] = value
        self.added.append(slot)
        self.fresh_values.append(value)
        if self.fresh_keys is not None:
            self.fresh_keys.insert(self.fresh_values, len(self.fresh_values) - 1)
        self.entries.append(Entry(where, statement, slot, new=True, key=key))

    def replaced_item(self, given: Statement) -> Json:
        base = self.reader.rebuilds.get(self.here.path)
        if not is_list(base):
            return None
        key = key_of(self.here, wire_json(given), self.scope)
        if key is None:
            return None
        if self.replaced_keys is None:
            self.replaced_keys = ListKeys(self.here, base, self.scope)
        matched = self.replaced_keys.holding(base, key)
        return base[matched[0]] if len(matched) == 1 else None

    def added_values(self) -> list[Json]:
        return self.fresh_values

    def close_view(self) -> CloseNames:
        if self.shown is None:
            self.shown = self.reader.shown_names(self.here, self.stored)
        return self.shown

    def canonical(self, selector: Selector) -> str | None:
        chains = key_fields(self.here)
        if chains is None or len(chains) != 1 or selector.key is None:
            return None
        try:
            return canonical_key(
                chains[0][-1], str(selector.key), self.reader.ctx.names
            )
        except NamesNotLoaded as error:
            raise _names_refused(self.here.path, error, selector.text) from None

    def find(self, items: list[Json], selector: Selector) -> Selection:
        found = self.select(items, selector.text)
        if found.positions:
            return found
        name = self.canonical(selector)
        if name is None:
            return found
        return self.select(items, key_text(name))

    def select(self, items: list[Json], text: str) -> Selection:
        if items is self.stored:
            return self.index.selection(items, text)
        if items is self.fresh_values:
            if self.fresh_keys is None:
                self.fresh_keys = ListKeys(self.here, items, self.scope)
            return self.fresh_keys.selection(items, text)
        return selection(self.here, items, text, self.scope)

    def to(
        self, where: Path, position: Position | Refused | None, slot: int
    ) -> To | None:
        if isinstance(position, Refused):
            raise DocumentError(where, position.rule)
        if position is None or own_order(self.here):
            return None
        if position.anchor is None:
            return To(position.edge)
        if not self.reader.applied:
            return To(position.edge, self.anchor(where, position.anchor, slot))
        try:
            found = self.anchor(where, position.anchor, slot)
        except DocumentError:
            return None
        return None if found in self.deleted() else To(position.edge, found)

    def anchor(self, where: Path, anchor: Selector, slot: int) -> int:
        found = self.find(self.stored, anchor).positions
        if not found:
            added = self.find(self.added_values(), anchor).positions
            found = tuple(self.added[k] for k in added)
        if not found:
            found = self.renamed_to(anchor)
        if (
            not found
            and self.scope.layer == "edge"
            and is_list(self.profile)
            and self.find(self.profile, anchor).positions
        ):
            raise DocumentError(where, "anchor_profile", {"anchor": anchor.text})
        if len(found) != 1 or found[0] == slot:
            raise DocumentError(where, "anchor", {"anchor": anchor.text})
        return found[0]

    def renamed_to(self, anchor: Selector) -> tuple[int, ...]:
        """The stored items this document renames to, or from, the anchor's name."""
        slots: list[int] = []
        bodies: list[Json] = []
        for entry in self.entries:
            body = entry.statement.body
            wire = None if entry.new or body is None else wire_json(body)
            if is_dict(wire):
                slots.append(entry.slot)
                bodies.append(wire)
        found = self.find(bodies, anchor)
        if found.by == "key":
            return tuple(slots[k] for k in found.positions)
        return tuple(
            e.slot for e in self.entries if not e.new and anchor.text in e.statement.was
        )

    def check(self) -> None:
        deleted = self.deleted()
        for where, data, held in self.claimed:
            if not deleted.issuperset(held):
                raise DocumentError(where, "both_names", data)
        for entry in self.entries:
            held = (
                () if entry.key is None else self.index.holding(self.stored, entry.key)
            )
            if entry.new and held:
                rule: DocumentRule = "duplicate" if deleted & set(held) else "exists"
                raise DocumentError(entry.where, rule)
            if entry.to is not None and entry.to.anchor in deleted:
                position = cast("Position", entry.statement.position)
                anchor = cast("Selector", position.anchor).text
                raise DocumentError(entry.where, "anchor", {"anchor": anchor})

    def change(self, entry: Entry) -> Json:
        item = self.stored[entry.slot]
        step = entry.where.steps[-1]
        prof = layers.profile_counterpart(
            self.here, self.profile, step, item, self.scope
        )
        at = item_place(self.here, cast("ItemStep | AtStep", step))
        if entry.statement.op == "replace":
            value = self.replaced(at, entry, item, prof)
            if entry.exact:
                value = _with_held_unknown(at, item, value)
        else:
            if self.reader.completes(at.path):
                self.reader.as_stored.update(_key_leaves(self.here, at.path))
            body = _body(entry.statement)
            if entry.slot in self.taken:
                value = self.reader.taking_over(
                    at,
                    (prof,),
                    lambda: self.reader.item(at, body, item, prof, within=self.here),
                )
                self.reader.defaulted_item(at, body, value, prof, item)
            else:
                value = self.reader.item(at, body, item, prof, within=self.here)
        self.reader.refuse_fixed(self.here, at, item, value)
        renamed = key_of(self.here, value, self.scope)
        was = key_of(self.here, item, self.scope)
        if (
            not entry.kept
            and renamed != was
            and Note(entry.where, "not_idempotent") not in self.reader.notes
        ):
            self.reader.note(entry.where, "not_idempotent")
        return value

    def replaced(self, at: Place, entry: Entry, item: Json, profile: Value) -> Json:
        body = _body(entry.statement)
        return self.reader.replaced(self.here, at, body, item, profile)

    def ids(self, item: Json) -> tuple[str | None, str | None]:
        key = key_of(self.here, item, self.scope)
        alt = alt_of(self.here, item, self.scope)
        return (
            None if key is None else key_text(key),
            None if alt is None else key_text(alt),
        )

    def refuse_taken(self, values: Mapping[int, Json]) -> None:
        ids = {slot: self.ids(value) for slot, value in values.items()}
        holders: tuple[dict[str, list[int]], dict[str, list[int]]] = ({}, {})
        for slot, held in ids.items():
            for part in (0, 1):
                if (text := held[part]) is not None:
                    holders[part].setdefault(text, []).append(slot)
        deleted = self.deleted()
        for entry in self.entries:
            if entry.statement.op == "delete":
                continue
            mine = ids[entry.slot]
            was = (None, None) if entry.new else self.ids(self.stored[entry.slot])
            for part in (0, 1):
                found = mine[part]
                if found is None or found == was[part]:
                    continue
                blocking = [
                    slot
                    for slot in holders[part][found]
                    if slot != entry.slot
                    and not (slot in deleted and (entry.new or part == 0))
                ]
                if not blocking:
                    continue
                if all(slot in deleted for slot in blocking):
                    freed = self.ids(self.stored[blocking[0]])[0]
                    data: dict[str, Json] = {
                        "kind": "an_id_freed_and_taken",
                        "freed": freed,
                        "why": ID_FREED_AND_TAKEN,
                    }
                    raise DocumentError(entry.where, "exists", data)
                raise DocumentError(entry.where, "exists")

    def result(self, old: Value) -> Json:
        values = dict(enumerate(self.stored)) | self.values
        for entry in self.entries:
            if not entry.new and entry.statement.op != "delete":
                values[entry.slot] = self.change(entry)
        self.refuse_taken(values)
        deleted = self.deleted()
        order = [i for i in range(len(self.stored)) if i not in deleted]
        order.extend(e.slot for e in self.entries if e.new and e.to is None)
        placed = [e for e in self.entries if e.to is not None]
        pairs = [(e.slot, cast("To", e.to).anchor) for e in placed]
        for k in sorted(anchor_cycle(pairs)):
            if placed[k].new:
                anchor = cast("Selector", placed[k].statement.anchor)
                raise DocumentError(placed[k].where, "anchor", {"anchor": anchor.text})
        for k, early in placing(pairs):
            entry = placed[k]
            to = cast("To", entry.to)
            if early:
                self.reader.note(entry.where, "not_idempotent")
            if to.anchor is not None and to.anchor not in order:
                anchor = cast("Selector", entry.statement.anchor)
                raise DocumentError(entry.where, "anchor", {"anchor": anchor.text})
            place_slot(order, entry.slot, to)
        return list_result(old, self.stored, [values[slot] for slot in order])


def refuse_generated(at: Place, value: Json) -> None:
    """Refuse a new item that holds a value only the VCO gives (``AddedHolds``)."""
    chosen = place_variant(at, value)
    if chosen is None or not isinstance(chosen.node, Object) or not is_dict(value):
        return
    for named in chosen.node.fields:
        declared = named.annotation(AddedHolds)
        held = named.held_value(value)
        if declared is None or isinstance(held, Absent) or held == declared.value:
            continue
        where = at.path.child(FieldStep(named.wire))
        raise DocumentError(where, "vco_generated", {"value": held})


_BELONGING: dict[int, tuple[Object, tuple[Field, ...]]] = {}


def _belonging_fields(obj: Object) -> tuple[Field, ...]:
    found = _BELONGING.get(id(obj))
    if found is None or found[0] is not obj:
        fields = tuple(f for f in obj.fields if f.annotation(BelongsTo) is not None)
        found = _BELONGING[id(obj)] = (obj, fields)
    return found[1]


def _value_at(here: Place, item: Json, dotted: str) -> str | None:
    found = read_attr(item_place(here, AtStep(0)), item, dotted)
    return None if found is None else json.dumps(found[1], sort_keys=True)


def _values_at(here: Place, items: Json | None, dotted: str) -> set[str]:
    if not is_list(items):
        return set()
    return {v for item in items if (v := _value_at(here, item, dotted)) is not None}


def _refuse_too_many(slot: _Slot, outcome: _Outcome) -> None:
    if not is_list(outcome) or same_json(outcome, slot.old):
        return
    most = too_many(slot.named, outcome)
    if most is not None:
        raise DocumentError(
            slot.here.path, "invalid", {"type": "too_long", "max_length": most}
        )


def _keyed_objects(named: Field) -> bool:
    node = named.node
    return (
        isinstance(node, List)
        and isinstance(node.identity, Keyed)
        and bool(node_objects(node.item))
    )


def _generated(made: Generated, found: tuple[Place, Json] | None) -> bool:
    return made.absent if found is None else found[1] in made.values


def _restored(value: Json, stored: Json, chain: tuple[Field, ...]) -> Json:
    found = stored
    for named in chain:
        key = named.held_key(found) if is_dict(found) else None
        if key is None or not is_dict(found):
            return value
        found = found[key]
    if not is_dict(value):
        return value
    result = dict(value)
    holder = result
    for named in chain[:-1]:
        key = named.held_key(holder) or named.wire
        below = holder.get(key)
        holder[key] = below = dict(below) if is_dict(below) else {}
        holder = below
    leaf = chain[-1]
    holder[leaf.held_key(holder) or leaf.wire] = copy_json(found)
    return result


def _refuse_position(where: Path, statement: ItemStatement) -> None:
    if isinstance(statement.position, Refused):
        raise DocumentError(where, statement.position.rule)


def _body(statement: ItemStatement | EntryStatement) -> Statement:
    return cast("Statement", statement.body)


def _collected(here: Place, choice: Choice, old: Value) -> Statement:
    held = place_variant(here, old) if is_list(old) and old else None
    read = [r for _, r in choice.readings if isinstance(r, Items | Entries | Given)]
    stored = [
        r
        for node, r in choice.readings
        if held is not None and node is held.node and isinstance(r, Items)
    ]
    return next(iter(stored or read), choice)


def _unkeyed(node: List, here: Place, item: Json, scope: Scope) -> bool:
    return (
        isinstance(node.identity, Keyed)
        and not node.identity.positional_fallback
        and key_of(here, item, scope) is None
    )


def _states_flag(named: Field, stmt: Statement, key: str, *, true: bool) -> bool:
    if not isinstance(named.node, Object) or not isinstance(stmt, Fields):
        return False
    return any(
        isinstance(e, Stated)
        and e.field.wire == key
        and isinstance(e.value, Given)
        and e.value.value is true
        for e in stmt.stated
    )


def _states_off(flags: Sequence[Field], stated: _Given) -> bool:
    return any(
        f.wire in stated
        and isinstance(given := stated[f.wire][1], Given)
        and given.value is False
        for f in flags
    )


def _refuse_flag_off_beside_values(here: Place, named: Field, stmt: Statement) -> None:
    key = layers.flag_key(named)
    if (
        key is not None
        and isinstance(stmt, Fields)
        and _states_flag(named, stmt, key, true=False)
        and any(isinstance(e, Stated) and e.field.wire != key for e in stmt.stated)
    ):
        raise DocumentError(
            here.path.child(FieldStep(key)),
            "flag_contradicts",
            {"why": FLAG_OFF_BESIDE_VALUES},
        )


def _removed_by_flag_off(
    slot: _Slot, stmt: Statement, *, pinned: bool
) -> _Outcome | None:
    """What a flag stated off alone leaves of a copy that inherits by its absence."""
    named = slot.named
    _refuse_flag_off_beside_values(slot.here, named, stmt)
    if not _flag_off_alone(named, stmt):
        return None
    if layers.is_local(named, slot.old):
        return layers.inherit(named, slot.old, slot.profile)
    if isinstance(slot.old, Absent):
        return ABSENT if pinned else _KEEP
    return None


def _flag_off_alone(named: Field, stmt: Statement) -> bool:
    key = layers.flag_key(named)
    return (
        key is not None
        and isinstance(stmt, Fields)
        and _states_flag(named, stmt, key, true=False)
        and all(e.field.wire == key for e in stmt.stated if isinstance(e, Stated))
    )


def _stated_paths(stmt: Statement, prefix: str = "") -> frozenset[str]:
    match stmt:
        case Pin(value=inner):
            return _stated_paths(inner, prefix)
        case Choice(readings=readings):
            return frozenset[str]().union(
                *(_stated_paths(r, prefix) for _, r in readings)
            )
        case Fields(stated=held):
            return frozenset(
                path
                for entry in held
                if isinstance(entry, Stated)
                for path in (
                    f"{prefix}{entry.field.wire}",
                    *_stated_paths(entry.value, f"{prefix}{entry.field.wire}."),
                )
            )
        case Given(value=value) if is_dict(value):
            return frozenset(f"{prefix}{key}" for key in value)
        case _:
            return frozenset()


def _stated_leaves(stmt: Statement, prefix: str = "") -> frozenset[str]:
    """The dotted fields *stmt* gives a value, below any blank mapping it states."""
    match stmt:
        case Pin(value=inner):
            return _stated_leaves(inner, prefix)
        case Choice(readings=readings):
            return frozenset[str]().union(
                *(_stated_leaves(r, prefix) for _, r in readings)
            )
        case Fields(stated=held):
            return frozenset[str]().union(
                *(
                    _stated_leaves(entry.value, f"{prefix}{entry.field.wire}.")
                    for entry in held
                    if isinstance(entry, Stated)
                )
            )
        case Given(value=value) if is_dict(value):
            return frozenset(f"{prefix}{key}" for key in value)
        case _:
            return frozenset({prefix.removesuffix(".")}) if prefix else frozenset()


def _switch_text(text: str, found: tuple[tuple[str, str], ...], copy: Json) -> str:
    switches = tuple(dict.fromkeys(at for at, _ in found))
    return text.format(
        values=", ".join(path for _, path in found),
        fits=", ".join(
            f"{at} {_shown(layers.wire_value(copy, at))}" for at in switches
        ),
        switches=", ".join(switches),
    )


def _shown(value: Value) -> str:
    if isinstance(value, Absent):
        return "null"
    return value if isinstance(value, str) else json.dumps(value)


def _stated_ends(stmt: Statement, prefix: str = "") -> frozenset[str]:
    """The stated leaves of *stmt*, with a whole object stated exactly as one end."""
    match stmt:
        case Pin(value=inner):
            return _stated_ends(inner, prefix)
        case Choice(readings=readings):
            return frozenset[str]().union(
                *(_stated_ends(r, prefix) for _, r in readings)
            )
        case Fields(exact=True) if prefix:
            return frozenset({prefix.removesuffix(".")})
        case Fields(stated=held):
            return frozenset[str]().union(
                *(
                    _stated_ends(entry.value, f"{prefix}{entry.field.wire}.")
                    for entry in held
                    if isinstance(entry, Stated)
                )
            )
        case _:
            return _stated_leaves(stmt, prefix)


def _stated_json(stmt: Statement) -> Value:
    """The values *stmt* gives, as a JSON tree of its stated fields."""
    match stmt:
        case Pin(value=inner):
            return _stated_json(inner)
        case Choice(readings=readings):
            return _stated_json(readings[0][1])
        case Fields(stated=held):
            return {
                entry.field.wire: found
                for entry in held
                if isinstance(entry, Stated)
                and not isinstance(found := _stated_json(entry.value), Absent)
            }
        case Given(value=value):
            return value
        case _:
            return ABSENT


def _takes_over(named: Field, stmt: Statement) -> bool:
    key = layers.flag_key(named)
    if key is None and layers.copies_default(named):
        return _is_mapping(stmt)
    if key is None and layers.owned_when_stated(named):
        return True
    return key is not None and _states_flag(named, stmt, key, true=True)


def _states_false(named: Field, stmt: Statement, key: str) -> bool:
    return _states_flag(named, stmt, key, true=False)


def _returns_kept(named: Field, stmt: Statement) -> bool:
    declaration = section_flag(named)
    key = layers.flag_key(named)
    return (
        declaration is not None
        and bool(declaration.keep)
        and key is not None
        and _states_false(named, stmt, key)
    )


NO_CONTEXT = Context()


def _along(value: Json, chain: tuple[Field, ...]) -> Json:
    for named in chain:
        key = named.held_key(value) if is_dict(value) else None
        if key is None or not is_dict(value):
            return None
        value = value[key]
    return value


def read_added(
    here: Place, step: ItemStep | AtStep, item: Json, profile: Value, ctx: Context
) -> Json:
    """*item* added to the list at *here*, completed as a document reads it."""
    at = item_place(here, step)
    if not node_objects(at.node):
        return item
    scope = ctx.scope
    prof = layers.profile_counterpart(here, profile, AtStep(0), item, scope)
    given = parse_value(at, item, scope)
    reader = Reader(ctx)
    value = reader.built(at, given, prof, step_text(step), whole=False)
    refuse_generated(at, value)
    reader.refuse_unrecorded(here, at.path, value)
    return value


def read_field(  # noqa: PLR0913 (the field's place, statement, values and context)
    here: Place,
    stmt: Statement,
    old: Value,
    profile: Value,
    ctx: Context,
    *,
    pinned: bool = False,
) -> Value:
    """The value *stmt* gives the field at *here*, held as *old*."""
    slot = _Slot(here, cast("Field", here.field), old, profile)
    found = Reader(ctx).value(slot, stmt, pinned=pinned)
    return old if isinstance(found, _Keep) else found


def read_item(
    here: Place, stmt: Statement, old: Json, profile: Value, ctx: Context
) -> Json:
    """The stored item *old* at *here* as *stmt* changes it, as a document reads it."""
    return Reader(ctx).item(here, stmt, old, profile)


def read_parsed(  # noqa: PLR0913 (the document, what it is read against, how it is read)
    parsed: Parsed,
    stored: Json,
    *,
    owns: Owns = (),
    ctx: Context = NO_CONTEXT,
    applied: bool = False,
    at: Path | None = None,
    complete_at: Iterable[Path] | None = None,
) -> Reading:
    """*parsed* read over *stored*; places under *complete_at* read as complete."""
    if parsed.scope != ctx.scope:
        raise TypeError("a document is read under the scope it was parsed under")
    reader = Reader(
        ctx,
        owns=owns,
        applied=applied,
        complete=parsed.form == "complete" or complete_at is not None,
        complete_at=frozenset(
            ((() if at is None else at.steps),)
            if complete_at is None
            else (p.steps for p in complete_at)
        ),
        items=item_names(root_place(parsed.root), stored, ctx.scope) | ctx.items,
    )
    value = reader.object(root_place(parsed.root), parsed.body, stored, ctx.profile)
    return Reading(
        value,
        notes=tuple(reader.notes),
        pins=tuple(reader.pins),
    )
