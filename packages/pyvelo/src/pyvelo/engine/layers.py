import functools
from collections.abc import Callable, Hashable, Iterator, Mapping
from typing import Literal, NamedTuple, cast

from pyvelo.engine.annotations import (
    CopiedToEdge,
    Flag,
    KeepBy,
    LayerFlag,
    Layering,
    LayerKind,
    Member,
    Presence,
    ResetOnRemove,
)
from pyvelo.engine.diff import differs
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    is_list,
    json_token,
    same_json,
)
from pyvelo.engine.normalize import (
    default_of,
    is_dead,
    is_owned,
    layer_default,
    strip_owned,
)
from pyvelo.engine.pairing import ListKeys, index_of, read_attr
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import (
    Layer,
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    object_children,
    variant,
)
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import (
    Field,
    Group,
    Keyed,
    List,
    Map,
    Node,
    Object,
    Scalar,
    Union,
    any_below,
    is_layered,
    node_objects,
    section_flag,
)

_PRESENCE = Presence()


def kind(field: Field | None) -> LayerKind:
    found = None if field is None else field.annotation(Layering)
    return "structural" if found is None else found.kind


def _layer_flags(obj: Object) -> tuple[tuple[Field, LayerFlag], ...]:
    return tuple(
        (f, found) for f in obj.fields if (found := f.annotation(LayerFlag)) is not None
    )


def flag_fields(obj: Object) -> tuple[Field, ...]:
    return tuple(f for f, _ in _layer_flags(obj))


def is_marker(field: Field) -> bool:
    found = field.annotation(LayerFlag)
    return found is not None and not found.shown


def is_selector(field: Field) -> bool:
    found = field.annotation(LayerFlag)
    return found is not None and found.shown


def keep_tables(obj: Object) -> tuple[KeepBy, ...]:
    return tuple(table for _, flag in _layer_flags(obj) for table in flag.keep_by)


def wire_value(value: Value, dotted: str) -> Value:
    for step in dotted.split("."):
        value = value.get(step, ABSENT) if is_dict(value) else ABSENT
    return value


def chosen_keep(table: KeepBy, by: Value) -> tuple[str, ...]:
    """The paths *table* keeps for the profile copy *by*; all kinds when it has none."""
    kind = wire_value(by, table.at)
    if isinstance(kind, Absent) or kind is None:
        kind = table.missing
    if kind is None:
        return tuple(path for _, paths in table.kinds for path in paths)
    return next((paths for name, paths in table.kinds if same_json(name, kind)), ())


def wire_holder(value: Json, dotted: str) -> tuple[dict[str, Json], str] | None:
    """The object holding the last step of *dotted* in *value*, and that step."""
    *steps, last = dotted.split(".")
    for step in steps:
        value = value.get(step) if is_dict(value) else None
    return (value, last) if is_dict(value) else None


def nested_flags(obj: Object) -> tuple[tuple[tuple[str, str], tuple[str, ...]], ...]:
    """Each root flag pair of *obj* and the nested flags derived from it."""
    return tuple(
        ((found.wire, flag.derived_off_by), flag.inherit_form)
        for found, flag in _layer_flags(obj)
        if flag.derived_off_by is not None and flag.inherit_form is not None
    )


def derived_nested(
    obj: Object, value: dict[str, Json], before: Value
) -> dict[str, Json]:
    """*value* with the nested flags its root derives, where the write touches them."""
    if is_dict(before) and same_json(value, before):
        return value
    out = value
    for found, flag in _layer_flags(obj):
        if flag.derived_off_by is None or flag.inherit_form is None:
            continue
        roots = (found.wire, flag.derived_off_by)
        on = value.get(roots[0]) is True and value.get(roots[1]) is not True
        flags_touched = not is_dict(before) or any(
            not same_json(wire_value(value, w), wire_value(before, w)) for w in roots
        )
        out = copy_json(out)
        for dotted in flag.inherit_form:
            held = wire_holder(out, dotted)
            if held is not None and (
                flags_touched or _subtree_touched(value, before, dotted)
            ):
                held[0][held[1]] = on
    return out


def _subtree_touched(value: Json, before: Value, dotted: str) -> bool:
    """Whether the object holding the flag *dotted* differs outside that flag."""
    *steps, last = dotted.split(".")
    holder = ".".join(steps)
    now, was = wire_value(value, holder), wire_value(before, holder)
    if not is_dict(now) or not is_dict(was):
        return not same_json(now, was)
    return not same_json(
        {k: v for k, v in now.items() if k != last},
        {k: v for k, v in was.items() if k != last},
    )


def kept_paths(obj: Object, by: Value = ABSENT) -> tuple[str, ...]:
    return tuple(
        path
        for _, flag in _layer_flags(obj)
        for path in (
            *flag.keep,
            *(p for table in flag.keep_by for p in chosen_keep(table, by)),
        )
    )


def keep_switches(obj: Object) -> tuple[str, ...]:
    """The dotted fields whose values choose what the flags of *obj* keep."""
    return tuple(table.at for table in keep_tables(obj))


def with_switches(obj: Object, base: Json, value: Json, stated: frozenset[str]) -> Json:
    """*base* with the keep switches *stated* set as *value* holds them."""
    out = copy_json(base)
    for dotted in keep_switches(obj):
        held = wire_value(value, dotted)
        holder = wire_holder(out, dotted)
        if dotted in stated and holder is not None and not isinstance(held, Absent):
            holder[0][holder[1]] = copy_json(held)
    return out


def inherit_form(obj: Object) -> tuple[Field, tuple[str, ...]] | None:
    """The marker whose stated false inherits, and the nested flags it clears."""
    for found, flag in _layer_flags(obj):
        if flag.inherit_form is not None:
            return found, flag.inherit_form
    return None


def inherited_paths(obj: Object) -> tuple[str, ...] | None:
    """The only paths the profile decides, when a flag of *obj* names them."""
    found = [
        flag.inherits for _, flag in _layer_flags(obj) if flag.inherits is not None
    ]
    return None if not found else tuple(path for paths in found for path in paths)


def _holds_flagged_items(node: Node) -> bool:
    match node:
        case List(item) | Map(_, item):
            return any(
                isinstance(v, Object) and bool(flag_fields(v))
                for v in (item.variants if isinstance(item, Union) else (item,))
            )
        case _:
            return False


def _below(paths: tuple[str, ...], wire: str) -> tuple[str, ...]:
    return tuple(p.removeprefix(f"{wire}.") for p in paths if p.startswith(f"{wire}."))


class Judged(NamedTuple):
    field: Field
    kept: tuple[str, ...]
    only: tuple[str, ...] | None
    items: bool = False


def judged_below(
    obj: Object, kept: tuple[str, ...], only: tuple[str, ...] | None
) -> tuple[Judged, ...]:
    """The fields a flag above *obj* is judged by, with what each keeps and takes."""
    flags = flag_fields(obj)
    found: list[Judged] = []
    for f in obj.fields:
        if (
            f in flags
            or f.wire in kept
            or kind(f) == "inheritable"
            or _holds_flagged_items(f.node)
        ):
            continue
        inner = None if only is None or f.wire in only else _below(only, f.wire)
        if inner != ():
            tails = _below(kept, f"{f.wire}[]")
            found.append(Judged(f, tails or _below(kept, f.wire), inner, bool(tails)))
    return tuple(found)


def judged_fields(obj: Object, by: Value = ABSENT) -> tuple[Judged, ...]:
    """The fields whose change turns the flags of *obj* on, its profile copy *by*."""
    found = judged_below(obj, kept_paths(obj, by), inherited_paths(obj))
    if not any(flag.shown for _, flag in _layer_flags(obj)):
        return found
    return tuple(j for j in found if kind(j.field) != "edge_only")


def profile_decides(obj: Object, dotted: str, by: Value = ABSENT) -> bool:
    """Whether the profile decides the dotted field *dotted* of an item of *obj*."""
    return _decides(judged_fields(obj, by), dotted.split("."), by)


def _decides(judged: tuple[Judged, ...], steps: list[str], by: Value) -> bool:
    head, rest = steps[0], steps[1:]
    found = next((j for j in judged if j.field.wire == head), None)
    if found is None:
        return False
    field, kept, only, items = found
    if not rest or items or (not kept and only is None):
        return True
    held = field.held_value(by) if is_dict(by) else ABSENT
    inner = _object_at(field, held if is_dict(held) else {})
    if inner is None:
        return True
    return _decides(judged_below(inner, kept, only), rest, held)


@functools.cache
def inherits_below(node: Node) -> bool:
    """Whether *node* or anything below it holds a field that inherits by presence."""
    return any_below(
        node,
        lambda found: (
            isinstance(found, Object)
            and any(kind(f) == "inheritable" for f in found.fields)
        ),
    )


def inheritable_children(obj: Object) -> tuple[Field, ...]:
    """The fields of *obj* each inherited by its own presence."""
    return tuple(f for f in obj.fields if kind(f) == "inheritable")


def turns_flags_on(obj: Object, by: Value = ABSENT) -> frozenset[str]:
    """The attrs of *obj* whose change or local copy turns its flags on, by *by*."""
    return frozenset(
        {j.field.attr for j in judged_fields(obj, by)}
        | {f.attr for f in inheritable_children(obj)}
    )


def _encoding(field: Field) -> Presence | Flag:
    found = field.annotation(Layering)
    if found is None or found.encoding is None:
        return _PRESENCE
    return found.encoding


def copies_default(field: Field) -> bool:
    """Whether an edge copy of *field* is built from its Default, never the profile."""
    found = field.annotation(Layering)
    return found is not None and found.from_default and isinstance(field.node, Object)


def owned_when_stated(field: Field) -> bool:
    """Whether stating *field* on an edge makes it the edge's own, at any value."""
    found = field.annotation(Layering)
    return (
        found is not None
        and found.from_default
        and isinstance(_encoding(field), Presence)
        and isinstance(field.node, Scalar)
    )


def section_template(place: Place, scope: Scope) -> dict[str, Json] | None:
    """The Default a section at *place* reads its left-out fields from."""
    field = place.field
    if field is None or not copies_default(field):
        return None
    found = _display_default(field, scope)
    return copy_json(found) if is_dict(found) else None


def inherits_on_owned_omission(field: Field) -> bool:
    found = _encoding(field)
    return isinstance(found, Presence) and found.inherit_on_owned_omission


def writable(field: Field, layer: Layer | None) -> bool:
    if layer is None:
        return True
    match kind(field):
        case "profile_only":
            return layer != "edge"
        case "edge_only":
            return layer != "profile"
        case "unconverted":
            return False
        case _:
            return True


def misplaced(field: Field, layer: Layer) -> bool:
    """Whether the field belongs only to the other layer."""
    found = kind(field)
    return (found, layer) in {("edge_only", "profile"), ("profile_only", "edge")}


def copied_to_edge(field: Field) -> bool:
    """Whether an edge copy of *field* is a UI leftover: kept, never run."""
    return kind(field) == "profile_only" and field.annotation(CopiedToEdge) is not None


_PLACED: tuple[LayerKind, ...] = ("edge_only", "profile_only")


@functools.cache
def placed_below(node: Node) -> bool:
    """Whether a field of only one layer is at or below *node*."""
    return any_below(
        node,
        lambda found: (
            isinstance(found, Object) and any(kind(f) in _PLACED for f in found.fields)
        ),
    )


type PlaceRefusal = Literal["server_owned", "dead_field", "layer"]


def refused_at(place: Place, scope: Scope) -> PlaceRefusal | None:
    """Why no document may write a place, if none may."""
    if is_dead(place):
        return "dead_field"
    if is_owned(place, scope):
        return "server_owned"
    field, layer = place.field, scope.layer
    if field is not None and layer is not None and misplaced(field, layer):
        return "layer"
    return None


def inherits_here(field: Field, scope: Scope) -> bool:
    return kind(field) == "inheritable" and scope.layer == "edge"


type NullReading = Literal["inherit", "null", "remove", "refused"]


def null_reads_as(field: Field, scope: Scope) -> NullReading:
    if inherits_here(field, scope):
        return "inherit"
    if field.nullable:
        return "null"
    if isinstance(default_of(field, scope), Absent) and not field.required:
        return "remove"
    return "refused"


def _retained(reset: ResetOnRemove) -> str:
    return f"The VCO retains omitted values. To change this field, {reset.replacement}."


def retained(field: Field) -> str | None:
    """Why a field whose reset has no value cannot be left out, if it resets."""
    reset = field.annotation(ResetOnRemove)
    return None if reset is None else _retained(reset)


def resets_on_remove(field: Field) -> bool:
    return field.annotation(ResetOnRemove) is not None


def reset_json(field: Field) -> Value:
    """What *field* resets to when removed; absent when it has no reset value."""
    reset = field.annotation(ResetOnRemove)
    return ABSENT if reset is None else reset.json


def removal_reset(field: Field, path: Path) -> Value:
    reset = field.annotation(ResetOnRemove)
    if reset is None:
        return ABSENT
    if isinstance(reset.json, Absent):
        raise DocumentError(
            path,
            "not_expressible",
            {
                "kind": "a_removed_field_with_no_default_and_no_absent_reading",
                "why": _retained(reset),
            },
        )
    return copy_json(reset.json)


def _flag_key(field: Field, flag: Flag) -> str:
    if isinstance(field.node, Object):
        try:
            return field.node.field(flag.flag).wire
        except KeyError:
            return flag.flag
    return flag.flag


def flag_key(field: Field) -> str | None:
    encoding = _encoding(field)
    return _flag_key(field, encoding) if isinstance(encoding, Flag) else None


def is_local(field: Field, edge: Value) -> bool:
    encoding = _encoding(field)
    if isinstance(encoding, Flag):
        if not is_dict(edge):
            return False
        key = _flag_key(field, encoding)
        return edge.get(key) is True or (encoding.absent_local and key not in edge)
    if isinstance(edge, Absent):
        return False
    return not (edge is None and encoding.null_inherits)


def inherit_removes(field: Field) -> bool:
    """Whether the edge inherits *field* by leaving its copy out."""
    encoding = _encoding(field)
    return isinstance(encoding, Flag) and encoding.inherit_removes


def inherit_changes(field: Field, edge: Value) -> bool:
    """Whether inheriting *field* changes what the edge stores."""
    return is_local(field, edge) or (
        inherit_removes(field) and not isinstance(edge, Absent)
    )


def _without_flag(field: Field, value: Value) -> Value:
    encoding = _encoding(field)
    if not isinstance(encoding, Flag) or not is_dict(value):
        return copy_json(value)
    key = _flag_key(field, encoding)
    return {k: copy_json(v) for k, v in value.items() if k != key}


def _display_default(field: Field, scope: Scope) -> Value:
    return default_of(field, Scope("profile", scope.module))


def runs_source(
    field: Field,
    edge: Value,
    profile: Value,
    scope: Scope,
    *,
    kept: list[Path] | None = None,
) -> Value:
    """The value the field runs with, its flag kept."""
    if is_local(field, edge):
        return copy_json(edge)
    if not isinstance(profile, Absent):
        return with_kept(Place(Path(), field.node, field), edge, profile, kept=kept)
    return copy_json(_display_default(field, scope))


def runs_with(field: Field, edge: Value, profile: Value, scope: Scope) -> Value:
    return _without_flag(field, runs_source(field, edge, profile, scope))


def inherit(field: Field, edge: Value, profile: Value) -> Value:
    encoding = _encoding(field)
    if not isinstance(encoding, Flag):
        return ABSENT
    if encoding.inherit_as is not None:
        return copy_json(encoding.inherit_as)
    if encoding.inherit_removes or not is_dict(edge):
        return ABSENT
    declaration = section_flag(field)
    place = Place(Path(), field.node, field)
    if declaration is not None and declaration.drop_without is not None:
        required = (
            _field_value(place, profile, declaration.drop_without)
            if is_dict(profile)
            else ABSENT
        )
        if not is_list(required) or not required:
            return ABSENT
    out = {**copy_json(edge), _flag_key(field, encoding): False}
    if declaration is not None:
        for path in declaration.keep:
            prefix, list_step, _ = path.partition("[]")
            if list_step:
                _filter_list(place, out, profile, tuple(prefix.split(".")))
    return out


def make_local(field: Field, value: Json) -> Json:
    encoding = _encoding(field)
    if isinstance(encoding, Flag) and is_dict(value):
        return {**copy_json(value), _flag_key(field, encoding): True}
    node = field.node
    if isinstance(node, Object) and is_dict(value):
        markers = {f.wire: True for f in flag_fields(node) if is_marker(f)}
        return {**copy_json(value), **markers}
    if isinstance(node, List) and is_list(value):
        return [_inheriting_item(node, item) for item in value]
    return copy_json(value)


def _inheriting_item(node: List, item: Json) -> Json:
    """*item* of a local copy of a profile list, in the UI's inheriting form."""
    if not is_dict(item):
        return copy_json(item)
    shown = {
        f.wire: False
        for obj in node_objects(node.item)
        for f, flag in _layer_flags(obj)
        if flag.shown
    }
    return {**shown, **copy_json(item)}


def holds_as(place: Place, edge: Value, new: Json, scope: Scope) -> bool:
    """Whether *new* restates what the edge stores at the inheritable field *place*."""
    field = cast("Field", place.field)
    if not is_dict(edge):
        return False
    was, now = make_local(field, edge), make_local(field, new)
    return not differs(place, was, now, scope)


def runs_own_items(obj: Object, held: Value, field: Field) -> bool:
    """Whether the flagged items under *field* of a taken-over item run as stored."""
    shown = any(flag.shown for _, flag in _layer_flags(obj))
    return (
        shown
        and is_dict(held)
        and not inherits_item(obj, held)
        and _holds_flagged_items(field.node)
    )


def inherits_item(obj: Object, item: Value) -> bool:
    """Whether the list item *item* runs with its profile counterpart."""
    shown = [f for f, flag in _layer_flags(obj) if flag.shown]
    if not shown or not is_dict(item):
        return False
    return all(item.get(f.wire) is not True for f in shown)


def item_flags_off(obj: Object, item: Value) -> bool:
    """Whether *obj* has flags and the list item *item* turns none of them on."""
    flags = flag_fields(obj)
    return (
        bool(flags)
        and is_dict(item)
        and all(item.get(f.wire) is not True for f in flags)
    )


def _object_at(field: Field, value: Json) -> Object | None:
    chosen = variant(Place(Path(), field.node, field), value)
    node = None if chosen is None else chosen.node
    return node if isinstance(node, Object) else None


def _laid(
    under: dict[str, Json], over: dict[str, Json], judged: tuple[Judged, ...]
) -> dict[str, Json]:
    out = copy_json(under)
    for field, kept, only, _ in judged:
        mine, theirs = field.held_value(under), field.held_value(over)
        if (kept or only is not None) and (is_dict(mine) or is_dict(theirs)):
            own = mine if is_dict(mine) else {}
            held = theirs if is_dict(theirs) else {}
            inner = _object_at(field, held or own)
            if inner is not None:
                key = field.held_key(under) or field.wire
                laid = _laid(own, held, judged_below(inner, kept, only))
                if laid or is_dict(theirs):
                    out[key] = laid
                else:
                    out.pop(key, None)
                continue
        key = field.held_key(under)
        if key is not None:
            del out[key]
        if not isinstance(theirs, Absent):
            out[field.wire] = copy_json(theirs)
    return out


def _taken_items(
    place: Place, value: list[Json], judged: Judged, scope: Scope
) -> Iterator[Path]:
    node = place.node
    if not isinstance(node, List) or not isinstance(node.identity, Keyed):
        return
    identity = node.identity
    paths = identity.key if identity.alt is None else (*identity.key, identity.alt)
    keys = ListKeys(place, value, scope)
    for index, item in enumerate(value):
        at = variant(item_place(place, keys.step(value, index)), item)
        if at is None or not isinstance(at.node, Object) or not is_dict(item):
            continue
        depth = len(at.path.steps)
        names = tuple(
            ".".join(
                step.wire
                for step in hit[0].path.steps[depth:]
                if isinstance(step, FieldStep)
            )
            for name in paths
            if (hit := read_attr(at, item, name)) is not None
        )
        below = judged_below(at.node, (*judged.kept, *names), judged.only)
        yield from _taken(at, item, below, scope)


def _taken(
    place: Place, value: dict[str, Json], judged: tuple[Judged, ...], scope: Scope
) -> Iterator[Path]:
    for part in judged:
        field, kept, only, items = part
        mine = field.held_value(value)
        if isinstance(mine, Absent):
            continue
        here = field_place(place, field)
        if items and is_list(mine):
            yield from _taken_items(here, mine, part, scope)
            continue
        if (kept or only is not None) and is_dict(mine):
            chosen = variant(here, mine)
            if chosen is not None and isinstance(chosen.node, Object):
                below = judged_below(chosen.node, kept, only)
                yield from _taken(chosen, mine, below, scope)
                continue
        yield here.path


def taken_from_profile(
    place: Place, item: dict[str, Json], scope: Scope, *, by: Value = ABSENT
) -> tuple[Path, ...]:
    """The paths an inheriting object takes from its profile copy *by*."""
    obj = cast("Object", place.node)
    return tuple(_taken(place, item, judged_fields(obj, by), scope))


def item_runs_with(
    obj: Object, edge_item: Json, profile_item: Json, *, by: Value = ABSENT
) -> Json:
    """The profile's item with what the edge keeps laid over it."""
    if not is_dict(edge_item) or not is_dict(profile_item):
        return copy_json(edge_item)
    chooser = profile_item if isinstance(by, Absent) else by
    return _laid(edge_item, profile_item, judged_fields(obj, chooser))


def _filter_list(
    place: Place, edge: Value, profile: Value, steps: tuple[str, ...]
) -> None:
    chosen = variant(place, edge) if is_dict(edge) else None
    if chosen is None or not isinstance(chosen.node, Object) or not is_dict(edge):
        return
    head, *tail = steps
    field = chosen.node.by_key(head)
    if field is None or (key := field.held_key(edge)) is None:
        return
    here = field_place(chosen, field)
    mine = edge[key]
    theirs = field.held_value(profile) if is_dict(profile) else ABSENT
    if tail:
        _filter_list(here, mine, theirs, tuple(tail))
    elif is_list(mine):
        index = _profile_index(here, theirs if is_list(theirs) else [])
        edge[key] = [
            item for item in mine if not isinstance(_paired(here, index, item), Absent)
        ]


def _lay_items(
    here: Place,
    mine: Value,
    theirs: Value,
    rest: tuple[str, ...],
    kept: list[Path] | None,
) -> None:
    if not is_list(mine) or not is_list(theirs):
        return
    profile = _profile_index(here, theirs)
    for index, item in enumerate(mine):
        paired = _paired(here, profile, item)
        if not isinstance(paired, Absent):
            _lay_kept(item_place(here, AtStep(index)), item, paired, rest, kept)


def _lay_kept(
    place: Place,
    base: Value,
    edge: Value,
    steps: tuple[str, ...],
    kept: list[Path] | None,
) -> None:
    chosen = variant(place, base) if is_dict(base) else None
    obj = None if chosen is None else chosen.node
    if not steps or not isinstance(obj, Object) or not is_dict(base):
        return
    head, rest = steps[0], steps[1:]
    field = obj.by_key(head.removesuffix("[]"))
    if field is None or not is_dict(edge):
        return
    here = field_place(cast("Place", chosen), field)
    mine, theirs = field.held_value(base), field.held_value(edge)
    if head.endswith("[]"):
        _lay_items(here, mine, theirs, rest, kept)
    elif rest:
        _lay_kept(here, mine, theirs, rest, kept)
    else:
        key = field.held_key(base)
        if key is not None:
            del base[key]
        if not isinstance(theirs, Absent):
            base[field.wire] = copy_json(theirs)
            if kept is not None:
                kept.append(here.path)


def with_kept(
    place: Place,
    edge: Value,
    base: Value,
    *,
    kept: list[Path] | None = None,
    by: Value = ABSENT,
) -> Value:
    """*base*, a profile copy or Default, with what the edge's flag keeps over it."""
    out = copy_json(base)
    chosen = variant(place, out) if is_dict(out) else None
    obj = None if chosen is None else chosen.node
    if not isinstance(obj, Object) or not is_dict(edge):
        return out
    for path in kept_paths(obj, base if isinstance(by, Absent) else by):
        _lay_kept(place, out, edge, tuple(path.split(".")), kept)
    return out


def kept_into(place: Place, stored: Value, new: Json, *, by: Value = ABSENT) -> Value:
    """The stored inheriting section with its kept data updated, by profile *by*."""
    field = place.field
    key = None if field is None else flag_key(field)
    chosen = variant(place, stored) if is_dict(stored) else None
    if key is None or chosen is None or not isinstance(chosen.node, Object):
        return ABSENT
    if not kept_paths(chosen.node, by):
        return ABSENT
    out = cast("dict[str, Json]", with_kept(chosen, new, stored, by=by))
    out[key] = False
    return out


def localize_base(place: Place, edge: Value, profile: Value, scope: Scope) -> Value:
    field = place.field
    if profile is None:
        return ABSENT
    if field is not None and copies_default(field):
        profile = _display_default(field, scope)
    if not isinstance(profile, Absent):
        return with_kept(place, edge, strip_owned(place, profile, scope))
    default = ABSENT if field is None else _display_default(field, scope)
    if not isinstance(default, Absent):
        return strip_owned(place, default, scope)
    node = place.node
    return (with_defaults(node, {}, scope) or {}) if isinstance(node, Object) else {}


def _leaf_changes(
    place: Place | None, ran: Value, copy: Value, prefix: str, scope: Scope
) -> Iterator[str]:
    if is_dict(ran) and is_dict(copy):
        chosen = None if place is None else variant(place, copy)
        obj = None if chosen is None else chosen.node
        for key in sorted({*ran, *copy}):
            named = obj.by_key(key) if isinstance(obj, Object) else None
            below = (
                None if chosen is None or named is None else field_place(chosen, named)
            )
            yield from _leaf_changes(
                below,
                ran.get(key, ABSENT),
                copy.get(key, ABSENT),
                f"{prefix}{key}.",
                scope,
            )
    elif isinstance(ran, Absent) or same_json(ran, copy):
        return
    elif place is None or isinstance(copy, Absent) or differs(place, ran, copy, scope):
        yield prefix.removesuffix(".")


def defaulted_fields(
    place: Place, profile: Value, copy: Json, stated: frozenset[str], scope: Scope
) -> tuple[str, ...]:
    """Dotted fields an edge copy at *place* runs differently from its profile."""
    field = place.field
    ran = (
        copy_json(profile)
        if field is None
        else runs_with(field, ABSENT, profile, scope)
    )
    if not is_dict(ran) or not is_dict(copy):
        return ()
    ran = strip_owned(place, ran, scope)
    chosen = variant(place, copy)
    obj = None if chosen is None else chosen.node
    skipped = {*stated}
    if isinstance(obj, Object):
        skipped |= {f.wire for f in flag_fields(obj)}
        skipped |= set(kept_paths(obj, profile))
    if field is not None and (key := flag_key(field)) is not None:
        skipped.add(key)

    found = _leaf_changes(chosen, ran, copy, "", scope)
    return tuple(d for d in found if _unstated(d, skipped))


def _unstated(dotted: str, skipped: set[str] | frozenset[str]) -> bool:
    parts = dotted.split(".")
    return not any(".".join(parts[:n]) in skipped for n in range(1, len(parts) + 1))


def dropped_kept(
    obj: Object, edge: Value, copy: Json, by: Value, stated: frozenset[str]
) -> tuple[tuple[str, str], ...]:
    """Each keep switch and the unstated edge value, kept by *by*, *copy* drops."""
    return tuple(
        (table.at, path)
        for table in keep_tables(obj)
        for path in chosen_keep(table, by)
        if _unstated(path, stated)
        and not isinstance(held := wire_value(edge, path), Absent)
        and held is not None
        and not same_json(held, wire_value(copy, path))
    )


def stated_unfit(
    obj: Object, copy: Json, stated: frozenset[str]
) -> tuple[tuple[str, str], ...]:
    """Each keep switch and the stated value in *copy* its switch does not use."""
    return tuple(
        (table.at, path)
        for table in keep_tables(obj)
        for path in table.clears
        if not _unstated(path, stated)
        and path not in chosen_keep(table, copy)
        and not isinstance(held := wire_value(copy, path), Absent)
        and held is not None
    )


def inherit_row(
    place: Place, edge: Value, profile: Value, scope: Scope
) -> dict[str, Json] | None:
    """The UI's inheriting form of an edge item: its profile's, with its kept values."""
    declared = inherit_form(place.node) if isinstance(place.node, Object) else None
    if declared is None or not is_dict(profile):
        return None
    base = localize_base(place, edge, profile, scope)
    if not is_dict(base):
        return None
    flag, cleared = declared
    base[flag.wire] = False
    for dotted in cleared:
        *parents, wire = dotted.split(".")
        holder: Json = base
        for step in parents:
            holder = holder.get(step) if is_dict(holder) else None
        if is_dict(holder):
            holder[wire] = False
    return base


def runs_as(place: Place, edge: Value, profile: Value, new: Json, scope: Scope) -> bool:
    """Whether the edge already runs with *new* at the inheritable field *place*."""
    field = cast("Field", place.field)
    runs = runs_with(field, edge, profile, scope)
    if isinstance(runs, Absent):
        return False
    was, now = make_local(field, runs), make_local(field, new)
    return not differs(place, was, now, scope)


def group_source(
    place: Place, edge: Value, profile: Value, scope: Scope, group: Group
) -> Json:
    """The value a member of *group* is made local with when the group becomes local."""
    field = cast("Field", place.field)
    source = (
        _display_default(field, scope)
        if copies_default(field)
        else runs_with(field, edge, profile, scope)
    )
    if source is None or isinstance(source, Absent):
        source = _display_default(field, scope)
    if source is None or isinstance(source, Absent):
        raise DocumentError(place.path, "layer", {"group": group.name})
    return source


def group_copy(
    place: Place, edge: Value, profile: Value, scope: Scope, group: Group
) -> Json:
    source = group_source(place, edge, profile, scope, group)
    return make_local(cast("Field", place.field), strip_owned(place, source, scope))


def group_of(obj: Object, field: Field) -> Group | None:
    member = field.annotation(Member)
    if member is None:
        return None
    return next((g for g in obj.groups if g.name == member.group), None)


def _raw_at(place: Place, item: Json, dotted: str) -> Json:
    found = read_attr(place, item, dotted)
    return None if found is None else found[1]


def _named_by(place: Place, identity: Keyed, item: Json) -> tuple[str, Json]:
    if identity.alt is not None:
        found = _raw_at(place, item, identity.alt)
        if found is not None:
            return ("alt", found)
    return ("key", [_raw_at(place, item, path) for path in identity.key])


def _identity(place: Place) -> Keyed | None:
    identity = place.node.identity if isinstance(place.node, List) else None
    return identity if isinstance(identity, Keyed) else None


def _name_token(place: Place, identity: Keyed, item: Json) -> Hashable:
    kind, value = _named_by(_item_at(place), identity, item)
    return kind, json_token(value)


def _item_at(place: Place) -> Place:
    return item_place(place, AtStep(0))


def _profile_index(place: Place, items: list[Json]) -> Mapping[Hashable, Json] | None:
    identity = _identity(place)
    if identity is None:
        return None
    index: dict[Hashable, Json] = {}
    for item in items:
        index.setdefault(_name_token(place, identity, item), item)
    return index


def _paired(
    place: Place, index: Mapping[Hashable, Json] | None, edge_item: Json
) -> Value:
    identity = _identity(place)
    if index is None or identity is None:
        return ABSENT
    return index.get(_name_token(place, identity, edge_item), ABSENT)


def returning_items(
    place: Place, before: list[Json], after: list[Json], profile: Value
) -> list[Json]:
    """The items of *before* that *after* drops and the profile list *profile* holds."""
    if not is_list(profile):
        return []
    held, kept = _profile_index(place, profile), _profile_index(place, after)
    return [
        item
        for item in before
        if not isinstance(_paired(place, held, item), Absent)
        and isinstance(_paired(place, kept, item), Absent)
    ]


def _item(
    place: Place, profile: list[Json], step: Step, edge_item: Json | None, scope: Scope
) -> Value:
    if edge_item is not None:
        return _paired(place, _profile_index(place, profile), edge_item)
    if isinstance(step, ItemStep):
        index = index_of(place, profile, step.key, scope)
        return ABSENT if index is None else profile[index]
    return ABSENT


def _field_value(place: Place, profile: dict[str, Json], wire: str) -> Value:
    field = place.node.by_key(wire) if isinstance(place.node, Object) else None
    return profile.get(wire, ABSENT) if field is None else field.held_value(profile)


def profile_counterpart(
    place: Place, profile: Value, step: Step, edge_item: Json | None, scope: Scope
) -> Value:
    return copy_json(counterpart(place, profile, step, edge_item, scope))


def counterpart(
    place: Place, profile: Value, step: Step, edge_item: Json | None, scope: Scope
) -> Value:
    """The profile's value below *step*, shared with *profile*, not copied."""
    if isinstance(profile, Absent):
        return ABSENT
    chosen = variant(place, profile) or place
    match step:
        case FieldStep(wire) if is_dict(profile):
            return _field_value(chosen, profile, wire)
        case EntryStep(key) if is_dict(profile):
            return profile.get(str(key), ABSENT)
        case ItemStep() | AtStep() if is_list(profile) and isinstance(
            chosen.node, List
        ):
            return _item(chosen, profile, step, edge_item, scope)
        case _:
            return ABSENT


def without_markers(here: Place, value: Json) -> Json:
    """*value* without the markers the reading sets, at any depth."""
    return _without_flags(here, value, is_marker)


def without_layer_flags(here: Place, value: Json) -> Json:
    """*value* without markers or selectors, at any depth."""
    return _without_flags(here, value, lambda _: True)


def _without_flags(here: Place, value: Json, drops: Callable[[Field], bool]) -> Json:
    chosen = variant(here, value)
    node = None if chosen is None else chosen.node
    if chosen is None:
        return value
    if isinstance(node, List) and is_list(value):
        return [
            _without_flags(item_place(chosen, AtStep(i)), item, drops)
            for i, item in enumerate(value)
        ]
    if isinstance(node, Map) and is_dict(value):
        return {
            k: _without_flags(entry_place(chosen, k), v, drops)
            for k, v in value.items()
        }
    if not isinstance(node, Object) or not is_dict(value):
        return value
    flags = {f.wire for f in flag_fields(node) if drops(f)}
    kept = {k: v for k, v in value.items() if k not in flags}
    for key, child in object_children(chosen, kept):
        kept[key] = _without_flags(child, kept[key], drops)
    return kept


def holds_flags(here: Place, value: Json) -> bool:
    chosen = variant(here, value)
    node = None if chosen is None else chosen.node
    if chosen is None or not isinstance(value, dict | list):
        return False
    if isinstance(node, List):
        items = value if is_list(value) else list(value.values())
        return any(
            holds_flags(item_place(chosen, AtStep(i)), item)
            for i, item in enumerate(items)
        )
    if isinstance(node, Map) and is_dict(value):
        return any(holds_flags(entry_place(chosen, k), v) for k, v in value.items())
    if not isinstance(node, Object) or not is_dict(value):
        return False
    return bool(flag_fields(node)) or any(
        holds_flags(child, value[key]) for key, child in object_children(chosen, value)
    )


def with_defaults(
    obj: Object, result: dict[str, Json], scope: Scope, *, sections: bool = False
) -> dict[str, Json] | None:
    """*result* with its layer's defaults; a default section only when *sections*."""
    if is_layered(obj.cls):
        return None
    filled = dict(result)
    for named in obj.fields:
        default = layer_default(named, scope)
        if is_dict(default) and not sections:
            continue
        if named.held_key(filled) is None and not isinstance(default, Absent):
            filled[named.wire] = copy_json(default)
    return filled if len(filled) > len(result) else None


def fills(here: Place, value: Json, scope: Scope) -> bool:
    chosen = variant(here, value)
    node = None if chosen is None else chosen.node
    if chosen is None:
        return False
    if isinstance(node, List) and is_list(value):
        return any(
            fills(item_place(chosen, AtStep(i)), item, scope)
            for i, item in enumerate(value)
        )
    if isinstance(node, Map) and is_dict(value):
        return any(fills(entry_place(chosen, k), v, scope) for k, v in value.items())
    if not isinstance(node, Object) or not is_dict(value):
        return False
    if here.field is not None and with_defaults(node, value, scope) is not None:
        return True
    return any(
        fills(child, value[key], scope) for key, child in object_children(chosen, value)
    )
