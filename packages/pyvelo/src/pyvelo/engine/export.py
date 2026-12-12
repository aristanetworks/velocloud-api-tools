from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import cast

from pyvelo.engine import choices, layers
from pyvelo.engine.derive import with_row_values
from pyvelo.engine.diff import differs
from pyvelo.engine.fallbacks import baseline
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
from pyvelo.engine.names import NameLookup, name_of, names_of
from pyvelo.engine.normalize import (
    canon,
    document_form,
    holds_default,
    identity_id_field,
    is_new_item_id,
    is_owned,
    normalize_at,
)
from pyvelo.engine.pairing import (
    ListKeys,
    key_fields,
    pair_document,
    read_attr,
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
    item_place,
    object_children,
    root_place,
    tuple_place,
)
from pyvelo.engine.places import variant as place_variant
from pyvelo.engine.records import EXPORT_NEEDS_PROFILE, DocumentError
from pyvelo.engine.schema import (
    Field,
    Keyed,
    List,
    Map,
    Object,
    Tuple,
    node_objects,
    section_flag,
)
from pyvelo.engine.secrets import masked
from pyvelo.engine.templates import left_out_template, switch_path

type _Held = tuple[frozenset[Path], frozenset[Path]]


@dataclass(frozen=True, slots=True)
class _Walk:
    scope: Scope
    names: NameLookup | None
    whole: frozenset[Path] = frozenset()
    internal: bool = False
    own_items: frozenset[Path] = frozenset()
    new_item: bool = False

    def states_whole(self, path: Path) -> bool:
        """Whether *path* lies in a section the export states in full."""
        return any(path.steps[: len(at.steps)] == at.steps for at in self.whole)

    def states_below(self, path: Path) -> bool:
        """Whether a section the export states in full lies below *path*."""
        return any(at.steps[: len(path.steps)] == path.steps for at in self.whole)


def _key_paths(place: Place, item: Path) -> frozenset[Path]:
    chains = key_fields(place) or ()
    return frozenset(
        Path((*item.steps, *(FieldStep(f.wire) for f in chain[: depth + 1])))
        for chain in chains
        for depth in range(len(chain))
    )


def identity_paths(place: Place, at: Place, item: Json) -> frozenset[Path]:
    """The paths of the key, alternate key and ID of *item* in the list *place*."""
    identity = cast("List", place.node).identity
    if not isinstance(identity, Keyed):
        return frozenset()
    chosen = place_variant(at, item)
    id_field = (
        identity_id_field(chosen.node)
        if chosen is not None and isinstance(chosen.node, Object)
        else None
    )
    dotted = (
        *identity.key,
        *(() if identity.alt is None else (identity.alt,)),
        *(() if id_field is None else (id_field.attr,)),
    )
    found = (read_attr(at, item, d) for d in dotted)
    return frozenset(hit[0].path for hit in found if hit is not None)


def _taken(
    place: Place, at: Place, item: Json, scope: Scope, profile: Value
) -> frozenset[Path]:
    """What an inheriting edge item takes from its profile copy, left out of export."""
    return profile_taken(at, item, scope, by=profile) - identity_paths(place, at, item)


def profile_taken(
    place: Place, value: Json, scope: Scope, *, by: Value = ABSENT
) -> frozenset[Path]:
    """The paths an edge item leaves to its profile copy *by*, else by its own kind."""
    if place.field is not None:
        return taken_section_paths(place, value, scope)
    chosen = place_variant(place, value)
    if (
        scope.layer != "edge"
        or chosen is None
        or not isinstance(chosen.node, Object)
        or not is_dict(value)
        or not layers.item_flags_off(chosen.node, value)
    ):
        return frozenset()
    chooser = by if is_dict(by) else value
    return frozenset(layers.taken_from_profile(chosen, value, scope, by=chooser))


def _wire_path(
    at: Place, value: Json, wires: tuple[str, ...]
) -> tuple[Place, tuple[str, ...], Json] | None:
    here, attrs = at, list[str]()
    for wire in wires:
        chosen = place_variant(here, value)
        if chosen is None or not isinstance(chosen.node, Object) or not is_dict(value):
            return None
        field = chosen.node.by_key(wire)
        found = ABSENT if field is None else field.held_value(value)
        if field is None or isinstance(found, Absent):
            return None
        here, value = field_place(chosen, field), found
        attrs.append(field.attr)
    return here, tuple(attrs), value


def _inherit_statement(
    place: Place, at: Place, item: Json, walk: _Walk, profile: Value
) -> Json | None:
    """An edge item in the UI's inheriting form: its key, flag and own kept values."""
    chosen = place_variant(at, item)
    if (
        walk.scope.layer != "edge"
        or chosen is None
        or not is_dict(item)
        or not is_dict(profile)
    ):
        return None
    form = layers.inherit_row(chosen, item, profile, walk.scope)
    if form is None or differs(chosen, form, item, walk.scope):
        return None
    declared = layers.inherit_form(cast("Object", chosen.node))
    flag = cast("tuple[Field, tuple[str, ...]]", declared)[0]
    stated = [tuple(f.wire for f in chain) for chain in key_fields(place) or ()]
    for dotted in layers.kept_paths(cast("Object", chosen.node), profile):
        wires = tuple(dotted.split("."))
        mine = _wire_path(chosen, item, wires)
        theirs = _wire_path(chosen, profile, wires)
        if mine is not None and (theirs is None or not same_json(mine[2], theirs[2])):
            stated.append(wires)
    out: dict[str, Json] = {}
    for wires in stated:
        found = _wire_path(chosen, item, wires)
        if found is not None:
            here, attrs, value = found
            *parents, last = attrs
            holder = out
            for attr in parents:
                holder = cast("dict[str, Json]", holder.setdefault(attr, {}))
            holder[last] = _named(here, value, walk, (frozenset(), frozenset()), ABSENT)
    out[flag.attr] = False
    return out


def _named_item(  # noqa: PLR0913 (the list, the item, the walk and its profile item)
    place: Place,
    step: AtStep | ItemStep,
    item: Json,
    walk: _Walk,
    held: _Held,
    *,
    profile: Value,
    start: Value | None = None,
) -> Json:
    kept, left = held
    scope = walk.scope
    at = item_place(place, step)
    stated = _inherit_statement(place, at, item, walk, profile)
    if stated is not None:
        return stated
    taken = (
        frozenset()
        if place.path in walk.own_items
        else _taken(place, at, item, scope, profile)
    )
    return _named(
        at,
        item,
        walk,
        (kept | _key_paths(place, at.path), left | taken),
        ABSENT,
        start=start,
    )


def derived_flags(place: Place, obj: Object, scope: Scope) -> frozenset[str]:
    """The wires an export leaves out: hidden markers and an inheriting flag key."""
    flags = {f.wire for f in layers.flag_fields(obj) if layers.is_marker(f)}
    here = place.field
    key = None if here is None else layers.flag_key(here)
    if here is not None and key is not None and layers.inherits_here(here, scope):
        flags.add(key)
    return frozenset(flags)


def inheriting_flags(
    place: Place, obj: Object, value: dict[str, Json], scope: Scope
) -> tuple[str, ...]:
    """The flag attributes an export states false on an inheriting edge object."""
    if scope.layer != "edge":
        return ()
    here = place.field
    if here is None:
        if not layers.inherits_item(obj, value):
            return ()
        return tuple(f.attr for f in layers.flag_fields(obj) if not layers.is_marker(f))
    key = layers.flag_key(here)
    if key is None or not layers.inherits_here(here, scope):
        return ()
    if layers.is_local(here, value):
        return ()
    found = obj.by_key(key)
    return (key if found is None else found.attr,)


def taken_section_paths(place: Place, value: Json, scope: Scope) -> frozenset[Path]:
    """The profile-owned paths an inherited kept section leaves out."""
    field = place.field
    declared = None if field is None else section_flag(field)
    if (
        declared is None
        or not declared.keep
        or not isinstance(place.node, Object)
        or not is_dict(value)
        or not inheriting_flags(place, place.node, value, scope)
    ):
        return frozenset()
    return frozenset(layers.taken_from_profile(place, value, scope))


def unstatable_null(named: Field, value: Json, scope: Scope) -> bool:
    return value is None and layers.null_reads_as(named, scope) not in {
        "inherit",
        "null",
    }


def left_out(place: Place, giving: choices.Giving) -> frozenset[Path]:
    return _step_paths(place, giving.omit)


def _step_paths(place: Place, found: Iterable[tuple[str, ...]]) -> frozenset[Path]:
    obj = cast("Object", place.node)
    paths: set[Path] = set()
    for steps in found:
        here, node = place.path, obj
        for step in steps:
            named = node.by_key(step)
            here = here.child(FieldStep(step if named is None else named.wire))
            below = [] if named is None else node_objects(named.node)
            if len(below) == 1:
                node = below[0]
        paths.add(here)
    return frozenset(paths)


def _prefixes(paths: frozenset[Path]) -> frozenset[Path]:
    return frozenset(
        Path(path.steps[:end]) for path in paths for end in range(len(path.steps))
    )


@dataclass(frozen=True, slots=True)
class _Within:
    place: Place
    obj: Object
    value: dict[str, Json]
    template: Value
    profile: Value = ABSENT
    start: Value | None = None


def _reads_the_same(
    within: _Within,
    child: Place,
    shown: Json,
    walk: _Walk,
    held: _Held,
) -> bool:
    scope = walk.scope
    field = cast("Field", child.field)
    found = baseline(within.obj, field, within.template, scope)
    if (
        is_new_item_id(field)
        or layers.refused_at(child, scope) is not None
        or found.kind == "inherit"
    ):
        return False
    stored = field.held_value(within.value)
    if within.start is not None and (
        walk.new_item or isinstance(_below_start(within.start, field), Absent)
    ):
        return _left_out_reads_back(within, child, stored, walk)
    chosen = place_variant(child, stored) if is_dict(stored) else None
    if is_dict(stored) and chosen is not None and isinstance(chosen.node, Object):
        given = (
            field.held_value(within.template) if is_dict(within.template) else ABSENT
        )
        if found.kind == "value" and is_dict(found.value) and isinstance(given, Absent):
            return _named(child, stored, walk, held, found.value) == {} and (
                holds_default(child, stored, scope)
            )
        return found.kind != "absent" and field.node is chosen.node and shown == {}
    if isinstance(stored, Absent) or found.kind not in {"value", "absent"}:
        return False
    return (
        holds_default(child, stored, scope)
        if found.kind == "absent"
        else _same_scalar(child, stored, found.value, scope)
    )


def _left_out_reads_back(
    within: _Within, child: Place, stored: Value, walk: _Walk
) -> bool:
    """Whether leaving out a field new to the start reads back as *stored*."""
    field = cast("Field", child.field)
    if isinstance(stored, Absent) or walk.states_below(child.path):
        return False
    if walk.new_item:
        read = _new_item_baseline(within.obj, field, child, within.template, walk.scope)
    else:
        key = field.held_key(within.value) or field.wire
        return not differs(within.place, {}, {key: stored}, walk.scope)
    return not isinstance(read, Absent) and same_json(
        normalize_at(child, stored, walk.scope), normalize_at(child, read, walk.scope)
    )


def _new_item_baseline(
    obj: Object, field: Field, place: Place, template: Value, scope: Scope
) -> Value:
    """What a new item reads a left-out field as: its template or Default, filled."""
    found = baseline(obj, field, template, scope)
    if found.kind == "value":
        return copy_json(found.value)
    if found.kind != "none" or not isinstance(field.node, Object):
        return ABSENT
    node = field.node
    below = field.held_value(template) if is_dict(template) else ABSENT
    flags = {f.wire for f in layers.flag_fields(node)}
    filled: dict[str, Json] = {}
    for named in node.fields:
        there = field_place(place, named)
        if named.wire in flags or layers.refused_at(there, scope) is not None:
            continue
        value = _new_item_baseline(node, named, there, below, scope)
        if not isinstance(value, Absent):
            filled[named.wire] = value
    return filled


def _same_scalar(place: Place, stored: Json, fell: Json, scope: Scope) -> bool:
    """Whether *stored* reads as *fell*: scalars in canon form, lists as held."""
    if is_list(stored):
        return same_json(stored, fell)
    return same_json(canon(place, stored, scope), canon(place, fell, scope))


def _named_list(  # noqa: PLR0913 (the list, the walk and what lies beside it)
    place: Place,
    value: list[Json],
    walk: _Walk,
    held: _Held,
    profile: Value,
    *,
    start: Value | None,
) -> list[Json]:
    scope = walk.scope
    kept, outside = held
    at = place.path.steps
    index = len(at)
    omissions: dict[AtStep | ItemStep, list[Path]] = {}
    for path in outside:
        if len(path.steps) > index and path.steps[:index] == at:
            step = path.steps[index]
            if isinstance(step, AtStep | ItemStep):
                omissions.setdefault(step, []).append(path)
    keys = (
        ListKeys(place, value, scope)
        if any(isinstance(step, ItemStep) for step in omissions)
        else None
    )
    named_whole = [
        path
        for path in walk.whole
        if len(path.steps) > index
        and path.steps[:index] == at
        and isinstance(path.steps[index], ItemStep)
    ]
    if named_whole:
        listed = ListKeys(place, value, scope)
        where: dict[Step, AtStep] = {
            listed.step(value, i): AtStep(i) for i in range(len(value))
        }
        moved = frozenset(
            Path((*p.steps[:index], where[p.steps[index]], *p.steps[index + 1 :]))
            for p in named_whole
            if p.steps[index] in where
        )
        walk = replace(walk, whole=walk.whole | moved)
    starts = _item_starts(place, value, start, scope)
    shown: list[Json] = []
    for index, item in enumerate(value):
        step = AtStep(index) if keys is None else keys.step(value, index)
        left = frozenset(omissions.get(step, ()))
        theirs = layers.counterpart(place, profile, step, item, scope)
        shown.append(
            _named_item(
                place,
                step,
                item,
                walk
                if starts is None or index in starts
                else replace(walk, new_item=True),
                (kept, left),
                profile=theirs,
                start=None if starts is None else starts.get(index, ABSENT),
            )
        )
    return shown


def _item_starts(
    place: Place, value: list[Json], start: Value | None, scope: Scope
) -> dict[int, Json] | None:
    """The start each item is read over, paired as reading pairs them."""
    if start is None:
        return None
    if not is_list(start):
        return {}
    return {j: start[i] for i, j in pair_document(place, start, value, scope).pairs}


def _named_object(within: _Within, walk: _Walk, held: _Held) -> Json:
    scope = walk.scope
    kept, outside = held
    place, node, value = within.place, within.obj, within.value
    own = left_out_template(place, scope, value)
    if own is not None:
        within = replace(within, template=own)
    switch = switch_path(place, scope, value)
    if switch is not None:
        kept |= {switch}
    derived = derived_flags(place, node, scope)
    here = place.field
    plain = (
        layers.flag_key(here)
        if scope.layer == "profile"
        and here is not None
        and layers.inherit_removes(here)
        else None
    )
    flags = {f.wire for f in layers.flag_fields(node)} - {plain}
    giving = choices.exported(place, scope, value, within.start)
    needed = _step_paths(place, giving.keeps)
    depth = len(place.path.steps)
    kept |= needed | {p for p in _prefixes(needed) if len(p.steps) > depth}
    left = outside | left_out(place, giving) | taken_section_paths(place, value, scope)
    above = _prefixes(left)
    out: dict[str, Json] = {}
    for key, child in object_children(place, value):
        if (
            child.field is not None
            and child.field.held_key(value) == key
            and child.field.wire not in derived
            and child.path not in left
            and (child.path in kept or not is_owned(child, scope))
            and not unstatable_null(child.field, value[key], scope)
            and (
                layers.is_selector(child.field)
                or layers.refused_at(child, scope) != "layer"
            )
        ):
            template = within.template
            below = child.field.held_value(template) if is_dict(template) else ABSENT
            own = scope.layer == "edge" and layers.runs_own_items(
                node, value, child.field
            )
            theirs = (
                ABSENT
                if own
                else layers.counterpart(
                    place, within.profile, FieldStep(child.field.wire), None, scope
                )
            )
            below_walk = (
                replace(walk, own_items=walk.own_items | {child.path}) if own else walk
            )
            shown = document_form(
                child.field,
                _named(
                    child,
                    value[key],
                    below_walk,
                    (kept, left),
                    below,
                    profile=theirs,
                    start=_below_start(within.start, child.field),
                ),
            )
            if (child.path in above and shown == {}) or (
                child.path not in kept
                and child.field.wire not in flags
                and not walk.states_whole(child.path)
                and _reads_the_same(within, child, shown, walk, (kept, left))
            ):
                continue
            if shown == {} and walk.internal:
                shown = _presence_flag(child.field, value[key], scope)
            out[child.field.attr] = shown
    off = inheriting_flags(place, node, value, scope)
    if off and here is not None and layers.inherit_removes(here):
        out = {}
    for flag in off:
        out[flag] = False
    return choices.shown_with(node, out, giving)


def _presence_flag(field: Field, held: Json, scope: Scope) -> Json:
    """An edge copy held by presence and stated empty, as its flag: it reads local."""
    key = layers.flag_key(field)
    if (
        scope.layer != "edge"
        or key is None
        or not layers.inherit_removes(field)
        or not is_dict(held)
        or key not in held
    ):
        return {}
    return {key: copy_json(held[key])}


def _scalar(place: Place, value: Json, names: NameLookup | None) -> Json:
    found = names_of(place.field)
    if place.field is not None and found is not None and found.exported_by_name:
        text = name_of(place.field, value, names)
        if text is not None:
            return text
    return copy_json(value)


def _named(  # noqa: PLR0913 (the place, its value, the walk and what lies beside it)
    place: Place,
    value: Json,
    walk: _Walk,
    held: _Held,
    template: Value,
    *,
    profile: Value = ABSENT,
    start: Value | None = None,
) -> Json:
    kept, outside = held
    chosen = place_variant(place, value)
    if chosen is None:
        return copy_json(value)
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        within = _Within(chosen, node, value, template, profile, start)
        return _named_object(within, walk, held)
    if isinstance(node, List) and is_list(value):
        return _named_list(chosen, value, walk, held, profile, start=start)
    if isinstance(node, Tuple) and is_list(value):
        return [
            _named(
                tuple_place(chosen, index),
                item,
                walk,
                (kept, outside),
                ABSENT,
                start=_at_start(start, index),
            )
            if index < len(node.items)
            else copy_json(item)
            for index, item in enumerate(value)
        ]
    if isinstance(node, Map) and is_dict(value):
        return {
            key: _named(
                entry_place(chosen, key),
                item,
                walk
                if not isinstance(_entry_start(start, key), Absent)
                else replace(walk, new_item=True),
                (kept, outside),
                ABSENT,
                profile=layers.counterpart(
                    chosen, profile, EntryStep(key), None, walk.scope
                ),
                start=_entry_start(start, key),
            )
            for key, item in value.items()
        }
    return _scalar(chosen, value, walk.names)


def _below_start(start: Value | None, field: Field) -> Value | None:
    if start is None:
        return None
    return field.held_value(start) if is_dict(start) else ABSENT


def _at_start(start: Value | None, index: int) -> Value | None:
    if start is None:
        return None
    return start[index] if is_list(start) and index < len(start) else ABSENT


def _entry_start(start: Value | None, key: str) -> Value | None:
    if start is None:
        return None
    return start.get(key, ABSENT) if is_dict(start) else ABSENT


@dataclass(frozen=True, slots=True)
class Internal:
    """An export read back by the engine: secrets as held, *whole* sections in full."""

    whole: frozenset[Path]


def named(  # noqa: PLR0913 (the value, its scope and four optional readings)
    root: Object,
    value: Json,
    scope: Scope,
    *,
    names: NameLookup | None = None,
    internal: Internal | None = None,
    profile: Value = ABSENT,
    start: Json | None = None,
) -> Json:
    """*value* as a complete document read over *start*, by default over itself."""
    if (
        scope.layer == "edge"
        and isinstance(profile, Absent)
        and layers.inherits_below(root)
    ):
        raise DocumentError(Path(()), "profile_needed", {"why": EXPORT_NEEDS_PROFILE})
    rows = with_row_values(root, value, {}, None, scope.layer)
    body = _named(
        root_place(root),
        masked(root, rows, scope) if internal is None else rows,
        _Walk(scope, names)
        if internal is None
        else _Walk(scope, names, internal.whole, internal=True),
        (frozenset(), frozenset()),
        ABSENT,
        profile=profile,
        start=None
        if start is None
        else with_row_values(root, start, {}, None, scope.layer),
    )
    return {"_form": "complete", **body} if is_dict(body) else body
