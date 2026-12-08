from dataclasses import dataclass, replace
from typing import cast

from pyvelo.engine import choices, layers
from pyvelo.engine.annotations import NewItemId
from pyvelo.engine.derive import with_row_values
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
from pyvelo.engine.names import NameLookup
from pyvelo.engine.normalize import (
    identity_id_field,
    is_owned,
)
from pyvelo.engine.pairing import (
    ListKeys,
    key_fields,
    read_attr,
)
from pyvelo.engine.paths import (
    AtStep,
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
    object_children,
    root_place,
    tuple_place,
)
from pyvelo.engine.places import variant as place_variant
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
from pyvelo.engine.templates import switch_path, template_of

type _Held = tuple[frozenset[Path], frozenset[Path]]


def _key_paths(place: Place, item: Path) -> frozenset[Path]:
    chains = key_fields(place) or ()
    return frozenset(
        Path((*item.steps, *(FieldStep(f.wire) for f in chain[: depth + 1])))
        for chain in chains
        for depth in range(len(chain))
    )


def _identity_paths(place: Place, at: Place, item: Json) -> frozenset[Path]:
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


def _taken(place: Place, at: Place, item: Json, scope: Scope) -> frozenset[Path]:
    """What an inheriting edge item takes from its profile copy, left out of export."""
    return profile_taken(at, item, scope) - _identity_paths(place, at, item)


def profile_taken(place: Place, value: Json, scope: Scope) -> frozenset[Path]:
    """The paths an export leaves out of an edge object its profile copy gives."""
    if place.field is not None:
        return taken_section_paths(place, value, scope)
    chosen = place_variant(place, value)
    if (
        scope.layer != "edge"
        or chosen is None
        or not isinstance(chosen.node, Object)
        or not is_dict(value)
        or not layers.inherits_item(chosen.node, value)
    ):
        return frozenset()
    return frozenset(layers.taken_from_profile(chosen, value, scope))


def _named_item(
    place: Place,
    step: AtStep | ItemStep,
    item: Json,
    scope: Scope,
    held: _Held,
) -> Json:
    kept, left = held
    at = item_place(place, step)
    return _named(
        at,
        item,
        scope,
        (kept | _key_paths(place, at.path), left | _taken(place, at, item, scope)),
        ABSENT,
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
    if layers.runs_local(here, value):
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
    obj = cast("Object", place.node)
    paths: set[Path] = set()
    for steps in giving.omit:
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


def _reads_the_same(within: _Within, child: Place, shown: Json, scope: Scope) -> bool:
    named = cast("Field", child.field)
    if (
        named.annotation(NewItemId) is not None
        or layers.refused_at(child, scope) is not None
    ):
        return False
    found = baseline(within.obj, named, within.template, scope)
    if found.kind == "inherit":
        return False
    stored = named.held_value(within.value)
    chosen = place_variant(child, stored) if is_dict(stored) else None
    if chosen is not None and isinstance(chosen.node, Object):
        return shown == {}
    return found.kind == "value" and same_json(stored, found.value)


def _leaf_reads_the_same(within: _Within, steps: tuple[str, ...], scope: Scope) -> bool:
    here, held, below = within.place, cast("Json", within.value), within.template
    for index, step in enumerate(steps):
        obj = here.node
        found = obj.by_key(step) if isinstance(obj, Object) else None
        if found is None or not is_dict(held):
            return False
        stored = found.held_value(held)
        if index == len(steps) - 1:
            if isinstance(stored, Absent):
                return True
            if found.annotation(NewItemId) is not None:
                return False
            fell = baseline(cast("Object", obj), found, below, scope)
            return fell.kind == "value" and same_json(stored, fell.value)
        objects = node_objects(found.node)
        if len(objects) != 1:
            return False
        here = Place(field_place(here, found).path, objects[0], found)
        held = {} if isinstance(stored, Absent) else stored
        below = found.held_value(below) if is_dict(below) else ABSENT
    return False


def _kept_picks(
    within: _Within, scope: Scope, giving: choices.Giving
) -> choices.Giving:
    picks = {
        name: pick
        for name, pick in giving.picks.items()
        if name not in giving.sets
        or not all(
            _leaf_reads_the_same(within, steps, scope) for steps in giving.sets[name]
        )
    }
    return replace(giving, picks=picks)


def _named_list(
    place: Place,
    value: list[Json],
    scope: Scope,
    held: _Held,
) -> list[Json]:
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
    shown: list[Json] = []
    for index, item in enumerate(value):
        step = AtStep(index) if keys is None else keys.step(value, index)
        left = frozenset(omissions.get(step, ()))
        shown.append(_named_item(place, step, item, scope, (kept, left)))
    return shown


def _named_object(within: _Within, scope: Scope, held: _Held) -> Json:
    kept, outside = held
    place, node, value = within.place, within.obj, within.value
    own = template_of(place, scope, value)
    if own is not None:
        within = replace(within, template=own)
    switch = switch_path(place, scope, value)
    if switch is not None:
        kept |= {switch}
    derived = derived_flags(place, node, scope)
    flags = {f.wire for f in layers.flag_fields(node)}
    giving = choices.exported(place, scope, value)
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
        ):
            template = within.template
            below = child.field.held_value(template) if is_dict(template) else ABSENT
            shown = _named(child, value[key], scope, (kept, left), below)
            if (child.path in above and shown == {}) or (
                child.path not in kept
                and child.field.wire not in flags
                and _reads_the_same(within, child, shown, scope)
            ):
                continue
            out[child.field.attr] = shown
    for flag in inheriting_flags(place, node, value, scope):
        out[flag] = False
    return choices.shown_with(node, out, _kept_picks(within, scope, giving))


def _named(
    place: Place,
    value: Json,
    scope: Scope,
    held: _Held,
    template: Value,
) -> Json:
    kept, outside = held
    chosen = place_variant(place, value)
    if chosen is None:
        return copy_json(value)
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        return _named_object(_Within(chosen, node, value, template), scope, held)
    if isinstance(node, List) and is_list(value):
        return _named_list(chosen, value, scope, held)
    if isinstance(node, Tuple) and is_list(value):
        return [
            _named(tuple_place(chosen, index), item, scope, (kept, outside), ABSENT)
            if index < len(node.items)
            else copy_json(item)
            for index, item in enumerate(value)
        ]
    if isinstance(node, Map) and is_dict(value):
        return {
            key: _named(entry_place(chosen, key), item, scope, (kept, outside), ABSENT)
            for key, item in value.items()
        }
    return copy_json(value)


def named(
    root: Object, value: Json, scope: Scope, *, names: NameLookup | None = None
) -> Json:
    """*value* as a complete document stating only what its fallbacks do not give."""
    del names
    body = _named(
        root_place(root),
        masked(root, with_row_values(root, value, {}, None, scope.layer), scope),
        scope,
        (frozenset(), frozenset()),
        ABSENT,
    )
    return {"_form": "complete", **body} if is_dict(body) else body
