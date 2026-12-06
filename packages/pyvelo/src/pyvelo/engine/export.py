from typing import cast

from pyvelo.engine import choices, layers
from pyvelo.engine.derive import with_row_values
from pyvelo.engine.json import (
    Json,
    copy_json,
    is_dict,
    is_list,
)
from pyvelo.engine.normalize import (
    is_owned,
)
from pyvelo.engine.pairing import (
    key_fields,
    read_attr,
)
from pyvelo.engine.paths import (
    AtStep,
    FieldStep,
    Path,
)
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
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
)
from pyvelo.engine.secrets import masked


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
    dotted = (*identity.key, *(() if identity.alt is None else (identity.alt,)))
    found = (read_attr(at, item, d) for d in dotted)
    return frozenset(hit[0].path for hit in found if hit is not None)


def _taken(place: Place, at: Place, item: Json, scope: Scope) -> frozenset[Path]:
    """What an inheriting edge item takes from its profile copy, left out of export."""
    chosen = place_variant(at, item)
    node = None if chosen is None else chosen.node
    if (
        scope.layer != "edge"
        or not isinstance(node, Object)
        or not is_dict(item)
        or not layers.inherits_item(node, item)
    ):
        return frozenset()
    found = {
        Path((*at.path.steps, *(FieldStep(wire) for wire in steps)))
        for steps in layers.taken_from_profile(node, item)
    }
    return frozenset(found) - _identity_paths(place, at, item)


def _named_item(
    place: Place,
    index: int,
    item: Json,
    scope: Scope,
    held: tuple[frozenset[Path], frozenset[Path]],
) -> Json:
    kept, left = held
    at = item_place(place, AtStep(index))
    return _named(
        at,
        item,
        scope,
        (kept | _key_paths(place, at.path), left | _taken(place, at, item, scope)),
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


def _unstatable_null(named: Field, value: Json, scope: Scope) -> bool:
    return value is None and layers.null_reads_as(named, scope) not in {
        "inherit",
        "null",
    }


def _left_out(place: Place, giving: choices.Giving) -> frozenset[Path]:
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


def _named(
    place: Place,
    value: Json,
    scope: Scope,
    held: tuple[frozenset[Path], frozenset[Path]],
) -> Json:
    kept, outside = held
    chosen = place_variant(place, value)
    if chosen is None:
        return copy_json(value)
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        out: dict[str, Json] = {}
        derived = derived_flags(chosen, node, scope)
        giving = choices.exported(chosen, scope, value)
        left = outside | _left_out(chosen, giving)
        above = _prefixes(left)
        for key, child in object_children(chosen, value):
            if (
                child.field is not None
                and child.field.held_key(value) == key
                and child.field.wire not in derived
                and child.path not in left
                and (child.path in kept or not is_owned(child, scope))
                and not _unstatable_null(child.field, value[key], scope)
            ):
                shown = _named(child, value[key], scope, (kept, left))
                if child.path in above and shown == {}:
                    continue
                out[child.field.attr] = shown
        for flag in inheriting_flags(chosen, node, value, scope):
            out[flag] = False
        return choices.shown_with(node, out, giving)
    if isinstance(node, List) and is_list(value):
        return [
            _named_item(chosen, index, item, scope, (kept, outside))
            for index, item in enumerate(value)
        ]
    if isinstance(node, Tuple) and is_list(value):
        return [
            _named(tuple_place(chosen, index), item, scope, (kept, outside))
            if index < len(node.items)
            else copy_json(item)
            for index, item in enumerate(value)
        ]
    if isinstance(node, Map) and is_dict(value):
        return {
            key: _named(entry_place(chosen, key), item, scope, (kept, outside))
            for key, item in value.items()
        }
    return copy_json(value)


def named(root: Object, value: Json, scope: Scope) -> Json:
    return _named(
        root_place(root),
        masked(root, with_row_values(root, value, {}, None, scope.layer), scope),
        scope,
        (frozenset(), frozenset()),
    )
