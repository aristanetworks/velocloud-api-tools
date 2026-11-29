from pyvelo.engine import layers, legacy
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
    List,
    Map,
    Object,
    Tuple,
)
from pyvelo.engine.secrets import masked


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
