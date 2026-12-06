from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.schema import (
    Field,
    List,
    Map,
    Node,
    Object,
    Opaque,
    Tuple,
    Union,
    node_objects,
)

type Layer = Literal["edge", "profile"]


@dataclass(frozen=True, slots=True)
class Scope:
    layer: Layer | None = None
    module: str | None = None


@dataclass(frozen=True, slots=True)
class Place:
    path: Path
    node: Node
    field: Field | None


def root_place(root: Object) -> Place:
    return Place(Path(), root, None)


def opaque_place(place: Place, step: Step) -> Place:
    return Place(place.path.child(step), Opaque(), None)


def _object_of(place: Place) -> Object:
    if not isinstance(place.node, Object):
        raise TypeError(f"{type(place.node).__name__} has no fields")
    return place.node


def field_place(place: Place, field: Field) -> Place:
    return Place(place.path.child(FieldStep(field.wire)), field.node, field)


def object_children(place: Place, value: dict[str, Json]) -> list[tuple[str, Place]]:
    by_key = _object_of(place).by_wire_or_key
    children: list[tuple[str, Place]] = []
    for key in value:
        field = by_key.get(key)
        if field is None:
            children.append((key, opaque_place(place, FieldStep(key))))
        else:
            children.append((key, field_place(place, field)))
    return children


def _fits(node: Node, value: Json) -> bool:
    match node:
        case Object() | Map():
            return is_dict(value)
        case List() | Tuple():
            return is_list(value)
        case Opaque():
            return True
        case _:
            return not is_dict(value) and not is_list(value)


def _score(node: Node, value: Json) -> int:
    match node:
        case Object() if is_dict(value):
            return sum(
                1 + _score(field.node, item)
                for key, item in value.items()
                if (field := node.by_wire_or_key.get(key)) is not None
            )
        case List() if is_list(value):
            return sum(_score(node.item, item) for item in value)
        case Map() if is_dict(value):
            return sum(_score(node.value, item) for item in value.values())
        case Union():
            return max(_score(v, value) for v in node.variants)
        case _:
            return 0


def _best(candidates: Sequence[Node], value: Json) -> Node:
    return max(candidates, key=lambda node: _score(node, value))


def fits_better(node: Node, other: Node, value: Json) -> bool:
    """Whether *value* holds more keys known to *node* than to *other*."""
    return _score(node, value) > _score(other, value)


def _pick(node: Union, value: Json) -> Node | None:
    if node.tag is not None:
        index = node.tag.read(value)
        if index is None or not 0 <= index < len(node.variants):
            return None
        return node.variants[index]
    fitting = [v for v in node.variants if _fits(v, value)]
    if not fitting:
        return None
    first = fitting[0]
    if isinstance(first, Object) and is_dict(value):
        return _best([v for v in fitting if isinstance(v, Object)], value)
    if isinstance(first, List) and is_list(value):
        return _best([v for v in fitting if isinstance(v, List)], value)
    return first


def variant(place: Place, value: Json) -> Place | None:
    if not isinstance(place.node, Union):
        return place
    picked = _pick(place.node, value)
    return None if picked is None else Place(place.path, picked, place.field)


def item_place(place: Place, step: ItemStep | AtStep) -> Place:
    if not isinstance(place.node, List):
        raise TypeError(f"{type(place.node).__name__} has no items")
    return Place(place.path.child(step), place.node.item, None)


def entry_place(place: Place, key: str | int) -> Place:
    if not isinstance(place.node, Map):
        raise TypeError(f"{type(place.node).__name__} has no entries")
    return Place(place.path.child(EntryStep(key)), place.node.value, None)


def tuple_place(place: Place, index: int) -> Place:
    if not isinstance(place.node, Tuple):
        raise TypeError(f"{type(place.node).__name__} has no positions")
    return Place(place.path.child(AtStep(index)), place.node.items[index], None)


def kind_change(here: Place, value: dict[str, Json], old: Json) -> Place | None:
    """The other kind a value stated over a held object moves it to, if any."""
    node = here.node
    stored = variant(here, old) if is_dict(old) else None
    if (
        not isinstance(node, Union)
        or stored is None
        or not isinstance(stored.node, Object)
        or not is_dict(old)
    ):
        return None
    if node.tag is not None:
        picked = variant(here, {**old, **_wired(node, value)})
        if picked is not None and picked.node != stored.node:
            return picked
    other = _other_kind(node, stored.node, value, old)
    return None if other is None else Place(here.path, other, here.field)


def _wired(node: Union, value: dict[str, Json]) -> dict[str, Json]:
    wired: dict[str, Json] = {}
    for key, item in value.items():
        found = next(
            (f for v in node_objects(node) if (f := v.by_key(key)) is not None),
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


def _holds(node: Node, value: Json) -> bool:
    match node:
        case Object() if is_dict(value):
            return all(
                key.startswith("_")
                or (
                    (field := node.by_key(key)) is not None and _holds(field.node, item)
                )
                for key, item in value.items()
            )
        case List() if is_list(value):
            return all(_holds(node.item, item) for item in value)
        case Map() if is_dict(value):
            return all(
                key.startswith("_") or _holds(node.value, item)
                for key, item in value.items()
            )
        case Union():
            return any(_holds(v, value) for v in node.variants)
        case _:
            return True


def _other_kind(
    node: Union, held: Object, value: dict[str, Json], old: dict[str, Json]
) -> Object | None:
    objects = node_objects(node)
    known = {
        key: item for key, item in value.items() if any(v.by_key(key) for v in objects)
    }
    if _holds(held, known):
        return None
    found = [
        v
        for v in objects
        if v != held
        and _holds(v, known)
        and (
            node.tag is None
            or node.tag.read({**_shared(held, v, old), **_wired(node, value)})
            == node.variants.index(v)
        )
    ]
    return found[0] if len(found) == 1 else None
