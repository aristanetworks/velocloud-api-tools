# pyright: reportImportCycles=false
from dataclasses import dataclass
from typing import Literal

from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict, is_list
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.schema import Field, List, Map, Node, Object, Opaque, Tuple, Union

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


def _fields_by_key(obj: Object) -> dict[str, Field]:
    return obj.by_wire_or_key


def _object_of(place: Place) -> Object:
    if not isinstance(place.node, Object):
        raise TypeError(f"{type(place.node).__name__} has no fields")
    return place.node


def field_place(place: Place, field: Field) -> Place:
    return Place(place.path.child(FieldStep(field.wire)), field.node, field)


def object_children(place: Place, value: dict[str, Json]) -> list[tuple[str, Place]]:
    by_key = _fields_by_key(_object_of(place))
    children: list[tuple[str, Place]] = []
    for key in value:
        field = by_key.get(key)
        if field is None:
            children.append(
                (key, Place(place.path.child(FieldStep(key)), Opaque(), None))
            )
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


def _known_keys(obj: Object, value: dict[str, Json]) -> int:
    by_key = _fields_by_key(obj)
    return sum(1 for key in value if key in by_key)


def _best_object(candidates: list[Object], value: Json) -> Object:
    if not is_dict(value):
        return candidates[0]
    best = candidates[0]
    best_score = _known_keys(best, value)
    for candidate in candidates[1:]:
        score = _known_keys(candidate, value)
        if score > best_score:
            best, best_score = candidate, score
    return best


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
    if not isinstance(first, Object):
        return first
    return _best_object([v for v in fitting if isinstance(v, Object)], value)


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


def _field_value(field: Field, value: dict[str, Json]) -> Value:
    for key in (field.wire, *field.keys):
        if key in value:
            return value[key]
    return ABSENT


type _Below = tuple[Place, Value] | None


def _below_object(
    place: Place, obj: Object, value: dict[str, Json], wire: str
) -> _Below:
    field = _fields_by_key(obj).get(wire)
    if field is None:
        return _below_opaque(place, value, FieldStep(wire))
    return field_place(place, field), _field_value(field, value)


def _below_opaque(
    place: Place, value: Json, step: FieldStep | AtStep | EntryStep
) -> _Below:
    below = Place(place.path.child(step), Opaque(), None)
    match step, value:
        case FieldStep(key) | EntryStep(str() as key), dict() if key in value:
            return below, value[key]
        case EntryStep(int() as number), dict() if str(number) in value:
            return below, value[str(number)]
        case AtStep(index), list() if index < len(value):
            return below, value[index]
        case _:
            return None


def _below_map(place: Place, value: dict[str, Json], key: str | int) -> _Below:
    if str(key) not in value:
        return None
    return entry_place(place, key), value[str(key)]


def _below_position(place: Place, value: list[Json], index: int) -> _Below:
    if index >= len(value):
        return None
    match place.node:
        case List():
            return item_place(place, AtStep(index)), value[index]
        case Tuple(items) if index < len(items):
            return tuple_place(place, index), value[index]
        case _:
            return None


def _below(place: Place, value: Json, step: FieldStep | AtStep | EntryStep) -> _Below:
    match step, place.node, value:
        case _, Opaque(), _:
            return _below_opaque(place, value, step)
        case FieldStep(wire), Object() as obj, dict():
            return _below_object(place, obj, value, wire)
        case EntryStep(key), Map(), dict():
            return _below_map(place, value, key)
        case AtStep(index), List() | Tuple(), list():
            return _below_position(place, value, index)
        case _:
            return None


def _below_item(place: Place, value: Json, step: ItemStep, scope: Scope) -> _Below:
    from pyvelo.engine.pairing import index_of  # noqa: PLC0415 (pairing imports places)

    if not isinstance(place.node, List) or not is_list(value):
        return None
    index = index_of(place, value, step.key, scope)
    return None if index is None else (item_place(place, step), value[index])


def value_at(
    root: Object,
    doc: Json,
    path: Path,
    *,
    scope: Scope = Scope(),  # pyright: ignore[reportCallInDefaultInitializer] (frozen)
) -> Value:
    place = root_place(root)
    value: Value = doc
    for step in path.steps:
        if isinstance(value, Absent):
            return ABSENT
        chosen = variant(place, value)
        if chosen is None:
            return ABSENT
        found = (
            _below_item(chosen, value, step, scope)
            if isinstance(step, ItemStep)
            else _below(chosen, value, step)
        )
        if found is None:
            return ABSENT
        place, value = found
    return value
