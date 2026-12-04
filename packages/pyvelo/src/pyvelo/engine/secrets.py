import secrets
from typing import Final, final, override

from pyvelo.engine.annotations import Secret
from pyvelo.engine.json import Json, Value, copy_json, is_dict, is_list
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, Path
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    object_children,
    root_place,
    tuple_place,
    variant,
)
from pyvelo.engine.schema import Field, List, Map, Node, Object, Tuple, Union

MASK: Final = "***"
REFERENCE: Final = "_secret"
ENCRYPTED: Final = "{ENCRYPTED}"


@final
class SecretProvider:
    """Secrets a caller gave, held in memory by key so no document holds one."""

    __slots__ = ("_values",)

    def __init__(self) -> None:
        """Hold no secret yet."""
        self._values: dict[str, str] = {}

    @override
    def __repr__(self) -> str:
        """Name the provider and how many secrets it holds, never one of them."""
        return f"SecretProvider({len(self._values)} held)"

    def __contains__(self, key: object) -> bool:
        """Whether *key* is one this provider gave."""
        return key in self._values

    def put(self, value: str) -> str:
        """Hold *value* and give the new key that stands for it."""
        key = secrets.token_hex(8)
        self._values[key] = value
        return key

    def value(self, key: str) -> str:
        """The secret *key* stands for."""
        return self._values[key]


def reference(key: str) -> Json:
    return {REFERENCE: key}


def is_reference(value: Value) -> bool:
    return is_dict(value) and len(value) == 1 and isinstance(value.get(REFERENCE), str)


def reference_key(value: Value) -> str | None:
    if is_dict(value) and is_reference(value):
        return str(value[REFERENCE])
    return None


def filled(payload: Json, marked: Json, provider: SecretProvider) -> Json:
    """*payload* with each reference *marked* as a secret replaced by its value."""
    key = reference_key(payload)
    if key is not None and is_mask(marked) and key in provider:
        return provider.value(key)
    if is_dict(payload):
        below = marked if is_dict(marked) else {}
        return {
            name: filled(item, below.get(name), provider)
            for name, item in payload.items()
        }
    if is_list(payload):
        held = marked if is_list(marked) and len(marked) == len(payload) else None
        return [
            filled(item, None if held is None else held[index], provider)
            for index, item in enumerate(payload)
        ]
    return payload


def _literals(value: Json, marked: Json, path: Path, found: list[Path]) -> None:
    if is_dict(value) and is_dict(marked):
        for key, item in value.items():
            _literals(item, marked.get(key), path.child(FieldStep(key)), found)
    elif is_list(value) and is_list(marked) and len(value) == len(marked):
        for index, item in enumerate(value):
            _literals(item, marked[index], path.child(AtStep(index)), found)
    elif (
        is_mask(marked)
        and not (is_mask(value) or is_reference(value))
        and value not in (None, "")
        and not (isinstance(value, str) and value.startswith(ENCRYPTED))
    ):
        found.append(path)


def literals(root: Object, document: Json, scope: Scope) -> tuple[Path, ...]:
    """Where *document* states a secret's value, not a mask or a reference."""
    found: list[Path] = []
    _literals(document, masked(root, document, scope), Path(()), found)
    return tuple(found)


def unreferenced(value: Json) -> Json:
    if is_reference(value):
        return MASK
    if is_dict(value):
        return {name: unreferenced(item) for name, item in value.items()}
    if is_list(value):
        return [unreferenced(item) for item in value]
    return value


def restored(stored: Json, sent: Json) -> Json:
    """*stored* with the reference *sent* held at each place the VCO stored a value."""
    if is_reference(sent):
        return stored if stored is None else copy_json(sent)
    if is_dict(sent) and is_dict(stored):
        return {
            name: restored(item, sent[name]) if name in sent else item
            for name, item in stored.items()
        }
    if is_list(sent) and is_list(stored) and len(sent) == len(stored):
        return [restored(item, held) for item, held in zip(stored, sent, strict=True)]
    return stored


def is_secret(field: Field | None) -> bool:
    return field is not None and field.annotation(Secret) is not None


def is_mask(value: Value) -> bool:
    return isinstance(value, str) and value == MASK


def _walk(place: Place, value: Json) -> Json:
    if is_secret(place.field) and value is not None:
        return MASK
    chosen = variant(place, value)
    if is_list(value) and _objects(place.node) and not _fits_list(chosen):
        return [
            _walk(Place(place.path.child(AtStep(index)), place.node, None), item)
            for index, item in enumerate(value)
        ]
    return copy_json(value) if chosen is None else _below(chosen, value)


def _fits_list(chosen: Place | None) -> bool:
    return chosen is not None and not isinstance(chosen.node, Object)


def _objects(node: Node) -> tuple[Object, ...]:
    if isinstance(node, Object):
        return (node,)
    if isinstance(node, Union):
        return tuple(v for v in node.variants if isinstance(v, Object))
    return ()


def _both_ways(path: Path, node: Node, value: Json) -> Json:
    if is_list(value):
        return [
            _both_ways(path.child(AtStep(index)), node, item)
            for index, item in enumerate(value)
        ]
    if not is_dict(value):
        return _walk(Place(path, node, None), value)
    entries = {
        key: _walk(Place(path.child(EntryStep(key)), node, None), item)
        for key, item in value.items()
    }
    return _walk(Place(path, node, None), entries)


def _entry(chosen: Place, node: Map, key: str, item: Json) -> Json:
    out = _walk(entry_place(chosen, key), item)
    if is_dict(item) or item is None:
        return out
    for obj in _objects(node.value):
        field = obj.by_key(key)
        if field is not None:
            out = _walk(field_place(Place(chosen.path, obj, None), field), out)
    return out


def _list(chosen: Place, value: list[Json]) -> Json:
    return [
        _walk(item_place(chosen, AtStep(index)), item)
        for index, item in enumerate(value)
    ]


def _map(chosen: Place, node: Map, value: Json) -> Json:
    if is_dict(value):
        return {key: _entry(chosen, node, key, item) for key, item in value.items()}
    if is_list(value):
        return [
            _both_ways(chosen.path.child(AtStep(index)), node.value, item)
            for index, item in enumerate(value)
        ]
    return copy_json(value)


def _below(chosen: Place, value: Json) -> Json:
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        return {
            key: _walk(child, value[key])
            for key, child in object_children(chosen, value)
        }
    if isinstance(node, List):
        if is_list(value):
            return _list(chosen, value)
        return _both_ways(chosen.path, node.item, value)
    if isinstance(node, Tuple) and is_list(value):
        return [
            _walk(tuple_place(chosen, index), item)
            if index < len(node.items)
            else copy_json(item)
            for index, item in enumerate(value)
        ]
    if isinstance(node, Map):
        return _map(chosen, node, value)
    return copy_json(value)


def masked(root: Object, value: Json, scope: Scope) -> Json:
    del scope
    return _walk(root_place(root), value)
