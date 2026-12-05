import secrets
from collections.abc import Awaitable, Callable
from typing import Final, Protocol, final, override

from pyvelo.engine.annotations import Secret
from pyvelo.engine.diff import Edit, Locator, Set, apply
from pyvelo.engine.json import Absent, Json, Value, copy_json, is_dict, is_list
from pyvelo.engine.pairing import key_of
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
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

type _Held = tuple[tuple[Step, ...], Json]
type Decrypt = Callable[[str], Awaitable[str]]


class DecryptRefused(Exception):  # noqa: N818 - name fixed by the interface
    """The VCO refused to decrypt a stored secret."""

    def __init__(self) -> None:
        super().__init__("the VCO refused to decrypt a stored secret")


class ProviderFailed(Exception):  # noqa: N818 - name fixed by the interface
    """A secret provider could not answer for a key."""

    def __init__(self, key: str, status: int | None = None) -> None:
        self.key: str = key
        self.status: int | None = status
        text = f"the secret provider failed for key {key!r}"
        if status is not None:
            text += f" (exit {status})"
        super().__init__(text)


class SecretProvider(Protocol):
    """Answers a secret by key, or None when it has none."""

    async def value(self, key: str) -> str | None: ...


@final
class HeldSecrets:
    """Secrets a caller gave, held in memory by key so no document holds one."""

    __slots__ = ("_values",)

    def __init__(self) -> None:
        """Hold no secret yet."""
        self._values: dict[str, Json] = {}

    @override
    def __repr__(self) -> str:
        """Name the provider and how many secrets it holds, never one of them."""
        return f"HeldSecrets({len(self._values)} held)"

    def __contains__(self, key: object) -> bool:
        """Whether *key* is one this provider gave."""
        return key in self._values

    def put(self, value: Json) -> str:
        """Hold *value* and give the new key that stands for it."""
        key = secrets.token_hex(8)
        self._values[key] = value
        return key

    def value(self, key: str) -> Json:
        """The secret *key* stands for."""
        return self._values[key]

    async def answer(self, key: str) -> str | None:
        """The text of the secret *key* stands for, or None when it is not held."""
        if key not in self._values:
            return None
        held = self._values[key]
        return held if isinstance(held, str) else str(held)


@final
class _HeldProvider:
    __slots__ = ("_held",)

    def __init__(self, held: HeldSecrets) -> None:
        self._held = held

    async def value(self, key: str) -> str | None:
        """What the held secrets answer for *key*."""
        return await self._held.answer(key)


def as_provider(held: HeldSecrets) -> SecretProvider:
    """*held* as a provider."""
    return _HeldProvider(held)


@final
class ChainProvider:
    """Asks each provider in order and gives the first answer."""

    __slots__ = ("_providers",)

    def __init__(self, *providers: SecretProvider) -> None:
        self._providers = providers

    async def value(self, key: str) -> str | None:
        """The first answer any provider gives for *key*."""
        for provider in self._providers:
            answer = await provider.value(key)
            if answer is not None:
                return answer
        return None


def reference(key: str) -> Json:
    return {REFERENCE: key}


def is_reference(value: Value) -> bool:
    return is_dict(value) and len(value) == 1 and isinstance(value.get(REFERENCE), str)


def reference_key(value: Value) -> str | None:
    if is_dict(value) and is_reference(value):
        return str(value[REFERENCE])
    return None


def filled(payload: Json, marked: Json, provider: HeldSecrets) -> Json:
    """*payload* with each reference *marked* as a secret replaced by its value."""
    key = reference_key(payload)
    if key is not None and is_mask(marked) and key in provider:
        return provider.value(key)
    if is_mask(marked) and is_list(payload):
        return [filled(item, MASK, provider) for item in payload]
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


def unreferenced(value: Json) -> Json:
    if is_reference(value):
        return MASK
    if is_dict(value):
        return {name: unreferenced(item) for name, item in value.items()}
    if is_list(value):
        return [unreferenced(item) for item in value]
    return value


def _references(value: Json, steps: tuple[Step, ...], found: list[_Held]) -> None:
    if is_reference(value):
        found.append((steps, value))
    elif is_dict(value):
        for name, item in value.items():
            _references(item, (*steps, FieldStep(name)), found)
    elif is_list(value):
        for index, item in enumerate(value):
            _references(item, (*steps, AtStep(index)), found)


def _keyed(sent: Locator, steps: tuple[Step, ...], scope: Scope) -> Path:
    named: list[Step] = []
    for depth, step in enumerate(steps):
        place = sent.place_at(Path(tuple(named)))
        node = None if place is None else place.node
        if isinstance(step, FieldStep) and isinstance(node, Map):
            named.append(EntryStep(step.wire))
        elif isinstance(step, AtStep) and place is not None and isinstance(node, List):
            item = sent.value_at(Path(steps[: depth + 1]))
            key = None if isinstance(item, Absent) else key_of(place, item, scope)
            named.append(step if key is None else ItemStep(key))
        else:
            named.append(step)
    return Path(tuple(named))


def restored(root: Object, stored: Json, sent: Json, scope: Scope) -> Json:
    """*stored* with each reference *sent* holds put at its item where a value is."""
    found: list[_Held] = []
    _references(sent, (), found)
    if not found:
        return stored
    sent_at, stored_at = Locator(root, sent, scope), Locator(root, stored, scope)
    held: list[Edit] = []
    for steps, value in found:
        path = _keyed(sent_at, steps, scope)
        before = stored_at.value_at(path)
        if not isinstance(before, Absent) and before is not None:
            held.append(Set(path, before, value))
    return apply(root, held, stored, scope)


def is_secret(field: Field | None) -> bool:
    return field is not None and field.annotation(Secret) is not None


def is_encrypted(value: Value) -> bool:
    return isinstance(value, str) and value.startswith(ENCRYPTED)


def is_held(value: Value) -> bool:
    """Whether a secret's *value* is one a document may state as it is."""
    if is_list(value):
        return all(is_held(item) or is_reference(item) for item in value)
    return value in (None, "") or is_mask(value) or is_encrypted(value)


def referenced(value: Json, provider: HeldSecrets) -> Json:
    """*value* with each literal secret in it held by *provider* behind a reference."""
    if is_list(value):
        return [referenced(item, provider) for item in value]
    if is_held(value) or is_reference(value):
        return value
    return reference(provider.put(value))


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
