import hmac
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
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


@final
class Token:
    """A keyed digest of a secret, comparable but not reversible."""

    __slots__ = ("_digest",)

    def __init__(self, digest: bytes) -> None:
        self._digest = digest

    @override
    def __eq__(self, other: object) -> bool:
        return isinstance(other, Token) and hmac.compare_digest(
            self._digest, other._digest
        )

    @override
    def __hash__(self) -> int:
        return hash(self._digest)

    @override
    def __repr__(self) -> str:
        return "Token(\u2026)"


@dataclass(frozen=True, slots=True)
class SecretCounts:
    asks: int
    decrypts: int


@final
class SecretRun:
    """Compares provider secrets with stored ones, asking and decrypting each once."""

    __slots__ = (
        "_asks",
        "_decrypt",
        "_decrypts",
        "_missing",
        "_pending_ciphertexts",
        "_pending_keys",
        "_provider",
        "_run_key",
        "_tokens",
        "_unreadable",
        "_values",
    )

    def __init__(self, provider: SecretProvider, decrypt: Decrypt | None) -> None:
        self._provider = provider
        self._decrypt = decrypt
        self._run_key = secrets.token_bytes(32)
        self._values: dict[str, str] = {}
        self._tokens: dict[str, Token] = {}
        self._missing: set[str] = set()
        self._unreadable: set[str] = set()
        self._pending_keys: set[str] = set()
        self._pending_ciphertexts: set[str] = set()
        self._asks = 0
        self._decrypts = 0

    @override
    def __repr__(self) -> str:
        return f"SecretRun({self._asks} asks, {self._decrypts} decrypts)"

    @property
    def counts(self) -> SecretCounts:
        """How many provider asks and decrypts this run made."""
        return SecretCounts(asks=self._asks, decrypts=self._decrypts)

    def _token(self, plain: str) -> Token:
        return Token(hmac.new(self._run_key, plain.encode(), "sha256").digest())

    def _asked(self, key: str) -> bool:
        return key in self._values or key in self._missing

    def same(self, key: str, stored: Value) -> bool:
        """Whether the provider's secret for *key* equals *stored*."""
        waiting = False
        if not self._asked(key):
            self._pending_keys.add(key)
            waiting = True
        if stored is None or stored == "" or isinstance(stored, Absent):
            return False
        text = stored if isinstance(stored, str) else str(stored)
        cipher = is_encrypted(stored)
        if cipher and text not in self._tokens and text not in self._unreadable:
            self._pending_ciphertexts.add(text)
            waiting = True
        if waiting or key in self._missing or text in self._unreadable:
            return False
        theirs = self._tokens[text] if cipher else self._token(text)
        return self._token(self._values[key]) == theirs

    def missing(self, key: str) -> bool:
        """Whether the provider gave no answer for *key*."""
        return key in self._missing

    def unreadable(self, key: str, stored: Value) -> bool:
        """Whether the VCO would not decrypt *stored*."""
        del key
        return isinstance(stored, str) and stored in self._unreadable

    def value(self, key: str) -> str:
        """The provider's answer for *key*; KeyError when not resolved."""
        return self._values[key]

    def has_value(self, key: str) -> bool:
        """Whether value() answers for *key*."""
        return key in self._values

    async def _decrypted(self, ciphertext: str) -> Token | None:
        if self._decrypt is None:
            return None
        self._decrypts += 1
        try:
            return self._token(await self._decrypt(ciphertext))
        except DecryptRefused:
            return None

    async def resolve(self) -> bool:
        """Answer what same() noted; whether anything new was learned."""
        keys, ciphertexts = self._pending_keys, self._pending_ciphertexts
        self._pending_keys, self._pending_ciphertexts = set(), set()
        for key in sorted(keys):
            self._asks += 1
            try:
                answer = await self._provider.value(key)
            except ProviderFailed:
                answer = None
            if answer is None:
                self._missing.add(key)
            else:
                self._values[key] = answer
        for ciphertext in sorted(ciphertexts):
            token = await self._decrypted(ciphertext)
            if token is None:
                self._unreadable.add(ciphertext)
            else:
                self._tokens[ciphertext] = token
        return bool(keys or ciphertexts)

    async def confirmed(self, key: str, stored: Value) -> bool:
        """Whether *stored* is the secret for *key*; plain text is not decrypted."""
        if stored is None or isinstance(stored, Absent) or key not in self._values:
            return False
        if is_dict(stored) or is_list(stored):
            return False
        text = stored if isinstance(stored, str) else str(stored)
        token = await self._decrypted(text) if is_encrypted(text) else self._token(text)
        return token is not None and token == self._token(self._values[key])

    async def equivalent_ciphertexts(self, left: str, right: str) -> bool:
        """Compare two encrypted values through the decoder's run-local tokens."""
        if not is_encrypted(left) or not is_encrypted(right):
            return False
        for text in (left, right):
            if text in self._unreadable:
                return False
            if text not in self._tokens:
                token = await self._decrypted(text)
                if token is None:
                    self._unreadable.add(text)
                    return False
                self._tokens[text] = token
        return self._tokens[left] == self._tokens[right]


def reference(key: str) -> Json:
    return {REFERENCE: key}


def is_reference(value: Value) -> bool:
    return is_dict(value) and len(value) == 1 and isinstance(value.get(REFERENCE), str)


def reference_key(value: Value) -> str | None:
    if is_dict(value) and is_reference(value):
        return str(value[REFERENCE])
    return None


def filled(payload: Json, marked: Json, run: SecretRun) -> Json:
    """*payload* with each reference *marked* as a secret replaced by its value."""
    key = reference_key(payload)
    if key is not None and is_mask(marked) and run.has_value(key):
        return run.value(key)
    if is_mask(marked) and is_list(payload):
        return [filled(item, MASK, run) for item in payload]
    if is_dict(payload):
        below = marked if is_dict(marked) else {}
        return {
            name: filled(item, below.get(name), run) for name, item in payload.items()
        }
    if is_list(payload):
        held = marked if is_list(marked) and len(marked) == len(payload) else None
        return [
            filled(item, None if held is None else held[index], run)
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


def reference_keys(value: Json) -> tuple[str, ...]:
    """The key of each reference in *value*."""
    found: list[_Held] = []
    _references(value, (), found)
    return tuple(key for _, held in found if (key := reference_key(held)) is not None)


async def confirmed_held(
    root: Object, stored: Json, sent: Json, scope: Scope, run: SecretRun
) -> Json:
    """*stored* with each reference *sent* holds put back where the VCO confirms it."""
    found: list[_Held] = []
    _references(sent, (), found)
    if not found:
        return stored
    sent_at, stored_at = Locator(root, sent, scope), Locator(root, stored, scope)
    held: list[Edit] = []
    for steps, value in found:
        key = reference_key(value)
        path = _keyed(sent_at, steps, scope)
        before = stored_at.value_at(path)
        if (
            key is not None
            and not isinstance(before, Absent)
            and await run.confirmed(key, before)
        ):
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


def _masked(value: Json) -> Json:
    """*value* masked, unless it is empty and so holds no secret."""
    return value if value in ("", []) else MASK


def _walk(place: Place, value: Json) -> Json:
    if is_secret(place.field) and value is not None:
        return _masked(value)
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


def masked_at(place: Place, value: Value, *, secret: bool = False) -> Value:
    """*value* at *place* with each secret in it masked; all of it when *secret*."""
    if isinstance(value, Absent) or value is None:
        return value
    if secret:
        return _masked(value)
    return _walk(place, value)
