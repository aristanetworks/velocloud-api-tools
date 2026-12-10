"""Resolver protocol, registry, and cached wrapper for name/ID resolution."""

import contextlib
import copy
import difflib
import functools
import uuid
from collections.abc import Callable, Collection, Generator
from dataclasses import dataclass, fields, is_dataclass
from typing import (
    Any,
    ClassVar,
    Protocol,
    Self,
    cast,
    final,
    overload,
    runtime_checkable,
)

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.core.fields import accessor_field
from pyvelo.core.identity import (
    IdentityKey,
    LookupRefusedError,
    ResolverNotLoadedError,
    entity_label,
    resolution_error,
)
from pyvelo.core.identity import ResolutionError as ResolutionError  # noqa: PLC0414 (public re-export)


@dataclass
class ResolverContext:
    """Scoping context passed to resolvers when loading data."""

    enterprise_id: int | None = None
    edge_id: int | None = None
    configuration_id: int | None = None


@runtime_checkable
class Resolver[IdentityT](Protocol):
    """Protocol for resolving human-friendly names to typed identity objects.

    ``IdentityT`` is the resolved identity dataclass (e.g. ``EdgeIdentity``).
    The keys a resolver accepts are the :class:`IdentityKey` classes of that
    identity (``EdgeName``, ``EdgeId``, ...).

    ``lookup`` and ``lookup_key`` answer from the loaded tables, without an
    event loop; ``resolve`` and ``resolve_key`` are their awaitable forms.
    """

    identity_type: type[IdentityT]
    requires_load: ClassVar[bool]
    """A resolver whose answers would be wrong before a load sets ``requires_load``."""

    @property
    def loaded(self) -> bool:
        """Whether ``load()`` has filled the tables."""
        ...

    def lookup(self, name: str) -> IdentityT:
        """Name -> typed identity object with all ID fields, from the loaded tables."""
        ...

    def lookup_key(self, key: IdentityKey[IdentityT]) -> IdentityT:
        """Key object -> typed identity, from the loaded tables.

        Dispatches on key type.
        """
        ...

    async def resolve(self, name: str) -> IdentityT:
        """Name -> typed identity object with all ID fields."""
        ...

    async def resolve_key(self, key: IdentityKey[IdentityT]) -> IdentityT:
        """Key object -> typed identity. Dispatches on key type."""
        ...

    async def load(self, context: ResolverContext) -> None:
        """Batch-load the full lookup table for a given context."""
        ...

    def identities(self) -> Collection[IdentityT]:
        """The identities loaded so far."""
        ...


class BaseResolver[IdentityT]:
    """Common base for resolvers that share the standard lookup structure.

    Subclasses must:
    - Set ``identity_type`` as a class attribute.
    - Implement ``lookup_key()`` to dispatch on key type, answering an ID key
      with ``_by_key()``.
    - Implement ``_load()`` to fetch entities and call ``_register()``.

    Identity types must be hashable (frozen dataclasses): ``_register()`` keys
    its tables on them.

    ``resolve()``, ``resolve_key()`` and ``load()`` are final. The first two
    return what ``lookup()`` and ``lookup_key()`` return, so a subclass
    overrides the lookups and the awaitable forms cannot disagree with them.
    ``load()`` awaits ``_load()`` and then sets ``loaded``, so every resolver
    says whether it is loaded; a ``_load()`` that raises leaves ``loaded`` as
    it was.

    A resolver whose answers would be wrong before a load (it holds every
    identity of an enterprise, not those a name asks for) sets
    ``requires_load``: until a ``load()`` has finished, ``lookup``,
    ``lookup_key`` and ``resolve`` raise ``ResolverNotLoadedError``.
    ``loaded`` is read-only; ``unloaded()`` and ``_clear()`` set it back to
    ``False``.
    """

    identity_type: type[IdentityT]  # pyright: ignore[reportUninitializedInstanceVariable]
    requires_load: ClassVar[bool] = False
    ambiguity_key: ClassVar[str] = "logical_id"
    """The identity field a caller can give instead of a shared name."""

    def __init__(self, client: VcoClientProtocol) -> None:
        """An empty resolver that loads its tables through *client*."""
        self._client: VcoClientProtocol = client
        self._loaded: bool = False
        self._by_name: dict[str, list[IdentityT]] = {}
        self._by_lower: dict[str, list[str]] = {}
        self._all: dict[IdentityT, None] = {}
        self._reverse: dict[str, dict[int | str | uuid.UUID, IdentityT]] = {}

    def lookup(self, name: str) -> IdentityT:
        """The one identity loaded under *name*, matched exactly or ignoring case."""
        self._require_loaded()
        named = self._named(name)
        if len(named) == 1:
            return named[0]
        if not named:
            raise resolution_error(self.identity_type, name, self._by_name.keys())
        candidates = [str(getattr(identity, self.ambiguity_key)) for identity in named]
        key_words = " ".join(
            "ID" if word == "id" else word for word in self.ambiguity_key.split("_")
        )
        raise ResolutionError(
            name=name,
            identity_type=self.identity_type,
            candidates=candidates,
            message=(
                f"{len(named)} {self._entity_label}s are named {name!r} "
                f"({', '.join(candidates)}); give the {key_words} of the one you "
                "mean instead of its name."
            ),
        )

    def lookup_key(self, key: IdentityKey[IdentityT]) -> IdentityT:
        """The identity *key* names; a subclass dispatches on the key's type."""
        del key
        raise NotImplementedError

    @final
    async def resolve(self, name: str) -> IdentityT:
        """The awaitable form of ``lookup``."""
        return self.lookup(name)

    @final
    async def resolve_key(self, key: IdentityKey[IdentityT]) -> IdentityT:
        """The awaitable form of ``lookup_key``."""
        return self.lookup_key(key)

    @property
    def loaded(self) -> bool:
        """Whether ``load()`` has filled the tables."""
        return self._loaded

    @final
    async def load(self, context: ResolverContext) -> None:
        """Run ``_load`` for *context*, then set ``loaded``.

        A ``_load`` that raises leaves ``loaded`` as it was.
        """
        await self._load(context)
        self._mark_loaded()

    async def _load(self, context: ResolverContext) -> None:
        """Fetch the entities of *context* and register them; a subclass does this."""
        del context
        raise NotImplementedError

    def identities(self) -> list[IdentityT]:
        """The identities loaded so far, each once, in load order."""
        return list(self._all)

    def unloaded(self) -> Self:
        """A copy of this resolver, on the same client, with nothing loaded.

        Loading the copy leaves this resolver as it was, and the other way
        round. A subclass that keeps other loaded data overrides this to give
        the copy its own, empty.
        """
        twin = copy.copy(self)
        twin._by_name = {}
        twin._by_lower = {}
        twin._all = {}
        twin._reverse = {}
        twin._loaded = False
        return twin

    def _mark_loaded(self) -> None:
        self._loaded = True

    def _register(
        self, name: str, identity: IdentityT, **reverse_keys: int | str | uuid.UUID
    ) -> None:
        """Register *identity* under *name* and under each of *reverse_keys*.

        Each reverse key is a field of the identity type.
        """
        for attr in reverse_keys:
            self._check_field(attr)
        named = self._by_name.get(name)
        if named is None:
            self._by_name[name] = [identity]
            self._by_lower.setdefault(name.lower(), []).append(name)
        elif identity not in named:
            named.append(identity)
        self._all.setdefault(identity, None)
        for attr, value in reverse_keys.items():
            self._reverse.setdefault(attr, {})[value] = identity

    def _named(self, name: str) -> list[IdentityT]:
        """The identities under *name*, else under the names it equals ignoring case."""
        exact = self._by_name.get(name)
        if exact is not None:
            return exact
        return [
            identity
            for registered in self._by_lower.get(name.lower(), ())
            for identity in self._by_name[registered]
        ]

    def _by_key(self, attribute: str, value: object) -> IdentityT:
        """The identity registered under ``attribute=value``.

        Raises ``ResolutionError`` when no loaded identity has the value, so an
        ID that is not there is told from a name that is not, and
        ``TypeError`` when *attribute* is no field of the identity type.
        """
        self._check_field(attribute)
        self._require_loaded()
        identity = self._reverse.get(attribute, {}).get(cast("Any", value))
        if identity is None:
            raise ResolutionError(
                name=str(value),
                identity_type=self.identity_type,
                candidates=[],
                message=f"No {self._entity_label} has {attribute} {value}.",
            )
        return identity

    def by_field(self, attribute: str, value: object) -> IdentityT | None:
        """The identity indexed under ``attribute=value``, else None."""
        return self._reverse.get(attribute, {}).get(cast("Any", value))

    def _check_field(self, attribute: str) -> None:
        """Raise ``TypeError`` when *attribute* is no field of the identity type.

        Only a dataclass identity type is checked.
        """
        names = _field_names(self.identity_type)
        if names is None or attribute in names:
            return
        raise TypeError(
            f"{type(self).__name__}: {self.identity_type.__name__} has no field "
            f"{attribute!r} (it has {', '.join(names)}). This is a mistake in the "
            "resolver, not an unknown ID: register and look up identities under "
            "the names of the identity's fields."
        )

    def _clear(self) -> None:
        """Clear all lookup tables before a reload."""
        self._by_name.clear()
        self._by_lower.clear()
        self._all.clear()
        self._reverse.clear()
        self._loaded = False

    def _require_loaded(self) -> None:
        """Raise ``ResolverNotLoadedError`` if this resolver is not loaded.

        That is when it needs a load and has none.
        """
        if self.requires_load and not self.loaded:
            raise ResolverNotLoadedError(self.identity_type)

    @property
    def _entity_label(self) -> str:
        return entity_label(self.identity_type)


class ResolverRegistry:
    """Registry of resolvers keyed by identity type.

    Resolvers are registered once, then the context is set when the
    configuration pipeline loads data. All lookup and resolve calls
    delegate to the registered resolver for the given identity type.
    """

    def __init__(self) -> None:
        """A registry with no resolvers and no context."""
        self._resolvers: dict[type, Resolver[Any]] = {}
        self._context: ResolverContext | None = None

    def register[T](self, resolver: Resolver[T]) -> None:
        """Register a resolver, keyed by its identity_type.

        A resolver without ``requires_load`` or ``loaded`` raises ``TypeError``:
        every lookup of the registry reads both, and would fail at the first
        lookup instead.
        """
        missing = [
            member
            for member, held in (
                ("requires_load", hasattr(type(resolver), "requires_load")),
                ("loaded", hasattr(resolver, "loaded")),
            )
            if not held
        ]
        if missing:
            raise TypeError(
                f"{type(resolver).__name__} lacks {', '.join(missing)}: a resolver "
                "has `requires_load: ClassVar[bool]`, a class attribute that is "
                "True when its answers are wrong before a load, and a read-only "
                "`loaded`, a property that says whether load() has filled its "
                "tables. The registry reads both on every lookup: subclass "
                "BaseResolver, which has them, or add them, then register it."
            )
        self._resolvers[resolver.identity_type] = resolver

    def get_resolver[R: Resolver[Any]](self, resolver_type: type[R]) -> R:
        """Look up a resolver by its concrete class (e.g. EdgeResolver)."""
        for resolver in self._resolvers.values():
            if isinstance(resolver, resolver_type):
                return resolver
        raise LookupError(f"No resolver of type {resolver_type.__name__} registered")

    def resolver_for[T](self, identity_type: type[T]) -> Resolver[T] | None:
        """The resolver registered for *identity_type*, or None when there is none."""
        return self._resolvers.get(identity_type)

    def unloaded(self) -> "ResolverRegistry":
        """A new registry holding an unloaded copy of each resolver, with no context.

        Each copy is the resolver's own ``unloaded()``. A resolver without that
        method cannot be copied, and raises ``TypeError``.
        """
        twin = ResolverRegistry()
        for resolver in self._resolvers.values():
            make_copy = cast(
                "Callable[[], Resolver[Any]] | None",
                getattr(resolver, "unloaded", None),
            )
            if make_copy is None:
                raise TypeError(
                    f"{type(resolver).__name__} has no unloaded() method, so a state "
                    "cannot be given a copy of it; add one that returns a new "
                    "resolver of the class with nothing loaded"
                )
            twin.register(make_copy())
        return twin

    def set_context(self, context: ResolverContext) -> None:
        """Set the scoping context for all resolvers.

        Replaces any previously-set context. Resolver caches are not
        invalidated automatically; callers that mix contexts within a single
        registry must use :meth:`context` instead.
        """
        self._context = context

    @contextlib.contextmanager
    def context(self, ctx: ResolverContext) -> Generator[ResolverContext]:
        """Scope the registry to a specific :class:`ResolverContext`.

        Resolvers that provide a callable ``_clear()`` have their caches
        cleared on entry and exit. Exit restores the previous context. Call
        ``load()`` with the restored context before using its cached inventory
        again. If a hook raises, the other hooks still run and the previous
        context is restored. Use this when a single :class:`ResolverRegistry`
        instance is shared across resources whose resolution scopes differ.
        """
        prev = self._context
        self._context = ctx
        entered = False
        try:
            self._clear_resolvers()
            entered = True
            yield ctx
        finally:
            self._context = prev
            if entered:
                self._clear_resolvers()

    def _clear_resolvers(self) -> None:
        failures: list[BaseException] = []
        for resolver in tuple(self._resolvers.values()):
            try:
                clear = getattr(resolver, "_clear", None)
                if callable(clear):
                    clear()
            except BaseException as failure:  # noqa: BLE001 - reraised after cleanup
                failures.append(failure)
        if len(failures) == 1:
            raise failures[0]
        if failures:
            raise BaseExceptionGroup("Failed to clear resolver caches", failures)

    @property
    def current_context(self) -> ResolverContext | None:
        """Return the currently-active resolver context (if any)."""
        return self._context

    @overload
    async def resolve[T](self, key: IdentityKey[T]) -> T: ...
    @overload
    async def resolve[T](self, key: type[T], name: str) -> T: ...

    async def resolve(self, key: Any, name: str | None = None) -> Any:
        """Resolve a name or key object to a typed identity.

        Supports two calling conventions:
          resolve(SegmentName("Global Segment"))   # key-based dispatch
          resolve(SegmentIdentity, "Global Segment")  # identity type + name
        """
        if isinstance(key, type):
            # Called as resolve(IdentityType, name).
            resolver = self._resolvers.get(key)
            if resolver is None:
                raise LookupError(f"No resolver registered for {key.__name__}")
            if name is None:
                raise TypeError("name is required when resolving by identity type")
            return await resolver.resolve(name)
        # Key-based API: resolve(SegmentName("value"))
        identity_type = type(key).identity_type
        resolver = self._resolvers.get(identity_type)
        if resolver is None:
            raise LookupError(f"No resolver registered for {identity_type.__name__}")
        return await resolver.resolve_key(key)

    @overload
    def lookup[T](self, key: IdentityKey[T]) -> T: ...
    @overload
    def lookup[T](self, key: type[T], name: str) -> T: ...

    def lookup(self, key: Any, name: str | None = None) -> Any:
        """Look up a name or key in the loaded tables, and return its identity.

        Supports the two calling conventions of ``resolve``. It needs no event
        loop: every resolver answers from tables ``load()`` filled. Raises
        ``LookupError`` when no resolver is registered for the identity type,
        ``ResolverNotLoadedError`` when the resolver needs a load and has none,
        and ``ResolutionError`` when the table holds no such name or ID.
        """
        if isinstance(key, type):
            resolver = self._resolvers.get(key)
            if resolver is None:
                raise LookupError(f"No resolver registered for {key.__name__}")
            if name is None:
                raise TypeError("name is required when looking up by identity type")
            return resolver.lookup(name)
        identity_type = type(key).identity_type
        resolver = self._resolvers.get(identity_type)
        if resolver is None:
            raise LookupError(f"No resolver registered for {identity_type.__name__}")
        return resolver.lookup_key(key)

    def lookup_by[T](
        self,
        identity_type: type[T],
        accessor: Callable[[T], object],
        value: object,
    ) -> T:
        """The first loaded identity of *identity_type* whose accessor gives *value*.

        It is the first for which ``accessor(identity) == value``.

        An accessor that reads one indexed field is answered from the index, which
        holds one identity per value, so that read suits a unique key.
        Otherwise the scan covers ``identities()``, in its order, so it finds also an
        identity whose name another shares (an Edge and a hub cluster). Raises
        ``ResolverNotLoadedError`` when no resolver is registered for the type,
        or the resolver requires a load and has none, and ``ResolutionError``
        when no loaded identity has the value.
        """
        resolver = self.resolver_for(identity_type)
        if resolver is None or (resolver.requires_load and not resolver.loaded):
            raise ResolverNotLoadedError(identity_type)
        if isinstance(resolver, BaseResolver):
            attribute = accessor_field(identity_type, accessor)
            if attribute is not None:
                indexed = resolver.by_field(attribute, value)
                if indexed is not None:
                    return indexed
        for identity in resolver.identities():
            if accessor(identity) == value:
                return identity
        raise ResolutionError(
            name=str(value),
            identity_type=identity_type,
            candidates=[],
            message=(
                f"No {entity_label(identity_type)} has the value {_value_text(value)}."
            ),
        )

    @overload
    def find[T](self, key: IdentityKey[T]) -> T | None: ...
    @overload
    def find[T](self, key: type[T], name: str) -> T | None: ...

    def find(self, key: Any, name: str | None = None) -> Any:
        """The identity ``lookup`` returns, or ``None`` where none has the name or ID.

        Supports the two calling conventions of ``lookup``:
          find(SegmentName("Global Segment"))   # key-based dispatch
          find(SegmentIdentity, "Global Segment")  # identity type + name

        ``None`` says that no loaded identity has the name or the ID, never
        that several identities share the name, and never that the lookups are
        not loaded: a resolver that is not loaded raises
        ``ResolverNotLoadedError`` before any lookup, whether or not it sets
        ``requires_load``; load it with ``resolver.load``. ``LookupError`` (no
        resolver), a ``LookupRefusedError`` and the ``ResolutionError`` for a name
        some loaded identity has are raised as ``lookup`` raises them. The name
        for an ID is the ``name`` of ``registry.find(NetworkServiceLogicalId(u))``,
        when it is not ``None``.
        """
        identity_type = self._identity_type_of(key)
        resolver = self._resolvers.get(identity_type)
        if resolver is None:
            raise LookupError(f"No resolver registered for {identity_type.__name__}")
        if not resolver.loaded:
            raise ResolverNotLoadedError(identity_type)
        try:
            return self.lookup(key) if name is None else self.lookup(key, name)
        except (ResolverNotLoadedError, LookupRefusedError):
            raise
        except ResolutionError:
            text: object = (
                name if isinstance(key, type) else getattr(key, "value", None)
            )
            if isinstance(text, str) and self._has_name(identity_type, text):
                raise
            return None

    def identities[T](self, identity_type: type[T]) -> Collection[T]:
        """The loaded identities of *identity_type*.

        Empty when no resolver is registered for the type, or its resolver
        requires a load and has none. It never raises.
        """
        resolver = self.resolver_for(identity_type)
        if resolver is None or (resolver.requires_load and not resolver.loaded):
            return ()
        return resolver.identities()

    @staticmethod
    def _identity_type_of(key: Any) -> type:
        """The identity type a ``find`` key names: the key itself, or its key type's."""
        return key if isinstance(key, type) else type(key).identity_type

    def _has_name(self, identity_type: type, name: str) -> bool:
        """Whether a loaded identity of *identity_type* has *name*, ignoring case."""
        resolver = self.resolver_for(identity_type)
        if isinstance(resolver, BaseResolver):
            return bool(cast("BaseResolver[Any]", resolver)._named(name))  # pyright: ignore[reportPrivateUsage]
        lowered = name.lower()
        return any(
            isinstance(found := getattr(identity, "name", None), str)
            and found.lower() == lowered
            for identity in self.identities(identity_type)
        )


@functools.cache
def _field_names(identity_type: type) -> tuple[str, ...] | None:
    """The field names of a dataclass *identity_type*; None for any other type."""
    if not is_dataclass(identity_type):
        return None
    return tuple(field.name for field in fields(identity_type))


def _value_text(value: object) -> str:
    """*value* as a refusal prints it: a UUID as its text, anything else as its repr."""
    return str(value) if isinstance(value, uuid.UUID) else repr(value)


def resolve_name[T](
    name: str,
    by_name: dict[str, T],
    identity_type: type,
    *,
    fuzzy: bool = False,
) -> tuple[str, T]:
    """Resolve a name of an *identity_type* on an exact or case-insensitive match.

    Returns ``(canonical_name, value)`` on success.

    Resolution order:
    1. Exact match
    2. Case-insensitive match
    3. Anything else raises ``ResolutionError`` whose ``candidates`` hold the
       close matches, else the names of *by_name* its message lists. With
       ``fuzzy=True`` a single close match is accepted instead of raising.
    """
    # 1. Exact match
    if name in by_name:
        return name, by_name[name]

    # 2. Case-insensitive match
    lower_map: dict[str, str] = {k.lower(): k for k in by_name}
    canonical = lower_map.get(name.lower())
    if canonical is not None:
        return canonical, by_name[canonical]

    # 3. Opt-in fuzzy match: accept only a single close candidate
    if fuzzy:
        suggestions = difflib.get_close_matches(
            name.lower(), lower_map.keys(), n=5, cutoff=0.6
        )
        if len(suggestions) == 1:
            matched = lower_map[suggestions[0]]
            return matched, by_name[matched]

    # No match, or a near miss that was not opted into: raise with candidates
    raise resolution_error(identity_type, name, by_name.keys())
