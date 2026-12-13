"""Tests for ResolverContext, Resolver protocol, and ResolverRegistry."""

import asyncio
import uuid
from collections.abc import Sequence
from contextlib import nullcontext
from dataclasses import dataclass
from typing import Any, ClassVar, assert_type, cast, override

import pytest
from pyvelo.client.paged import Paged
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges, GetEnterpriseEdgesItem
from pyvelo.core.fields import accessor_field
from pyvelo.core.identity import (
    EdgeId,
    EdgeIdentity,
    EdgeName,
    HubIdentity,
    HubName,
    IdentityKey,
    LinkId,
    LinkIdentity,
    LinkLogicalId,
    LookupRefusedError,
    NetworkServiceIdentity,
    ResolutionError,
    ResolverNotLoadedError,
    SegmentId,
    SegmentIdentity,
    SegmentName,
)
from pyvelo.resolvers.address_group import AddressGroupResolver
from pyvelo.resolvers.application import ApplicationResolver
from pyvelo.resolvers.base import (
    BaseResolver,
    Resolver,
    ResolverContext,
    ResolverRegistry,
)
from pyvelo.resolvers.edge import EdgeResolver
from pyvelo.resolvers.hub import HubResolver
from pyvelo.resolvers.license import LicenseResolver
from pyvelo.resolvers.link import LinkResolver
from pyvelo.resolvers.network_service import NetworkServiceResolver
from pyvelo.resolvers.profile import ProfileResolver
from pyvelo.resolvers.segment import SegmentResolver
from pyvelo.resolvers.service_group import ServiceGroupResolver
from pyvelo.testing import MockVcoClient, make_network_service_resolver

from ._type_support import SegmentResolverFactory

# ---------------------------------------------------------------------------
# Test identity types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FooIdentity:
    name: str
    id: int
    logical_id: uuid.UUID


@dataclass(frozen=True)
class BarIdentity:
    name: str
    id: int


# ---------------------------------------------------------------------------
# In-memory mock resolvers
# ---------------------------------------------------------------------------


def _no_client() -> VcoClientProtocol:
    """A client for a resolver that never calls the VCO."""
    return cast("VcoClientProtocol", cast("object", None))


@dataclass(frozen=True)
class FooName(IdentityKey[FooIdentity]):
    value: str


@dataclass(frozen=True)
class FooId(IdentityKey[FooIdentity]):
    value: int


@dataclass(frozen=True)
class BarName(IdentityKey[BarIdentity]):
    value: str


FOO = FooIdentity(name="foo", id=1, logical_id=uuid.UUID(int=1))


class MockFooResolver(BaseResolver[FooIdentity]):
    """Overrides ``lookup`` and ``lookup_key`` only, over a table ``load`` fills."""

    identity_type: type[FooIdentity] = FooIdentity

    def __init__(self) -> None:
        super().__init__(_no_client())
        self._data: dict[str, FooIdentity] = {}
        self.load_count: int = 0

    @override
    def lookup(self, name: str) -> FooIdentity:
        if name not in self._data:
            raise KeyError(f"Unknown Foo: {name!r}")
        return self._data[name]

    @override
    def lookup_key(self, key: IdentityKey[FooIdentity]) -> FooIdentity:
        match key:
            case FooName(value=name):
                return self.lookup(name)
            case FooId(value=value):
                return next(i for i in self._data.values() if i.id == value)
            case _:
                raise TypeError(f"Unsupported key type: {type(key).__name__}")

    @override
    async def _load(self, context: ResolverContext) -> None:
        _ = context
        self.load_count += 1
        self._data = {
            "alpha": FooIdentity(name="alpha", id=1, logical_id=uuid.UUID(int=1)),
            "beta": FooIdentity(name="beta", id=2, logical_id=uuid.UUID(int=2)),
        }


class MockBarResolver(BaseResolver[BarIdentity]):
    identity_type: type[BarIdentity] = BarIdentity

    def __init__(self) -> None:
        super().__init__(_no_client())
        self._data: dict[str, BarIdentity] = {}

    @override
    def lookup(self, name: str) -> BarIdentity:
        if name not in self._data:
            raise KeyError(f"Unknown Bar: {name!r}")
        return self._data[name]

    @override
    def lookup_key(self, key: IdentityKey[BarIdentity]) -> BarIdentity:
        match key:
            case BarName(value=name):
                return self.lookup(name)
            case _:
                raise TypeError(f"Unsupported key type: {type(key).__name__}")

    @override
    async def _load(self, context: ResolverContext) -> None:
        _ = context
        self._data = {
            "first": BarIdentity(name="first", id=10),
            "second": BarIdentity(name="second", id=20),
        }


class NoCopyResolver:
    """A resolver written against the protocol alone: it has no ``unloaded()``."""

    identity_type: type[BarIdentity] = BarIdentity
    requires_load: ClassVar[bool] = False
    loaded: bool = True

    def lookup(self, name: str) -> BarIdentity:
        return BarIdentity(name=name, id=1)

    def lookup_key(self, key: IdentityKey[BarIdentity]) -> BarIdentity:
        _ = key
        raise NotImplementedError

    async def resolve(self, name: str) -> BarIdentity:
        return self.lookup(name)

    async def resolve_key(self, key: IdentityKey[BarIdentity]) -> BarIdentity:
        return self.lookup_key(key)

    async def load(self, context: ResolverContext) -> None:
        _ = context

    def identities(self) -> list[BarIdentity]:
        return []


class FailingClearResolver(NoCopyResolver):
    """A protocol-only resolver that optionally fails to clear its cache."""

    fail_clear: bool = False

    def _clear(self) -> None:
        if self.fail_clear:
            raise RuntimeError("cache clear failed")


class WrongIdentityResolver(BaseResolver[FooIdentity]):
    """The type checker refuses a wrong ``identity_type``.

    One that is not the resolver's identity.
    """

    identity_type = BarIdentity  # pyright: ignore[reportAssignmentType, reportUnannotatedClassAttribute]

    @override
    async def _load(self, context: ResolverContext) -> None:
        _ = context


class CountingResolver(BaseResolver[FooIdentity]):
    """Registers ``alpha`` on each load, or fails when told to."""

    identity_type: type[FooIdentity] = FooIdentity

    def __init__(self) -> None:
        super().__init__(_no_client())
        self.fail: bool = False

    @override
    async def _load(self, context: ResolverContext) -> None:
        _ = context
        if self.fail:
            raise RuntimeError("the VCO did not answer")
        self._clear()
        self._register("alpha", FooIdentity("alpha", 1, uuid.UUID(int=1)), id=1)


class OnlyLookupsResolver(BaseResolver[FooIdentity]):
    """A resolver that defines the two lookups and nothing awaitable."""

    identity_type: type[FooIdentity] = FooIdentity

    def __init__(self) -> None:
        super().__init__(_no_client())

    @override
    def lookup(self, name: str) -> FooIdentity:
        _ = name
        return FOO

    @override
    def lookup_key(self, key: IdentityKey[FooIdentity]) -> FooIdentity:
        _ = key
        return FOO


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestResolverContext:
    def test_defaults(self) -> None:
        ctx = ResolverContext()
        assert ctx.enterprise_id is None
        assert ctx.edge_id is None
        assert ctx.configuration_id is None

    def test_with_values(self) -> None:
        ctx = ResolverContext(enterprise_id=1, edge_id=2, configuration_id=3)
        assert ctx.enterprise_id == 1
        assert ctx.edge_id == 2
        assert ctx.configuration_id == 3


class TestResolverProtocol:
    def test_mock_satisfies_protocol(self) -> None:
        resolver = MockFooResolver()
        assert isinstance(resolver, Resolver)


class TestResolverRegistry:
    @pytest.fixture
    def registry(self) -> ResolverRegistry:
        return ResolverRegistry()

    @pytest.fixture
    def foo_resolver(self) -> MockFooResolver:
        return MockFooResolver()

    @pytest.fixture
    def bar_resolver(self) -> MockBarResolver:
        return MockBarResolver()

    def test_register_and_set_context(
        self, registry: ResolverRegistry, foo_resolver: MockFooResolver
    ) -> None:
        registry.register(foo_resolver)
        ctx = ResolverContext(enterprise_id=1)
        registry.set_context(ctx)
        assert registry.current_context is ctx

    async def test_resolve(
        self, registry: ResolverRegistry, foo_resolver: MockFooResolver
    ) -> None:
        registry.register(foo_resolver)
        await foo_resolver.load(ResolverContext())
        result = await registry.resolve(FooIdentity, "alpha")
        assert result.id == 1
        assert result.logical_id == uuid.UUID(int=1)

    async def test_resolve_unknown_identity_type(
        self, registry: ResolverRegistry
    ) -> None:
        with pytest.raises(LookupError, match="No resolver registered") as caught:
            _ = await registry.resolve(FooIdentity, "anything")
        assert not isinstance(caught.value, ResolutionError)

    async def test_resolve_unknown_name(
        self, registry: ResolverRegistry, foo_resolver: MockFooResolver
    ) -> None:
        registry.register(foo_resolver)
        await foo_resolver.load(ResolverContext())
        with pytest.raises(KeyError, match="Unknown Foo"):
            _ = await registry.resolve(FooIdentity, "nonexistent")

    async def test_multiple_resolvers(
        self,
        registry: ResolverRegistry,
        foo_resolver: MockFooResolver,
        bar_resolver: MockBarResolver,
    ) -> None:
        registry.register(foo_resolver)
        registry.register(bar_resolver)
        await foo_resolver.load(ResolverContext())
        await bar_resolver.load(ResolverContext())

        foo = await registry.resolve(FooIdentity, "alpha")
        bar = await registry.resolve(BarIdentity, "first")
        assert foo.id == 1
        assert bar.id == 10

    def test_context_default_none(self, registry: ResolverRegistry) -> None:
        assert registry.current_context is None

    def test_context_manager_scopes_then_restores(
        self, registry: ResolverRegistry, foo_resolver: MockFooResolver
    ) -> None:
        registry.register(foo_resolver)
        outer = ResolverContext(enterprise_id=1)
        inner = ResolverContext(enterprise_id=2)
        registry.set_context(outer)
        with registry.context(inner) as bound:
            assert bound is inner
            assert registry.current_context is inner
        assert registry.current_context is outer

    def test_context_manager_restores_on_exception(
        self, registry: ResolverRegistry, foo_resolver: MockFooResolver
    ) -> None:
        registry.register(foo_resolver)
        outer = ResolverContext(enterprise_id=1)
        registry.set_context(outer)
        with (
            pytest.raises(RuntimeError),
            registry.context(ResolverContext(enterprise_id=2)),
        ):
            raise RuntimeError("boom")
        assert registry.current_context is outer

    @pytest.mark.parametrize(
        "raise_in_inner_scope", [False, True], ids=["normal", "exception"]
    )
    async def test_nested_context_discards_inner_edge_inventory(
        self, registry: ResolverRegistry, *, raise_in_inner_scope: bool
    ) -> None:
        outer = ResolverContext(enterprise_id=10)
        inner = ResolverContext(enterprise_id=20)
        inventories = {
            10: [
                GetEnterpriseEdgesItem(
                    id_=1, name="Branch", logical_id=uuid.UUID(int=1)
                )
            ],
            20: [
                GetEnterpriseEdgesItem(
                    id_=2, name="Branch", logical_id=uuid.UUID(int=2)
                )
            ],
        }

        class ScopedEdgeClient:
            async def get_enterprise_edges(
                self, request: GetEnterpriseEdges, *, filters: object = None
            ) -> Sequence[GetEnterpriseEdgesItem]:
                del filters
                assert isinstance(request.enterprise_id, int)
                return inventories[request.enterprise_id]

        resolver = EdgeResolver(
            cast("VcoClientProtocol", cast("object", ScopedEdgeClient()))
        )
        registry.register(resolver)

        with registry.context(outer):
            await resolver.load(outer)
            assert registry.lookup(EdgeName("Branch")).id == 1
            assert registry.lookup(EdgeId(1)).name == "Branch"

            expected_exit = (
                pytest.raises(RuntimeError, match="scope failed")
                if raise_in_inner_scope
                else nullcontext()
            )
            with expected_exit, registry.context(inner):
                await resolver.load(inner)
                assert registry.lookup(EdgeName("Branch")).id == 2
                assert registry.lookup(EdgeId(2)).name == "Branch"
                if raise_in_inner_scope:
                    raise RuntimeError("scope failed")

            assert registry.current_context is outer
            assert list(registry.identities(EdgeIdentity)) == []
            with pytest.raises(ResolutionError):
                _ = registry.lookup(EdgeName("Branch"))
            with pytest.raises(ResolutionError):
                _ = registry.lookup(EdgeId(2))
            with pytest.raises(ResolverNotLoadedError):
                _ = registry.find(EdgeName("Branch"))

            await resolver.load(outer)
            assert registry.lookup(EdgeName("Branch")).id == 1
            assert registry.lookup(EdgeId(1)).name == "Branch"
            assert registry.find(EdgeId(2)) is None

    async def test_context_manager_clears_caches(
        self, registry: ResolverRegistry
    ) -> None:
        # Register a real BaseResolver-style resolver so _clear is exercised.
        class CountedResolver(BaseResolver[FooIdentity]):
            identity_type: type[FooIdentity] = FooIdentity

            def __init__(self) -> None:
                super().__init__(client=_no_client())
                self.cleared: int = 0

            @override
            def _clear(self) -> None:
                self.cleared += 1
                super()._clear()

            @override
            async def _load(self, context: ResolverContext) -> None:
                _ = context
                self._register(
                    "alpha",
                    FooIdentity(name="alpha", id=1, logical_id=uuid.UUID(int=1)),
                    id=1,
                )

        resolver = CountedResolver()
        registry.register(resolver)
        await resolver.load(ResolverContext())
        assert await resolver.resolve("alpha")
        with registry.context(ResolverContext(enterprise_id=99)):
            assert resolver.cleared == 1
            with pytest.raises(KeyError, match="Unknown foo"):
                _ = await resolver.resolve("alpha")

    @pytest.fixture
    def clear_failure_resolvers(
        self, registry: ResolverRegistry
    ) -> tuple[FailingClearResolver, EdgeResolver]:
        custom = FailingClearResolver()
        edge = EdgeResolver(
            MockVcoClient(
                edges=[
                    GetEnterpriseEdgesItem(
                        id_=2, name="Branch", logical_id=uuid.UUID(int=2)
                    )
                ]
            )
        )
        registry.register(custom)
        registry.register(edge)
        return custom, edge

    async def test_context_failed_entry_restores_context_and_clears_later_resolvers(
        self,
        registry: ResolverRegistry,
        clear_failure_resolvers: tuple[FailingClearResolver, EdgeResolver],
    ) -> None:
        custom, edge = clear_failure_resolvers
        outer = ResolverContext(enterprise_id=1)
        registry.set_context(outer)
        await edge.load(outer)
        assert registry.lookup(EdgeName("Branch")).id == 2

        custom.fail_clear = True
        with (
            pytest.raises(RuntimeError, match="cache clear failed"),
            registry.context(ResolverContext(enterprise_id=2)),
        ):
            pytest.fail("The scope body ran after entry failed")

        assert registry.current_context is outer
        with pytest.raises(ResolverNotLoadedError):
            _ = registry.find(EdgeId(2))

    @pytest.mark.parametrize(
        "raise_in_scope", [False, True], ids=["normal", "exception"]
    )
    async def test_context_failed_exit_clears_later_resolvers(
        self,
        registry: ResolverRegistry,
        clear_failure_resolvers: tuple[FailingClearResolver, EdgeResolver],
        *,
        raise_in_scope: bool,
    ) -> None:
        custom, edge = clear_failure_resolvers
        outer = ResolverContext(enterprise_id=1)
        inner = ResolverContext(enterprise_id=2)
        registry.set_context(outer)
        body_failure = ValueError("body failed")

        with (  # noqa: PT012 - the failure comes from leaving the scope
            pytest.raises(RuntimeError, match="cache clear failed") as caught,
            registry.context(inner),
        ):
            await edge.load(inner)
            assert registry.lookup(EdgeId(2)).name == "Branch"
            custom.fail_clear = True
            if raise_in_scope:
                raise body_failure

        assert registry.current_context is outer
        assert caught.value.__context__ is (body_failure if raise_in_scope else None)
        with pytest.raises(ResolutionError):
            _ = registry.lookup(EdgeName("Branch"))
        with pytest.raises(ResolutionError):
            _ = registry.lookup(EdgeId(2))

    def test_resolver_for_gives_the_resolver_of_an_identity_type_or_none(
        self, registry: ResolverRegistry, foo_resolver: MockFooResolver
    ) -> None:
        assert registry.resolver_for(FooIdentity) is None
        registry.register(foo_resolver)
        assert registry.resolver_for(FooIdentity) is foo_resolver
        assert registry.resolver_for(BarIdentity) is None

    async def test_unloaded_copies_each_resolver_with_nothing_loaded(
        self,
        registry: ResolverRegistry,
        make_segment_resolver: SegmentResolverFactory,
    ) -> None:
        loaded = await make_segment_resolver([{"name": "Guest", "segment_id": 1}])
        registry.register(loaded)
        registry.set_context(ResolverContext(enterprise_id=1))

        copy = registry.unloaded()

        assert copy.current_context is None
        twin = copy.get_resolver(SegmentResolver)
        assert twin is not loaded
        assert list(twin.identities()) == []
        assert [i.name for i in loaded.identities()] == ["Guest"]
        await twin.load(ResolverContext())  # the same client answers
        with registry.context(ResolverContext(enterprise_id=9)):  # clears the original
            assert list(loaded.identities()) == []
            assert [i.name for i in twin.identities()] == ["Guest"]

    def test_unloaded_refuses_a_resolver_it_cannot_copy(
        self, registry: ResolverRegistry
    ) -> None:
        registry.register(NoCopyResolver())
        with pytest.raises(
            TypeError, match=r"NoCopyResolver has no unloaded\(\) method"
        ):
            _ = registry.unloaded()


@pytest.fixture
async def segment_registry(
    make_segment_resolver: SegmentResolverFactory,
) -> ResolverRegistry:
    registry = ResolverRegistry()
    registry.register(await make_segment_resolver([{"name": "Guest", "segment_id": 1}]))
    return registry


async def test_resolve_returns_the_key_s_identity_type(
    segment_registry: ResolverRegistry,
) -> None:
    found = await segment_registry.resolve(SegmentName("Guest"))
    _ = assert_type(found, SegmentIdentity)
    assert found.segment_id == 1


def test_lookup_needs_no_event_loop(segment_registry: ResolverRegistry) -> None:
    # a plain (not async) test: nothing is awaited
    assert segment_registry.lookup(SegmentId(1)).name == "Guest"
    assert segment_registry.lookup(SegmentIdentity, "guest").name == "Guest"
    _ = assert_type(segment_registry.lookup(SegmentId(1)), SegmentIdentity)


async def test_resolve_and_lookup_agree(segment_registry: ResolverRegistry) -> None:
    assert await segment_registry.resolve(SegmentId(1)) == segment_registry.lookup(
        SegmentId(1)
    )


def test_lookup_tells_no_resolver_from_not_loaded() -> None:
    registry = ResolverRegistry()
    with pytest.raises(LookupError) as no_resolver:
        _ = registry.lookup(SegmentName("x"))
    assert not isinstance(no_resolver.value, ResolutionError)
    registry.register(HubResolver(_no_client()))
    with pytest.raises(ResolverNotLoadedError):
        _ = registry.lookup(HubName("x"))


def test_lookup_by_finds_a_loaded_identity_by_any_field(
    segment_registry: ResolverRegistry,
) -> None:
    # the fixture's Guest segment has object_id 1 (it follows segment_id)
    found = segment_registry.lookup_by(SegmentIdentity, lambda s: s.object_id, 1)
    _ = assert_type(found, SegmentIdentity)
    assert found.name == "Guest"


def test_lookup_by_refuses_an_unknown_value_and_an_unloaded_resolver(
    segment_registry: ResolverRegistry,
) -> None:
    with pytest.raises(ResolutionError) as unknown:
        _ = segment_registry.lookup_by(SegmentIdentity, lambda s: s.object_id, 999)
    assert not isinstance(unknown.value, ResolverNotLoadedError)
    assert unknown.value.name == "999"
    assert unknown.value.identity_type is SegmentIdentity
    assert unknown.value.candidates == []
    with pytest.raises(ResolverNotLoadedError):
        _ = ResolverRegistry().lookup_by(SegmentIdentity, lambda s: s.object_id, 1)
    hubs = ResolverRegistry()
    hubs.register(HubResolver(_no_client()))
    with pytest.raises(ResolverNotLoadedError):
        _ = hubs.lookup_by(HubIdentity, lambda h: h.edge_id, 5)


def test_the_attribute_name_lookups_are_gone() -> None:
    assert not hasattr(ResolverRegistry, "identity_sync")
    assert not hasattr(ResolverRegistry, "has_id_sync")


def test_the_string_keyed_and_coroutine_driving_methods_are_gone() -> None:
    assert not hasattr(ResolverRegistry, "resolve_sync")
    assert not hasattr(ResolverRegistry, "reverse")
    assert not hasattr(BaseResolver, "reverse_by")


def test_a_resolver_that_defines_only_the_lookups_resolves() -> None:
    resolver = OnlyLookupsResolver()
    assert asyncio.run(resolver.resolve("foo")) == FOO
    assert asyncio.run(resolver.resolve_key(FooName("foo"))) == FOO


async def test_a_load_sets_loaded_and_a_failed_load_leaves_it() -> None:
    resolver = CountingResolver()
    assert not resolver.loaded

    await resolver.load(ResolverContext())

    assert resolver.loaded
    assert not resolver.unloaded().loaded
    resolver.fail = True
    with pytest.raises(RuntimeError):
        await resolver.load(ResolverContext())
    assert resolver.loaded  # the tables of the load before are still there
    assert [i.name for i in resolver.identities()] == ["alpha"]


async def test_a_cleared_resolver_is_not_loaded() -> None:
    resolver = CountingResolver()
    registry = ResolverRegistry()
    registry.register(resolver)
    await resolver.load(ResolverContext())

    with registry.context(ResolverContext(enterprise_id=2)):
        assert not resolver.loaded
        assert list(resolver.identities()) == []


def test_no_stock_resolver_overrides_load() -> None:
    stock: list[type[BaseResolver[Any]]] = [
        AddressGroupResolver,
        ApplicationResolver,
        EdgeResolver,
        HubResolver,
        LicenseResolver,
        LinkResolver,
        NetworkServiceResolver,
        ProfileResolver,
        SegmentResolver,
        ServiceGroupResolver,
    ]
    for resolver in stock:
        assert "load" not in vars(resolver), resolver.__name__
        assert resolver._load is not BaseResolver._load, resolver.__name__  # pyright: ignore[reportPrivateUsage] (the contract under test)


class DupResolver(BaseResolver[FooIdentity]):
    identity_type: type[FooIdentity] = FooIdentity

    def __init__(self) -> None:
        super().__init__(_no_client())

    @override
    def lookup_key(self, key: IdentityKey[FooIdentity]) -> FooIdentity:
        match key:
            case FooName(value=name):
                return self.lookup(name)
            case FooId(value=value):
                return self._by_key("id", value)
            case _:
                raise TypeError(f"Unsupported key type: {type(key).__name__}")

    @override
    async def _load(self, context: ResolverContext) -> None:
        _ = context
        self._clear()
        for number in (1, 2):
            identity = FooIdentity("dup", number, uuid.UUID(int=number))
            self._register(identity.name, identity, id=identity.id)

    def typo(self) -> FooIdentity:
        return self._by_key("idd", 1)

    def typo_at_registration(self) -> None:
        self._register("x", FOO, idd=1)


async def dup_registry() -> tuple[ResolverRegistry, DupResolver]:
    resolver = DupResolver()
    await resolver.load(ResolverContext())
    registry = ResolverRegistry()
    registry.register(resolver)
    return registry, resolver


async def test_an_id_key_returns_the_identity_registered_under_that_id() -> None:
    registry, _ = await dup_registry()

    assert registry.lookup(FooId(1)).id == 1
    assert registry.lookup(FooId(2)).id == 2
    with pytest.raises(ResolutionError, match=r"No foo has id 3\."):
        _ = registry.lookup(FooId(3))


async def test_an_attribute_that_is_no_field_of_the_identity_is_a_type_error() -> None:
    _, resolver = await dup_registry()

    with pytest.raises(TypeError, match="FooIdentity has no field 'idd'"):
        _ = resolver.typo()
    with pytest.raises(TypeError, match="FooIdentity has no field 'idd'"):
        resolver.typo_at_registration()


def test_lookup_by_names_the_label_and_the_value_it_did_not_find(
    segment_registry: ResolverRegistry,
) -> None:
    with pytest.raises(ResolutionError) as unknown:
        _ = segment_registry.lookup_by(SegmentIdentity, lambda s: s.object_id, 999)

    assert str(unknown.value) == "No segment has the value 999."
    assert unknown.value.name == "999"


def test_find_returns_none_where_no_identity_has_the_name_or_the_id(
    segment_registry: ResolverRegistry,
) -> None:
    guest = segment_registry.lookup(SegmentIdentity, "Guest")

    assert segment_registry.find(SegmentIdentity, "guest") == guest
    by_id = segment_registry.find(SegmentId(guest.segment_id))
    _ = assert_type(by_id, SegmentIdentity | None)
    assert by_id == guest
    assert segment_registry.find(SegmentIdentity, "nope") is None
    assert segment_registry.find(SegmentId(999)) is None


def test_find_raises_what_lookup_raises_for_anything_but_a_miss() -> None:
    with pytest.raises(LookupError):
        _ = ResolverRegistry().find(SegmentName("x"))
    hubs = ResolverRegistry()
    hubs.register(HubResolver(_no_client()))
    with pytest.raises(ResolverNotLoadedError):
        _ = hubs.find(HubName("x"))


def test_the_registry_lists_the_loaded_identities_of_a_type(
    segment_registry: ResolverRegistry,
) -> None:
    names = sorted(i.name for i in segment_registry.identities(SegmentIdentity))

    assert "Guest" in names
    assert list(segment_registry.identities(HubIdentity)) == []  # no resolver
    hubs = ResolverRegistry()
    hubs.register(HubResolver(_no_client()))
    assert list(hubs.identities(HubIdentity)) == []  # not loaded


async def test_find_raises_for_a_resolver_that_is_not_loaded_whatever_the_resolver(
    make_segment_resolver: SegmentResolverFactory,
) -> None:
    resolver = (
        await make_segment_resolver([{"name": "Guest", "segment_id": 1}])
    ).unloaded()
    registry = ResolverRegistry()
    registry.register(resolver)

    assert not resolver.requires_load
    assert not resolver.loaded
    with pytest.raises(ResolverNotLoadedError) as by_type:
        _ = registry.find(SegmentIdentity, "Guest")  # a name the VCO would know
    assert by_type.value.identity_type is SegmentIdentity
    with pytest.raises(ResolverNotLoadedError):
        _ = registry.find(SegmentIdentity, "nope")
    with pytest.raises(ResolverNotLoadedError) as by_key:
        _ = registry.find(SegmentName("Guest"))
    assert by_key.value.identity_type is SegmentIdentity
    with pytest.raises(ResolverNotLoadedError):
        _ = registry.find(SegmentId(1))


async def test_find_answers_from_a_resolver_once_it_is_loaded(
    make_segment_resolver: SegmentResolverFactory,
) -> None:
    resolver = (
        await make_segment_resolver([{"name": "Guest", "segment_id": 1}])
    ).unloaded()
    registry = ResolverRegistry()
    registry.register(resolver)

    await resolver.load(ResolverContext())  # the same client answers

    found = registry.find(SegmentIdentity, "Guest")
    assert found is not None
    assert found.segment_id == 1
    assert registry.find(SegmentName("Guest")) == found
    assert registry.find(SegmentId(1)) == found
    assert registry.find(SegmentIdentity, "nope") is None
    assert registry.find(SegmentId(999)) is None


async def test_find_raises_again_for_a_resolver_set_back_to_not_loaded(
    segment_registry: ResolverRegistry,
) -> None:
    resolver = segment_registry.resolver_for(SegmentIdentity)
    assert resolver is not None
    assert resolver.loaded
    assert segment_registry.find(SegmentIdentity, "Guest") is not None

    unloaded = segment_registry.unloaded()

    with pytest.raises(ResolverNotLoadedError):
        _ = unloaded.find(SegmentIdentity, "Guest")
    with pytest.raises(ResolverNotLoadedError):
        _ = unloaded.find(SegmentId(1))


async def test_lookup_by_prints_an_unknown_uuid_as_its_text() -> None:
    registry = ResolverRegistry()
    registry.register(await make_network_service_resolver([]))
    unknown = uuid.UUID(int=99)

    with pytest.raises(ResolutionError) as raised:
        _ = registry.lookup_by(NetworkServiceIdentity, lambda s: s.logical_id, unknown)

    assert str(raised.value) == f"No network service has the value {unknown}."
    assert raised.value.name == str(unknown)


class BareResolver:
    """The lookups of a resolver written against the protocol alone, and no more."""

    identity_type: type[BarIdentity] = BarIdentity

    def lookup(self, name: str) -> BarIdentity:
        return BarIdentity(name=name, id=1)

    def lookup_key(self, key: IdentityKey[BarIdentity]) -> BarIdentity:
        _ = key
        raise NotImplementedError

    async def resolve(self, name: str) -> BarIdentity:
        return self.lookup(name)

    async def resolve_key(self, key: IdentityKey[BarIdentity]) -> BarIdentity:
        return self.lookup_key(key)

    async def load(self, context: ResolverContext) -> None:
        _ = context

    def identities(self) -> list[BarIdentity]:
        return []


class NoLoadedResolver(BareResolver):
    """It says whether it must be loaded, and not whether it is."""

    requires_load: ClassVar[bool] = False


class NoRequiresLoadResolver(BareResolver):
    """It says whether it is loaded, and not whether it must be."""

    loaded: bool = True


@pytest.mark.parametrize(
    ("resolver", "missing"),
    [
        (BareResolver(), "requires_load, loaded"),
        (NoLoadedResolver(), "loaded"),
        (NoRequiresLoadResolver(), "requires_load"),
    ],
    ids=["neither", "no loaded", "no requires_load"],
)
def test_register_refuses_a_resolver_without_loaded_or_requires_load(
    resolver: object, missing: str
) -> None:
    registry = ResolverRegistry()

    with pytest.raises(TypeError) as refused:
        registry.register(cast("Any", resolver))

    message = str(refused.value)
    assert message.startswith(f"{type(resolver).__name__} lacks {missing}: ")
    assert "`requires_load: ClassVar[bool]`" in message
    assert "a read-only `loaded`" in message
    assert registry.resolver_for(BarIdentity) is None


@dataclass(frozen=True)
class TagIdentity:
    name: str
    logical_id: str


class TagResolver(BaseResolver[TagIdentity]):
    identity_type: type[TagIdentity] = TagIdentity

    def __init__(self, tags: list[tuple[str, str]]) -> None:
        super().__init__(_no_client())
        self.tags: list[tuple[str, str]] = tags

    @override
    def lookup_key(self, key: IdentityKey[TagIdentity]) -> TagIdentity:
        raise NotImplementedError

    @override
    async def _load(self, context: ResolverContext) -> None:
        _ = context
        self._clear()
        for name, logical_id in self.tags:
            self._register(name, TagIdentity(name, logical_id), logical_id=logical_id)

    def by_logical_id(self, logical_id: str) -> TagIdentity:
        return self._by_key("logical_id", logical_id)


async def loaded_tags(tags: list[tuple[str, str]]) -> TagResolver:
    resolver = TagResolver(tags)
    await resolver.load(ResolverContext())
    return resolver


async def test_shared_name_is_ambiguous_and_ids_still_resolve() -> None:
    resolver = await loaded_tags([("Comcast", "lid-1"), ("Comcast", "lid-2")])

    with pytest.raises(ResolutionError) as shared:
        _ = resolver.lookup("Comcast")

    assert shared.value.candidates == ["lid-1", "lid-2"]
    assert str(shared.value) == (
        "2 tags are named 'Comcast' (lid-1, lid-2); give the logical ID of the "
        "one you mean instead of its name."
    )
    assert resolver.by_logical_id("lid-1") == TagIdentity("Comcast", "lid-1")
    assert resolver.by_logical_id("lid-2") == TagIdentity("Comcast", "lid-2")
    assert list(resolver.identities()) == [
        TagIdentity("Comcast", "lid-1"),
        TagIdentity("Comcast", "lid-2"),
    ]


async def test_an_identity_registered_twice_is_not_ambiguous() -> None:
    resolver = TagResolver([])
    await resolver.load(ResolverContext())
    tag = TagIdentity("Comcast", "lid-1")
    resolver._register("Comcast", tag, logical_id="lid-1")  # pyright: ignore[reportPrivateUsage]
    resolver._register("Comcast", tag, logical_id="lid-1")  # pyright: ignore[reportPrivateUsage]

    assert resolver.lookup("Comcast") == tag
    assert list(resolver.identities()) == [tag]


async def test_case_variants() -> None:
    both = await loaded_tags([("Hub-A", "lid-1"), ("hub-a", "lid-2")])

    assert both.lookup("Hub-A") == TagIdentity("Hub-A", "lid-1")
    assert both.lookup("hub-a") == TagIdentity("hub-a", "lid-2")
    with pytest.raises(ResolutionError) as shared:
        _ = both.lookup("HUB-A")
    assert shared.value.candidates == ["lid-1", "lid-2"]

    one = await loaded_tags([("Hub-A", "lid-1")])
    assert one.lookup("HUB-A") == TagIdentity("Hub-A", "lid-1")


async def test_case_insensitive_lookup_does_not_rebuild(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver = await loaded_tags([(f"Name-{n}", f"lid-{n}") for n in range(2000)])

    def refuse(*_: object) -> None:
        raise AssertionError("resolve_name was called")

    monkeypatch.setattr("pyvelo.resolvers.base.resolve_name", refuse)

    for n in range(2000):
        assert resolver.lookup(f"NAME-{n}").logical_id == f"lid-{n}"


async def test_find_miss_reads_index() -> None:
    resolver = await loaded_tags([("Comcast", "lid-1"), ("Comcast", "lid-2")])
    registry = ResolverRegistry()
    registry.register(resolver)

    def refuse() -> list[TagIdentity]:
        raise AssertionError("identities() was called")

    resolver.identities = refuse  # pyright: ignore[reportAttributeAccessIssue]

    assert registry.find(TagIdentity, "Verizon") is None
    with pytest.raises(ResolutionError):
        _ = registry.find(TagIdentity, "COMCAST")


async def test_find_on_a_shared_name_is_ambiguous() -> None:
    resolver = await loaded_tags([("Comcast", "lid-1"), ("Comcast", "lid-2")])
    registry = ResolverRegistry()
    registry.register(resolver)

    with pytest.raises(ResolutionError):
        _ = registry.find(TagIdentity, "Comcast")


@dataclass(frozen=True)
class WidgetIdentity:
    name: str
    id: int


class WidgetResolver(BaseResolver[WidgetIdentity]):
    identity_type: type[WidgetIdentity] = WidgetIdentity
    ambiguity_key: ClassVar[str] = "id"

    def __init__(self) -> None:
        super().__init__(_no_client())

    @override
    def lookup_key(self, key: IdentityKey[WidgetIdentity]) -> WidgetIdentity:
        raise NotImplementedError

    @override
    async def _load(self, context: ResolverContext) -> None:
        _ = context
        self._clear()
        for number in (7, 9):
            self._register("Voice", WidgetIdentity("Voice", number), id=number)


async def test_ambiguity_key_names_the_id_to_give() -> None:
    resolver = WidgetResolver()
    await resolver.load(ResolverContext())

    with pytest.raises(ResolutionError) as shared:
        _ = resolver.lookup("Voice")

    assert shared.value.candidates == ["7", "9"]
    assert str(shared.value) == (
        "2 widgets are named 'Voice' (7, 9); give the ID of the one you mean "
        "instead of its name."
    )


EDGE_LOGICAL_IDS = [uuid.UUID(int=n) for n in (1, 2, 3)]


class _EdgeClient:
    async def get_enterprise_edges(
        self, _request: object, *, filters: object = None
    ) -> list[GetEnterpriseEdgesItem]:
        del filters
        return [
            GetEnterpriseEdgesItem(
                id_=n + 1, name=f"edge-{n + 1}", logical_id=logical_id
            )
            for n, logical_id in enumerate(EDGE_LOGICAL_IDS)
        ]


async def loaded_edges() -> tuple[ResolverRegistry, EdgeResolver]:
    resolver = EdgeResolver(cast("VcoClientProtocol", cast("object", _EdgeClient())))
    await resolver.load(ResolverContext(enterprise_id=1))
    registry = ResolverRegistry()
    registry.register(resolver)
    return registry, resolver


def refuse_scan(resolver: EdgeResolver) -> None:
    def refuse() -> list[EdgeIdentity]:
        raise AssertionError("identities() was called")

    resolver.identities = refuse  # pyright: ignore[reportAttributeAccessIssue]


async def test_lookup_by_indexed_field_skips_scan() -> None:
    registry, resolver = await loaded_edges()
    refuse_scan(resolver)

    found = registry.lookup_by(
        EdgeIdentity, lambda e: e.logical_id, EDGE_LOGICAL_IDS[1]
    )

    assert found.name == "edge-2"


async def test_lookup_by_computed_accessor_scans() -> None:
    registry, _ = await loaded_edges()

    found = registry.lookup_by(EdgeIdentity, lambda e: e.name.upper(), "EDGE-1")

    assert found.id == 1


async def test_lookup_by_miss_raises_as_before() -> None:
    registry, _ = await loaded_edges()

    with pytest.raises(ResolutionError) as unknown:
        _ = registry.lookup_by(EdgeIdentity, lambda e: e.logical_id, uuid.UUID(int=99))

    assert str(unknown.value) == f"No edge has the value {uuid.UUID(int=99)}."


async def test_by_field_is_none_for_an_unindexed_attribute_or_missing_value() -> None:
    _, resolver = await loaded_edges()

    assert resolver.by_field("id", 2) is not None
    assert resolver.by_field("id", 99) is None
    assert resolver.by_field("name", "edge-1") is None


def test_accessor_field() -> None:
    assert accessor_field(EdgeIdentity, lambda e: e.id) == "id"
    assert accessor_field(EdgeIdentity, lambda e: (e.id, e.name)) is None


class UnhashableIdAccessor:
    __hash__: ClassVar[None] = None  # pyright: ignore[reportIncompatibleMethodOverride]

    def __call__(self, identity: EdgeIdentity) -> int:
        return identity.id


def test_accessor_field_names_the_field_of_an_unhashable_accessor() -> None:
    accessor = UnhashableIdAccessor()

    with pytest.raises(TypeError):
        _ = hash(accessor)

    assert accessor_field(EdgeIdentity, accessor) == "id"


class UnindexedTagResolver(TagResolver):
    @override
    async def _load(self, context: ResolverContext) -> None:
        _ = context
        self._clear()
        for name, logical_id in self.tags:
            self._register(name, TagIdentity(name, logical_id))


async def test_lookup_by_scans_when_the_index_misses() -> None:
    resolver = UnindexedTagResolver([("Comcast", "lid-1"), ("Verizon", "lid-2")])
    await resolver.load(ResolverContext())
    registry = ResolverRegistry()
    registry.register(resolver)

    assert resolver.by_field("logical_id", "lid-2") is None
    found = registry.lookup_by(TagIdentity, lambda t: t.logical_id, "lid-2")

    assert found == TagIdentity("Verizon", "lid-2")


async def test_find_raises_the_refusal_of_a_lookup_the_resolver_cannot_answer() -> None:
    edge = GetEnterpriseEdgesItem.model_validate(
        {
            "id": 10,
            "links": [
                {"id": 1, "logicalId": "mac-a", "internalId": str(uuid.UUID(int=1))}
            ],
        }
    )

    class Pages:
        def get_enterprise_edges(
            self, request: object, *, filters: object = None
        ) -> Paged[GetEnterpriseEdgesItem]:
            del request, filters
            return Paged.from_pages([[edge]])

    resolver = LinkResolver(cast("VcoClientProtocol", cast("object", Pages())))
    await resolver.load(ResolverContext(enterprise_id=1))
    registry = ResolverRegistry()
    registry.register(resolver)

    with pytest.raises(LookupRefusedError):
        _ = registry.find(LinkLogicalId("mac-a"))
    with pytest.raises(LookupRefusedError):
        _ = registry.find(LinkIdentity, "wan")
    assert registry.find(LinkId(1)) is not None
    assert registry.find(LinkId(99)) is None
