"""Tests for the entity resolvers.

ProfileResolver, ApplicationResolver, AddressGroupResolver, ServiceGroupResolver,
LicenseResolver.
"""

import json
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable, Sequence
from types import SimpleNamespace
from typing import Any, cast, final
from unittest.mock import AsyncMock, Mock

import httpx2
import pytest
from pyvelo.client.enums.enterprise import NetworkSegmentType
from pyvelo.client.models.configuration.profile_segments import descriptor_of
from pyvelo.client.paged import Paged
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import GetRoutableApplications
from pyvelo.client.schemas.enterprise import (
    GetEnterpriseEdges,
    GetEnterpriseEdgesItem,
    GetObjectGroups,
    NetworkSegment,
)
from pyvelo.client.schemas.license import GetEnterpriseEdgeLicenses
from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.core import PaginatedResult, PaginatedVcoModel, PaginationMetadata
from pyvelo.core.identity import (
    AddressGroupId,
    AddressGroupIdentity,
    AddressGroupLogicalId,
    ApplicationId,
    ApplicationIdentity,
    EdgeId,
    EdgeLogicalId,
    HubLogicalId,
    IdentityKey,
    LicenseId,
    LicenseIdentity,
    LicenseName,
    LicenseSku,
    LinkId,
    LinkIdentity,
    LinkInternalId,
    LinkLogicalId,
    LinkName,
    NetworkServiceLogicalId,
    NetworkServiceObjectId,
    ProfileId,
    ProfileIdentity,
    ResolutionError,
    SegmentId,
    SegmentIdentity,
    SegmentLogicalId,
    SegmentObjectId,
    ServiceGroupId,
    ServiceGroupIdentity,
    ServiceGroupLogicalId,
)
from pyvelo.resolvers.address_group import AddressGroupResolver
from pyvelo.resolvers.application import ApplicationResolver
from pyvelo.resolvers.base import BaseResolver, ResolverContext, ResolverRegistry
from pyvelo.resolvers.edge import EdgeResolver
from pyvelo.resolvers.license import LicenseResolver
from pyvelo.resolvers.link import LinkResolver
from pyvelo.resolvers.profile import ProfileResolver
from pyvelo.resolvers.segment import SegmentResolver
from pyvelo.resolvers.service_group import ServiceGroupResolver
from pyvelo.testing import (
    FakeEdge,
    FakeSegment,
    MockVcoClientFactory,
    network_segment_wire,
)
from pyvelo.testing.fixtures import make_hub_resolver, make_network_service_resolver
from pyvelo.testing.operations import stub_group

from ._replay import Replay, recording

AG_UUID1 = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
AG_UUID2 = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
SG_UUID1 = uuid.UUID("cccccccc-cccc-cccc-cccc-cccccccccccc")


# ---------------------------------------------------------------------------
# Fake API response objects
# ---------------------------------------------------------------------------


@final
class FakeProfile:
    def __init__(self, id_: int, name: str) -> None:
        self.id_: int = id_
        self.name: str = name


@final
class FakeApp:
    def __init__(self, id_: int, name: str, display_name: str | None = None) -> None:
        self.id_: int = id_
        self.name: str = name
        self.display_name: str | None = display_name


@final
class FakeAppResult:
    def __init__(self, applications: list[FakeApp]) -> None:
        self.applications: list[FakeApp] = applications
        self.application_classes: list[str] = []
        self.application_to_application_class: dict[str, int] = {}


@final
class FakeAllAppsResult:
    def __init__(self, applications: list[FakeApp]) -> None:
        self.all: FakeAppResult = FakeAppResult(applications)


@final
class FakeObjectGroup:
    def __init__(self, id_: int, name: str, logical_id: uuid.UUID) -> None:
        self.id_: int = id_
        self.name: str = name
        self.logical_id: uuid.UUID = logical_id


@final
class FakeLicense:
    def __init__(self, id_: int, license_id: int, name: str, sku: str) -> None:
        self.id_: int = id_
        self.license_id: int = license_id
        self.name: str = name
        self.sku: str = sku


@final
class FakeResolverClient:
    def __init__(self) -> None:
        self.profiles: list[FakeProfile] = []
        self.applications: FakeAllAppsResult = FakeAllAppsResult([])
        self.object_groups: list[FakeObjectGroup] = []
        self.licenses: list[FakeLicense] = []
        self.profile_requests: list[GetEnterpriseConfigurations] = []
        self.application_requests: list[GetRoutableApplications] = []
        self.object_group_requests: list[GetObjectGroups] = []
        self.license_requests: list[GetEnterpriseEdgeLicenses] = []

    @property
    def protocol(self) -> VcoClientProtocol:
        return cast("VcoClientProtocol", cast("object", self))

    async def get_enterprise_configurations(
        self, request: GetEnterpriseConfigurations
    ) -> Sequence[FakeProfile]:
        self.profile_requests.append(request)
        return self.profiles

    async def get_applications(
        self, request: GetRoutableApplications
    ) -> FakeAllAppsResult:
        self.application_requests.append(request)
        return self.applications

    async def get_object_groups(
        self, request: GetObjectGroups
    ) -> Sequence[FakeObjectGroup]:
        self.object_group_requests.append(request)
        return self.object_groups

    async def get_enterprise_edge_licenses(
        self, request: GetEnterpriseEdgeLicenses
    ) -> Sequence[FakeLicense]:
        self.license_requests.append(request)
        return self.licenses

    @property
    def enterprise(self) -> SimpleNamespace:
        return stub_group(
            get_enterprise_configurations=self.get_enterprise_configurations,
            get_object_groups=self.get_object_groups,
        )

    @property
    def license(self) -> SimpleNamespace:
        return stub_group(
            get_enterprise_edge_licenses=self.get_enterprise_edge_licenses
        )

    @property
    def configuration(self) -> SimpleNamespace:
        return stub_group(get_applications=self.get_applications)


# ---------------------------------------------------------------------------
# ProfileResolver
# ---------------------------------------------------------------------------


class TestProfileResolver:
    @pytest.fixture
    def mock_client(self) -> FakeResolverClient:
        client = FakeResolverClient()
        client.profiles = [
            FakeProfile(id_=10, name="Default Profile"),
            FakeProfile(id_=20, name="Branch Profile"),
        ]
        return client

    @pytest.fixture
    async def resolver(self, mock_client: FakeResolverClient) -> ProfileResolver:
        r = ProfileResolver(mock_client.protocol)
        await r.load(ResolverContext(enterprise_id=1))
        return r

    async def test_resolve(self, resolver: ProfileResolver) -> None:
        identity = await resolver.resolve("Default Profile")
        assert identity.name == "Default Profile"
        assert identity.id == 10

    async def test_resolve_second(self, resolver: ProfileResolver) -> None:
        identity = await resolver.resolve("Branch Profile")
        assert identity.name == "Branch Profile"
        assert identity.id == 20

    async def test_resolve_unknown(self, resolver: ProfileResolver) -> None:
        with pytest.raises(KeyError, match="Unknown profile"):
            _ = await resolver.resolve("nonexistent")

    async def test_lookup_key_by_id(self, resolver: ProfileResolver) -> None:
        assert resolver.lookup_key(ProfileId(10)).name == "Default Profile"

    def test_identity_type(self, mock_client: FakeResolverClient) -> None:
        assert ProfileResolver(mock_client.protocol).identity_type is ProfileIdentity

    async def test_load_passes_enterprise_id(
        self, mock_client: FakeResolverClient
    ) -> None:
        r = ProfileResolver(mock_client.protocol)
        await r.load(ResolverContext(enterprise_id=42))
        request = mock_client.profile_requests[0]
        assert request.enterprise_id == 42


# ---------------------------------------------------------------------------
# ApplicationResolver
# ---------------------------------------------------------------------------


class TestApplicationResolver:
    @pytest.fixture
    def mock_client(self) -> FakeResolverClient:
        client = FakeResolverClient()
        client.applications = FakeAllAppsResult(
            applications=[
                FakeApp(id_=100, name="office365", display_name="Office 365"),
                FakeApp(id_=200, name="zoom", display_name="Zoom"),
                FakeApp(id_=300, name="ssh"),  # no display_name
            ]
        )
        return client

    @pytest.fixture
    async def resolver(self, mock_client: FakeResolverClient) -> ApplicationResolver:
        r = ApplicationResolver(mock_client.protocol)
        await r.load(ResolverContext(enterprise_id=1))
        return r

    async def test_resolve_by_display_name(self, resolver: ApplicationResolver) -> None:
        identity = await resolver.resolve("Office 365")
        assert identity.id == 100
        assert identity.name == "Office 365"

    async def test_resolve_fallback_to_name(
        self, resolver: ApplicationResolver
    ) -> None:
        identity = await resolver.resolve("ssh")
        assert identity.id == 300

    async def test_resolve_unknown(self, resolver: ApplicationResolver) -> None:
        with pytest.raises(KeyError, match="Unknown application"):
            _ = await resolver.resolve("nonexistent")

    async def test_lookup_key_by_id(self, resolver: ApplicationResolver) -> None:
        assert resolver.lookup_key(ApplicationId(200)).name == "Zoom"

    def test_identity_type(self, mock_client: FakeResolverClient) -> None:
        assert (
            ApplicationResolver(mock_client.protocol).identity_type
            is ApplicationIdentity
        )


# ---------------------------------------------------------------------------
# AddressGroupResolver
# ---------------------------------------------------------------------------


class TestAddressGroupResolver:
    @pytest.fixture
    def mock_client(self) -> FakeResolverClient:
        client = FakeResolverClient()
        client.object_groups = [
            FakeObjectGroup(id_=50, name="RFC1918", logical_id=AG_UUID1),
            FakeObjectGroup(id_=51, name="Branch Subnets", logical_id=AG_UUID2),
        ]
        return client

    @pytest.fixture
    async def resolver(self, mock_client: FakeResolverClient) -> AddressGroupResolver:
        r = AddressGroupResolver(mock_client.protocol)
        await r.load(ResolverContext(enterprise_id=1))
        return r

    async def test_resolve(self, resolver: AddressGroupResolver) -> None:
        identity = await resolver.resolve("RFC1918")
        assert identity.name == "RFC1918"
        assert identity.id == 50
        assert identity.logical_id == AG_UUID1

    async def test_resolve_unknown(self, resolver: AddressGroupResolver) -> None:
        with pytest.raises(KeyError, match="Unknown address group"):
            _ = await resolver.resolve("nonexistent")

    async def test_lookup_key_by_id(self, resolver: AddressGroupResolver) -> None:
        assert resolver.lookup_key(AddressGroupId(51)).name == "Branch Subnets"

    async def test_lookup_key_by_logical_id(
        self, resolver: AddressGroupResolver
    ) -> None:
        assert resolver.lookup_key(AddressGroupLogicalId(AG_UUID1)).name == "RFC1918"

    def test_identity_type(self, mock_client: FakeResolverClient) -> None:
        assert (
            AddressGroupResolver(mock_client.protocol).identity_type
            is AddressGroupIdentity
        )

    async def test_load_uses_address_group_type(
        self, mock_client: FakeResolverClient
    ) -> None:
        r = AddressGroupResolver(mock_client.protocol)
        await r.load(ResolverContext(enterprise_id=1))
        request = mock_client.object_group_requests[0]
        assert request.type_ == "address_group"


# ---------------------------------------------------------------------------
# ServiceGroupResolver
# ---------------------------------------------------------------------------


class TestServiceGroupResolver:
    @pytest.fixture
    def mock_client(self) -> FakeResolverClient:
        client = FakeResolverClient()
        client.object_groups = [
            FakeObjectGroup(id_=60, name="Web Ports", logical_id=SG_UUID1),
        ]
        return client

    @pytest.fixture
    async def resolver(self, mock_client: FakeResolverClient) -> ServiceGroupResolver:
        r = ServiceGroupResolver(mock_client.protocol)
        await r.load(ResolverContext(enterprise_id=1))
        return r

    async def test_resolve(self, resolver: ServiceGroupResolver) -> None:
        identity = await resolver.resolve("Web Ports")
        assert identity.name == "Web Ports"
        assert identity.id == 60
        assert identity.logical_id == SG_UUID1

    async def test_resolve_unknown(self, resolver: ServiceGroupResolver) -> None:
        with pytest.raises(KeyError, match="Unknown service group"):
            _ = await resolver.resolve("nonexistent")

    async def test_lookup_key_by_id(self, resolver: ServiceGroupResolver) -> None:
        assert resolver.lookup_key(ServiceGroupId(60)).name == "Web Ports"

    def test_identity_type(self, mock_client: FakeResolverClient) -> None:
        assert (
            ServiceGroupResolver(mock_client.protocol).identity_type
            is ServiceGroupIdentity
        )

    async def test_load_uses_port_group_type(
        self, mock_client: FakeResolverClient
    ) -> None:
        r = ServiceGroupResolver(mock_client.protocol)
        await r.load(ResolverContext(enterprise_id=1))
        request = mock_client.object_group_requests[0]
        assert request.type_ == "port_group"


# ---------------------------------------------------------------------------
# LicenseResolver
# ---------------------------------------------------------------------------


class TestLicenseResolver:
    @pytest.fixture
    def mock_client(self) -> FakeResolverClient:
        client = FakeResolverClient()
        client.licenses = [
            FakeLicense(100, 200, "Enterprise 1G", "ENT-BWR-1G"),
            FakeLicense(101, 201, "Premium 2G", "PRM-BWR-2G"),
        ]
        return client

    @pytest.fixture
    async def resolver(self, mock_client: FakeResolverClient) -> LicenseResolver:
        r = LicenseResolver(mock_client.protocol)
        await r.load(ResolverContext(enterprise_id=1))
        return r

    async def test_resolve_by_name(self, resolver: LicenseResolver) -> None:
        identity = await resolver.resolve("Enterprise 1G")
        assert identity.name == "Enterprise 1G"
        assert identity.id == 100
        assert identity.license_id == 200
        assert identity.sku == "ENT-BWR-1G"

    async def test_resolve_unknown(self, resolver: LicenseResolver) -> None:
        with pytest.raises(KeyError, match="Unknown license"):
            _ = await resolver.resolve("nonexistent")

    async def test_resolve_key_name(self, resolver: LicenseResolver) -> None:
        identity = await resolver.resolve_key(LicenseName("Premium 2G"))
        assert identity.id == 101

    async def test_resolve_key_sku(self, resolver: LicenseResolver) -> None:
        identity = await resolver.resolve_key(LicenseSku("ENT-BWR-1G"))
        assert identity.name == "Enterprise 1G"

    async def test_resolve_key_id(self, resolver: LicenseResolver) -> None:
        identity = await resolver.resolve_key(LicenseId(101))
        assert identity.name == "Premium 2G"

    async def test_lookup_key_by_id(self, resolver: LicenseResolver) -> None:
        assert resolver.lookup_key(LicenseId(100)).name == "Enterprise 1G"

    async def test_lookup_key_by_sku(self, resolver: LicenseResolver) -> None:
        assert resolver.lookup_key(LicenseSku("PRM-BWR-2G")).name == "Premium 2G"

    async def test_lookup_by_license_id(self, resolver: LicenseResolver) -> None:
        registry = ResolverRegistry()
        registry.register(resolver)
        found = registry.lookup_by(LicenseIdentity, lambda i: i.license_id, 200)
        assert found.name == "Enterprise 1G"

    def test_identity_type(self, mock_client: FakeResolverClient) -> None:
        assert LicenseResolver(mock_client.protocol).identity_type is LicenseIdentity


# ---------------------------------------------------------------------------
# An ID key the resolver does not hold
# ---------------------------------------------------------------------------

ABSENT_UUID = uuid.UUID("99999999-9999-4999-8999-999999999999")


def _fake_client(**answers: object) -> VcoClientProtocol:
    client = AsyncMock()
    for method, answer in answers.items():
        if method == "get_enterprise_edge_licenses":
            client.license.get_enterprise_edge_licenses.send.return_value = answer
            continue
        if method == "get_applications":
            client.configuration.get_applications.send.return_value = answer
            continue
        if method == "get_edge":
            client.edge.get_edge.send.return_value = answer
            continue
        if method == "get_enterprise_edges":
            client.enterprise.get_enterprise_edges.where = Mock(
                return_value=AsyncMock()
            )
            client.enterprise.get_enterprise_edges.where().send.return_value = answer
        elif method in (
            "get_enterprise_configurations",
            "get_enterprise_network_segments",
            "get_object_groups",
        ):
            getattr(client.enterprise, method).send.return_value = answer
        else:
            getattr(client, method).return_value = answer
    return cast("VcoClientProtocol", client)


def _erased[T](resolver: BaseResolver[T]) -> BaseResolver[object]:
    return cast("BaseResolver[object]", cast("object", resolver))


async def _loaded[T](resolver: BaseResolver[T]) -> BaseResolver[object]:
    await resolver.load(ResolverContext(enterprise_id=1, edge_id=7))
    return _erased(resolver)


async def _segments() -> BaseResolver[object]:
    return await _loaded(
        SegmentResolver(
            _fake_client(
                get_enterprise_network_segments=[
                    FakeSegment(
                        id_=100,
                        name="Global Segment",
                        logical_id=uuid.UUID(int=1),
                        segment_id=0,
                    )
                ]
            )
        )
    )


@pytest.mark.asyncio
async def test_a_segment_parsed_from_the_wire_has_its_type_as_the_enum() -> None:
    client = AsyncMock()
    client.enterprise.get_enterprise_network_segments.send.return_value = [
        NetworkSegment.model_validate(network_segment_wire("Guest", 2, type_="PRIVATE"))
    ]
    resolver = SegmentResolver(client)
    await resolver.load(ResolverContext())
    identity = resolver.lookup("Guest")
    assert identity.type_ is NetworkSegmentType.PRIVATE
    assert descriptor_of(identity)["type"] == "PRIVATE"


def test_descriptor_of_an_identity_holding_the_wire_string() -> None:
    held = cast("NetworkSegmentType", cast("object", "CDE"))
    identity = SegmentIdentity("Guest", 2, 2, uuid.UUID(int=2), held)
    dumped_type = descriptor_of(identity)["type"]
    assert dumped_type == "CDE"
    assert type(dumped_type) is str


async def _edges() -> BaseResolver[object]:
    edge = FakeEdge("Branch", 1, uuid.UUID(int=1))
    return await _loaded(EdgeResolver(_fake_client(get_enterprise_edges=[edge])))


async def _profiles() -> BaseResolver[object]:
    return await _loaded(
        ProfileResolver(
            _fake_client(
                get_enterprise_configurations=[FakeProfile(10, "Default Profile")]
            )
        )
    )


async def _applications() -> BaseResolver[object]:
    apps = FakeAllAppsResult([FakeApp(200, "zoom", "Zoom")])
    return await _loaded(ApplicationResolver(_fake_client(get_applications=apps)))


async def _address_groups() -> BaseResolver[object]:
    group = FakeObjectGroup(50, "RFC1918", AG_UUID1)
    return await _loaded(AddressGroupResolver(_fake_client(get_object_groups=[group])))


async def _service_groups() -> BaseResolver[object]:
    group = FakeObjectGroup(60, "Web Ports", SG_UUID1)
    return await _loaded(ServiceGroupResolver(_fake_client(get_object_groups=[group])))


async def _licenses() -> BaseResolver[object]:
    lic = FakeLicense(100, 200, "Enterprise 1G", "ENT-BWR-1G")
    return await _loaded(
        LicenseResolver(_fake_client(get_enterprise_edge_licenses=[lic]))
    )


async def _links() -> BaseResolver[object]:
    link = SimpleNamespace(
        display_name="GE1",
        name="GE1",
        id_=5,
        logical_id="link-1",
        internal_id=uuid.UUID(int=5),
    )
    edge = SimpleNamespace(recent_links=[link])
    return await _loaded(LinkResolver(_fake_client(get_edge=edge)))


async def _network_services() -> BaseResolver[object]:
    return _erased(await make_network_service_resolver([]))


async def _hubs() -> BaseResolver[object]:
    return _erased(await make_hub_resolver([]))


_UNKNOWN_ID_CASES: list[
    tuple[Callable[[], Awaitable[BaseResolver[object]]], IdentityKey[object], str]
] = [
    (_segments, SegmentId(99), "No segment has segment_id 99."),
    (_segments, SegmentObjectId(99), "No segment has object_id 99."),
    (
        _segments,
        SegmentLogicalId(ABSENT_UUID),
        f"No segment has logical_id {ABSENT_UUID}.",
    ),
    (_edges, EdgeId(99), "No edge has id 99."),
    (_edges, EdgeLogicalId(ABSENT_UUID), f"No edge has logical_id {ABSENT_UUID}."),
    (_profiles, ProfileId(99), "No profile has id 99."),
    (_applications, ApplicationId(99), "No application has id 99."),
    (_address_groups, AddressGroupId(99), "No address group has id 99."),
    (
        _address_groups,
        AddressGroupLogicalId(ABSENT_UUID),
        f"No address group has logical_id {ABSENT_UUID}.",
    ),
    (_service_groups, ServiceGroupId(99), "No service group has id 99."),
    (
        _service_groups,
        ServiceGroupLogicalId(ABSENT_UUID),
        f"No service group has logical_id {ABSENT_UUID}.",
    ),
    (_licenses, LicenseId(99), "No license has id 99."),
    (_licenses, LicenseSku("NO-SKU"), "No license has sku NO-SKU."),
    (_links, LinkId(99), "No link has id 99."),
    (_links, LinkLogicalId("no-such-link"), "No link has logical_id no-such-link."),
    (
        _links,
        LinkInternalId(ABSENT_UUID),
        f"No link has internal_id {ABSENT_UUID}.",
    ),
    (
        _network_services,
        NetworkServiceLogicalId(ABSENT_UUID),
        f"No network service has logical_id {ABSENT_UUID}.",
    ),
    (
        _network_services,
        NetworkServiceObjectId(99),
        "No network service has object_id 99.",
    ),
    (
        _hubs,
        HubLogicalId(ABSENT_UUID),
        f"No Edge or hub cluster of the enterprise has the logical ID {ABSENT_UUID}",
    ),
]


@pytest.mark.parametrize(
    ("build", "key", "message"),
    _UNKNOWN_ID_CASES,
    ids=[f"{type(key).__name__}" for _, key, _ in _UNKNOWN_ID_CASES],
)
async def test_an_unknown_id_key_raises_resolution_error(
    build: Callable[[], Awaitable[BaseResolver[object]]],
    key: IdentityKey[object],
    message: str,
) -> None:
    resolver = await build()
    with pytest.raises(ResolutionError) as caught:
        _ = resolver.lookup_key(key)
    assert str(caught.value) == message
    assert isinstance(caught.value, KeyError)


_GE1 = LinkIdentity(
    name="GE1", id=5, logical_id="link-1", internal_id=uuid.UUID(int=5), edge_id=7
)
_WEB_PORTS = ServiceGroupIdentity(name="Web Ports", id=60, logical_id=SG_UUID1)

_KNOWN_ID_CASES: list[
    tuple[Callable[[], Awaitable[BaseResolver[object]]], IdentityKey[object], object]
] = [
    (_links, LinkId(5), _GE1),
    (_links, LinkLogicalId("link-1"), _GE1),
    (_links, LinkInternalId(uuid.UUID(int=5)), _GE1),
    (_service_groups, ServiceGroupLogicalId(SG_UUID1), _WEB_PORTS),
]


@pytest.mark.parametrize(
    ("build", "key", "expected"),
    _KNOWN_ID_CASES,
    ids=[f"{type(key).__name__}" for _, key, _ in _KNOWN_ID_CASES],
)
async def test_a_known_id_key_finds_the_identity_registered_under_it(
    build: Callable[[], Awaitable[BaseResolver[object]]],
    key: IdentityKey[object],
    expected: object,
) -> None:
    resolver = await build()
    assert resolver.lookup_key(key) == expected


async def test_nameless_link_resolves_by_logical_id_name_and_ids() -> None:
    internal_id = uuid.UUID(int=9)
    link = SimpleNamespace(
        display_name=None,
        name=None,
        id_=7,
        logical_id="lid-1",
        internal_id=internal_id,
    )
    edge = SimpleNamespace(recent_links=[link])
    resolver = await _loaded(LinkResolver(_fake_client(get_edge=edge)))
    expected = LinkIdentity(
        name="lid-1", id=7, logical_id="lid-1", internal_id=internal_id, edge_id=7
    )
    assert resolver.lookup("lid-1") == expected
    assert resolver.lookup_key(LinkId(7)) == expected
    assert resolver.lookup_key(LinkLogicalId("lid-1")) == expected
    assert resolver.lookup_key(LinkInternalId(internal_id)) == expected


def _shared_profiles() -> BaseResolver[object]:
    client = _fake_client(
        get_enterprise_configurations=[FakeProfile(10, "Dup"), FakeProfile(11, "Dup")]
    )
    return _erased(ProfileResolver(client))


def _shared_applications() -> BaseResolver[object]:
    apps = FakeAllAppsResult([FakeApp(200, "a", "Dup"), FakeApp(201, "b", "Dup")])
    return _erased(ApplicationResolver(_fake_client(get_applications=apps)))


def _shared_licenses() -> BaseResolver[object]:
    licenses = [
        FakeLicense(100, 300, "Dup", "SKU-A"),
        FakeLicense(101, 301, "Dup", "SKU-B"),
    ]
    return _erased(LicenseResolver(_fake_client(get_enterprise_edge_licenses=licenses)))


@pytest.mark.parametrize(
    ("make", "candidates"),
    [
        pytest.param(_shared_profiles, ["10", "11"], id="profile"),
        pytest.param(_shared_applications, ["200", "201"], id="application"),
        pytest.param(_shared_licenses, ["100", "101"], id="license"),
    ],
)
async def test_a_shared_name_asks_for_the_numeric_id(
    make: Callable[[], BaseResolver[object]], candidates: list[str]
) -> None:
    resolver = await _loaded(make())

    with pytest.raises(ResolutionError) as shared:
        _ = resolver.lookup("Dup")

    assert shared.value.candidates == candidates
    assert "give the ID of the one you mean" in str(shared.value)


_EDGES_MESSAGE = (
    "Link logical IDs and names repeat across edges; load the resolver for one edge "
    "(ResolverContext.edge_id) to look a link up by them."
)


def _wire_link(id_: int, edge_id: int, logical_id: str, name: str) -> dict[str, Any]:
    return {
        "id": id_,
        "edgeId": edge_id,
        "logicalId": logical_id,
        "internalId": str(uuid.UUID(int=id_)),
        "displayName": name,
    }


def _wire_edge(id_: int, links: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "id": id_,
        "name": f"edge-{id_}",
        "logicalId": str(uuid.UUID(int=1000 + id_)),
        "enterpriseId": 1,
        "links": links,
    }


class _EdgePages:
    def __init__(self, pages: list[list[dict[str, Any]]]) -> None:
        self.pages: list[list[dict[str, Any]]] = pages
        self.requests: list[dict[str, Any]] = []

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        body = cast("dict[str, Any]", json.loads(request.content))
        self.requests.append(body)
        cursor = (body.get("params") or {}).get("nextPageLink")
        index = 0 if cursor is None else int(cursor)
        more = index + 1 < len(self.pages)
        meta: dict[str, Any] = {"limit": 2000, "more": more}
        if more:
            meta["nextPageLink"] = str(index + 1)
        return httpx2.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body.get("id"),
                "result": {"metaData": meta, "data": self.pages[index]},
            },
        )


async def _enterprise_wide(
    mock_vco_client: MockVcoClientFactory, pages: _EdgePages
) -> LinkResolver:
    resolver = LinkResolver(await mock_vco_client(pages.handler))
    await resolver.load(ResolverContext(enterprise_id=1))
    return resolver


async def test_enterprise_wide_load_resolves_by_internal_id_and_id(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    pages = _EdgePages(
        [
            [_wire_edge(10, [_wire_link(1, 10, "mac-a", "isp-a")])],
            [
                _wire_edge(
                    20,
                    [
                        _wire_link(2, 20, "mac-b", "isp-b"),
                        _wire_link(3, 20, "mac-c", "isp-c"),
                    ],
                )
            ],
        ]
    )
    resolver = await _enterprise_wide(mock_vco_client, pages)

    expected = LinkIdentity(
        name="isp-c", id=3, logical_id="mac-c", internal_id=uuid.UUID(int=3), edge_id=20
    )
    assert resolver.lookup_key(LinkInternalId(uuid.UUID(int=3))) == expected
    assert resolver.lookup_key(LinkId(3)) == expected
    assert resolver.lookup_key(LinkId(1)).edge_id == 10
    assert len(resolver.identities()) == 3
    assert len(pages.requests) == 2


async def test_enterprise_wide_load_reads_pages_of_2000_with_fields_needed(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    pages = _EdgePages([[_wire_edge(10, [_wire_link(1, 10, "mac-a", "isp-a")])]])
    _ = await _enterprise_wide(mock_vco_client, pages)

    (body,) = pages.requests
    assert body["method"] == "enterprise/getEnterpriseEdges"
    params = body["params"]
    assert params["limit"] == 2000
    assert params["with"] == ["links"]
    assert params["fieldsNeeded"] == ["id", "name", "logicalId", "enterpriseId"]
    assert params["enterpriseId"] == 1
    assert params["filters"] == {
        "or": [
            {"field": "edgeState", "operator": "is", "value": "NEVER_ACTIVATED"},
            {"field": "edgeState", "operator": "isNot", "value": "NEVER_ACTIVATED"},
        ]
    }
    assert "edgeIds" not in params


async def test_enterprise_wide_load_skips_a_link_without_an_internal_id(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    bare = {"id": 4, "edgeId": 10, "logicalId": "mac-d"}
    pages = _EdgePages([[_wire_edge(10, [bare, _wire_link(1, 10, "mac-a", "isp-a")])]])
    resolver = await _enterprise_wide(mock_vco_client, pages)

    assert [identity.id for identity in resolver.identities()] == [1]


async def test_enterprise_wide_load_names_a_link_without_a_name_by_its_id(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    link = {"id": 4, "internalId": str(uuid.UUID(int=4))}
    pages = _EdgePages([[_wire_edge(10, [link])]])
    resolver = await _enterprise_wide(mock_vco_client, pages)

    identity = resolver.lookup_key(LinkId(4))
    assert (identity.name, identity.logical_id) == ("4", "")


async def test_enterprise_wide_load_refuses_logical_id_and_name(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    pages = _EdgePages(
        [
            [
                _wire_edge(10, [_wire_link(1, 10, "mac-a", "wan")]),
                _wire_edge(20, [_wire_link(2, 20, "mac-a", "wan")]),
            ]
        ]
    )
    resolver = await _enterprise_wide(mock_vco_client, pages)

    with pytest.raises(ResolutionError) as by_logical_id:
        _ = resolver.lookup_key(LinkLogicalId("mac-a"))
    with pytest.raises(ResolutionError) as by_name:
        _ = resolver.lookup("wan")
    with pytest.raises(ResolutionError) as by_name_key:
        _ = resolver.lookup_key(LinkName("wan"))
    assert str(by_logical_id.value) == _EDGES_MESSAGE
    assert str(by_name.value) == _EDGES_MESSAGE
    assert str(by_name_key.value) == _EDGES_MESSAGE
    assert len(resolver.identities()) == 2


async def test_enterprise_wide_load_on_recorded_edges(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    replay = Replay({"enterprise/getEnterpriseEdges": "edges"})
    resolver = LinkResolver(await mock_vco_client(replay.handler))
    await resolver.load(ResolverContext(enterprise_id=1))

    assert len(resolver.identities()) == 17
    for row in recording("det_full")["data"]:
        identity = resolver.lookup_key(LinkInternalId(uuid.UUID(row["linkLogicalId"])))
        assert identity.internal_id == uuid.UUID(row["linkLogicalId"])


async def test_per_edge_load_unchanged() -> None:
    link = SimpleNamespace(
        display_name="GE1",
        name="GE1",
        id_=5,
        logical_id="link-1",
        internal_id=uuid.UUID(int=5),
    )
    client = _fake_client(get_edge=SimpleNamespace(recent_links=[link]))
    resolver = LinkResolver(client)
    await resolver.load(ResolverContext(enterprise_id=1, edge_id=7))

    assert resolver.lookup_key(LinkLogicalId("link-1")) == _GE1
    assert resolver.lookup("GE1") == _GE1
    assert resolver.lookup_key(LinkId(5)) == _GE1


async def test_per_edge_load_lifts_the_enterprise_wide_restriction(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    pages = _EdgePages([[_wire_edge(10, [_wire_link(1, 10, "mac-a", "wan")])]])
    resolver = await _enterprise_wide(mock_vco_client, pages)
    link = SimpleNamespace(
        display_name="GE1",
        name="GE1",
        id_=5,
        logical_id="link-1",
        internal_id=uuid.UUID(int=5),
    )
    resolver._client = _fake_client(  # pyright: ignore[reportPrivateUsage]
        get_edge=SimpleNamespace(recent_links=[link])
    )
    await resolver.load(ResolverContext(enterprise_id=1, edge_id=7))

    assert resolver.lookup_key(LinkLogicalId("link-1")) == _GE1
    assert resolver.lookup("GE1") == _GE1


async def test_an_unloaded_copy_of_an_enterprise_wide_resolver_holds_nothing(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    pages = _EdgePages([[_wire_edge(10, [_wire_link(1, 10, "mac-a", "wan")])]])
    resolver = await _enterprise_wide(mock_vco_client, pages)

    twin = resolver.unloaded()

    assert not twin.loaded
    assert not twin.identities()
    with pytest.raises(ResolutionError, match="No link has logical_id mac-a"):
        _ = twin.lookup_key(LinkLogicalId("mac-a"))


@final
class _FailingSecondPage:
    def __init__(self) -> None:
        self.edge: GetEnterpriseEdgesItem = GetEnterpriseEdgesItem.model_validate(
            _wire_edge(10, [_wire_link(1, 10, "mac-a", "wan")])
        )

    def get_enterprise_edges(
        self, request: object, *, filters: object = None
    ) -> Paged[GetEnterpriseEdgesItem]:
        del request, filters
        edge = self.edge

        async def fetch(
            _request: object,
        ) -> AsyncGenerator[PaginatedResult[GetEnterpriseEdgesItem]]:
            yield PaginatedResult.model_construct(
                metadata=PaginationMetadata(more=True, next_page_link="p0"),
                data=[edge],
            )
            raise RuntimeError("page 2 failed")

        return Paged(fetch, PaginatedVcoModel())

    @property
    def enterprise(self) -> SimpleNamespace:
        return stub_group(get_enterprise_edges=self.get_enterprise_edges)


@final
class _PagedEdges:
    def __init__(self, pages: list[list[GetEnterpriseEdgesItem]]) -> None:
        self.pages: list[list[GetEnterpriseEdgesItem]] = pages

    def get_enterprise_edges(
        self, request: object, *, filters: object = None
    ) -> Paged[GetEnterpriseEdgesItem]:
        del request, filters
        return Paged.from_pages(self.pages)

    async def portal_paginated(self, *args: object) -> None:
        del args
        raise AssertionError("resolver must read through the wrapper")

    @property
    def enterprise(self) -> SimpleNamespace:
        return stub_group(get_enterprise_edges=self.get_enterprise_edges)


async def test_link_resolver_enterprise_load_reads_wrapper() -> None:
    edge_a = GetEnterpriseEdgesItem.model_validate(
        _wire_edge(10, [_wire_link(1, 10, "mac-a", "wan")])
    )
    edge_b = GetEnterpriseEdgesItem.model_validate(
        _wire_edge(11, [_wire_link(2, 11, "mac-b", "wan")])
    )
    client = _PagedEdges([[edge_a], [edge_b]])
    resolver = LinkResolver(cast("VcoClientProtocol", cast("object", client)))

    await resolver.load(ResolverContext(enterprise_id=1))

    assert [identity.id for identity in resolver.identities()] == [1, 2]


async def test_edge_resolver_sends_max_page_size(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    pages = _EdgePages([[_wire_edge(10, [])]])
    resolver = EdgeResolver(await mock_vco_client(pages.handler))

    await resolver.load(ResolverContext(enterprise_id=1))

    (body,) = pages.requests
    assert body["params"]["limit"] == GetEnterpriseEdges.max_page_size
    assert body["params"]["filters"] == {
        "or": [
            {"field": "edgeState", "operator": "is", "value": "NEVER_ACTIVATED"},
            {"field": "edgeState", "operator": "isNot", "value": "NEVER_ACTIVATED"},
        ]
    }


async def test_a_failed_enterprise_wide_load_leaves_the_resolver_as_it_was() -> None:
    link = SimpleNamespace(
        display_name="GE1",
        name="GE1",
        id_=5,
        logical_id="link-1",
        internal_id=uuid.UUID(int=5),
    )
    per_edge = _fake_client(get_edge=SimpleNamespace(recent_links=[link]))
    resolver = LinkResolver(per_edge)
    await resolver.load(ResolverContext(enterprise_id=1, edge_id=7))
    resolver._client = cast("VcoClientProtocol", cast("object", _FailingSecondPage()))  # pyright: ignore[reportPrivateUsage]

    with pytest.raises(RuntimeError, match="page 2 failed"):
        await resolver.load(ResolverContext(enterprise_id=1))

    assert resolver.loaded
    assert resolver.lookup_key(LinkLogicalId("link-1")) == _GE1
    assert resolver.lookup_key(LinkId(5)) == _GE1
    assert [identity.id for identity in resolver.identities()] == [5]
    with pytest.raises(ResolutionError, match="No link has id 1"):
        _ = resolver.lookup_key(LinkId(1))


async def test_a_failed_first_enterprise_wide_load_holds_nothing() -> None:
    resolver = LinkResolver(
        cast("VcoClientProtocol", cast("object", _FailingSecondPage()))
    )

    with pytest.raises(RuntimeError, match="page 2 failed"):
        await resolver.load(ResolverContext(enterprise_id=1))

    assert not resolver.loaded
    assert not resolver.identities()
    with pytest.raises(ResolutionError, match="No link has id 1"):
        _ = resolver.lookup_key(LinkId(1))


async def test_application_identity_has_its_category(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    replay = Replay(
        {"configuration/getApplications": "applications"}, folder="flows_events"
    )
    resolver = ApplicationResolver(await mock_vco_client(replay.handler))
    assert resolver.category_name(20) is None
    await resolver.load(ResolverContext(enterprise_id=1))
    identity = resolver.lookup_key(ApplicationId(4094))
    assert identity.name == "SD-WAN Control"
    assert identity.category == "SD-WAN"
    assert resolver.category_name(20) == "SD-WAN"
    assert resolver.category_name(99) is None
    assert resolver.category_name(-1) is None
    assert resolver.unloaded().category_name(20) is None
