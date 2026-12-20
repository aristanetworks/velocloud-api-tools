"""Tests for SegmentResolver."""

import uuid
from collections.abc import Sequence
from types import SimpleNamespace
from typing import cast

import pytest
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.enterprise import GetEnterpriseNetworkSegments
from pyvelo.core.identity import (
    ResolutionError,
    SegmentId,
    SegmentIdentity,
    SegmentLogicalId,
    SegmentObjectId,
)
from pyvelo.resolvers.base import ResolverContext
from pyvelo.resolvers.segment import SegmentResolver
from pyvelo.testing import FakeSegment
from pyvelo.testing.operations import stub_group

GLOBAL_UUID = uuid.UUID("12345678-1234-1234-1234-123456789abc")
PCI_UUID = uuid.UUID("abcdef01-abcd-abcd-abcd-abcdef012345")


def _fake_segments() -> list[FakeSegment]:
    return [
        FakeSegment(
            id_=100, name="Global Segment", logical_id=GLOBAL_UUID, segment_id=0
        ),
        FakeSegment(id_=101, name="PCI", logical_id=PCI_UUID, segment_id=1),
    ]


class FakeSegmentClient:
    def __init__(self, segments: Sequence[FakeSegment]) -> None:
        self.segments: list[FakeSegment] = list(segments)
        self.requests: list[GetEnterpriseNetworkSegments] = []

    async def get_enterprise_network_segments(
        self, request: GetEnterpriseNetworkSegments
    ) -> Sequence[FakeSegment]:
        self.requests.append(request)
        return self.segments

    @property
    def enterprise(self) -> SimpleNamespace:
        return stub_group(
            get_enterprise_network_segments=self.get_enterprise_network_segments
        )


def _client_protocol(client: FakeSegmentClient) -> VcoClientProtocol:
    return cast("VcoClientProtocol", cast("object", client))


class TestSegmentResolver:
    @pytest.fixture
    def mock_client(self) -> FakeSegmentClient:
        return FakeSegmentClient(_fake_segments())

    @pytest.fixture
    async def resolver(self, mock_client: FakeSegmentClient) -> SegmentResolver:
        r = SegmentResolver(_client_protocol(mock_client))
        await r.load(ResolverContext(enterprise_id=42))
        return r

    async def test_resolve_by_name(self, resolver: SegmentResolver) -> None:
        identity = await resolver.resolve("Global Segment")
        assert identity.name == "Global Segment"
        assert identity.segment_id == 0
        assert identity.object_id == 100
        assert identity.logical_id == GLOBAL_UUID

    async def test_resolve_second_segment(self, resolver: SegmentResolver) -> None:
        identity = await resolver.resolve("PCI")
        assert identity.name == "PCI"
        assert identity.segment_id == 1
        assert identity.object_id == 101

    async def test_resolve_unknown_name(self, resolver: SegmentResolver) -> None:
        with pytest.raises(KeyError, match=r"Unknown segment.*nonexistent"):
            _ = await resolver.resolve("nonexistent")

    async def test_lookup_key_by_segment_id(self, resolver: SegmentResolver) -> None:
        assert resolver.lookup_key(SegmentId(0)).name == "Global Segment"

    async def test_lookup_key_by_object_id(self, resolver: SegmentResolver) -> None:
        assert resolver.lookup_key(SegmentObjectId(101)).name == "PCI"

    async def test_lookup_key_by_logical_id(self, resolver: SegmentResolver) -> None:
        assert resolver.lookup_key(SegmentLogicalId(GLOBAL_UUID)).name == (
            "Global Segment"
        )

    def test_identity_type(self, mock_client: FakeSegmentClient) -> None:
        assert (
            SegmentResolver(_client_protocol(mock_client)).identity_type
            is SegmentIdentity
        )

    async def test_load_passes_enterprise_id(
        self, mock_client: FakeSegmentClient
    ) -> None:
        r = SegmentResolver(_client_protocol(mock_client))
        await r.load(ResolverContext(enterprise_id=99))
        request = mock_client.requests[0]
        assert request.enterprise_id == 99

    async def test_load_without_enterprise_id(
        self, mock_client: FakeSegmentClient
    ) -> None:
        r = SegmentResolver(_client_protocol(mock_client))
        await r.load(ResolverContext())
        result = await r.resolve("Global Segment")
        assert result.segment_id == 0


async def test_a_shared_name_asks_for_the_segment_id() -> None:
    client = FakeSegmentClient(
        [
            FakeSegment(id_=100, name="Dup", logical_id=uuid.UUID(int=1), segment_id=5),
            FakeSegment(id_=101, name="Dup", logical_id=uuid.UUID(int=2), segment_id=6),
        ]
    )
    resolver = SegmentResolver(_client_protocol(client))
    await resolver.load(ResolverContext(enterprise_id=42))

    with pytest.raises(ResolutionError) as shared:
        _ = resolver.lookup("Dup")

    assert shared.value.candidates == ["5", "6"]
    assert "give the segment ID of the one you mean" in str(shared.value)
