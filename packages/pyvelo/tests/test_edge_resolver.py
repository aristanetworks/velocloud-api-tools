"""Tests for EdgeResolver."""

import uuid
from collections.abc import Sequence
from types import SimpleNamespace
from typing import cast

import pytest
from pyvelo.client.enums.edge import EdgeField, EdgeState
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.edge_filter_spec import EVERY_EDGE_STATE
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges, GetEnterpriseEdgesItem
from pyvelo.core.filters import Filter
from pyvelo.core.identity import EdgeId, EdgeIdentity, EdgeLogicalId
from pyvelo.resolvers.base import ResolverContext
from pyvelo.resolvers.edge import EdgeResolver
from pyvelo.testing.operations import stub_group

EDGE1_UUID = uuid.UUID("11111111-1111-1111-1111-111111111111")
EDGE2_UUID = uuid.UUID("22222222-2222-2222-2222-222222222222")


class FakeEdgeClient:
    def __init__(self, edges: Sequence[GetEnterpriseEdgesItem]) -> None:
        self.edges: list[GetEnterpriseEdgesItem] = list(edges)
        self.requests: list[GetEnterpriseEdges] = []
        self.filters: list[Filter | None] = []

    async def get_enterprise_edges(
        self, request: GetEnterpriseEdges, *, filters: Filter | None = None
    ) -> Sequence[GetEnterpriseEdgesItem]:
        self.requests.append(request)
        self.filters.append(filters)
        return self.edges

    @property
    def enterprise(self) -> SimpleNamespace:
        return stub_group(get_enterprise_edges=self.get_enterprise_edges)


def _edge(
    id_: int,
    name: str | None,
    logical_id: uuid.UUID,
    model_number: str | None = None,
) -> GetEnterpriseEdgesItem:
    return GetEnterpriseEdgesItem(
        id_=id_, name=name, logical_id=logical_id, model_number=model_number
    )


def _client_protocol(client: FakeEdgeClient) -> VcoClientProtocol:
    return cast("VcoClientProtocol", cast("object", client))


class TestEdgeResolver:
    @pytest.fixture
    def mock_client(self) -> FakeEdgeClient:
        return FakeEdgeClient(
            [
                _edge(id_=1, name="Branch-NYC", logical_id=EDGE1_UUID),
                _edge(id_=2, name="Branch-LAX", logical_id=EDGE2_UUID),
            ]
        )

    @pytest.fixture
    async def resolver(self, mock_client: FakeEdgeClient) -> EdgeResolver:
        r = EdgeResolver(_client_protocol(mock_client))
        await r.load(ResolverContext(enterprise_id=42))
        return r

    async def test_resolve_by_name(self, resolver: EdgeResolver) -> None:
        identity = await resolver.resolve("Branch-NYC")
        assert identity.name == "Branch-NYC"
        assert identity.id == 1
        assert identity.logical_id == EDGE1_UUID

    async def test_resolve_second_edge(self, resolver: EdgeResolver) -> None:
        identity = await resolver.resolve("Branch-LAX")
        assert identity.name == "Branch-LAX"
        assert identity.id == 2

    async def test_resolve_unknown(self, resolver: EdgeResolver) -> None:
        with pytest.raises(KeyError, match=r"Unknown edge.*nonexistent"):
            _ = await resolver.resolve("nonexistent")

    async def test_lookup_key_by_id(self, resolver: EdgeResolver) -> None:
        assert resolver.lookup_key(EdgeId(1)).name == "Branch-NYC"

    async def test_lookup_key_by_logical_id(self, resolver: EdgeResolver) -> None:
        assert resolver.lookup_key(EdgeLogicalId(EDGE2_UUID)).name == "Branch-LAX"

    def test_identity_type(self, mock_client: FakeEdgeClient) -> None:
        assert EdgeResolver(_client_protocol(mock_client)).identity_type is EdgeIdentity

    async def test_load_reads_every_edge_state(self) -> None:
        never = _edge(id_=3, name="Spare", logical_id=uuid.UUID(int=3))
        never.edge_state = EdgeState.NEVER_ACTIVATED
        client = FakeEdgeClient([never])
        r = EdgeResolver(_client_protocol(client))
        await r.load(ResolverContext(enterprise_id=42))
        assert client.filters == [EVERY_EDGE_STATE]
        assert (await r.resolve("Spare")).id == 3

    async def test_load_passes_enterprise_id(self, mock_client: FakeEdgeClient) -> None:
        r = EdgeResolver(_client_protocol(mock_client))
        await r.load(ResolverContext(enterprise_id=99))
        request = mock_client.requests[0]
        assert request.enterprise_id == 99

    async def test_load_sends_fields_needed_and_leaves_page_size_to_the_reader(
        self, mock_client: FakeEdgeClient
    ) -> None:
        r = EdgeResolver(_client_protocol(mock_client))
        await r.load(ResolverContext(enterprise_id=99))
        request = mock_client.requests[0]
        assert isinstance(request.fields_needed, list)
        assert set(request.fields_needed) == {
            EdgeField.ID,
            EdgeField.NAME,
            EdgeField.LOGICAL_ID,
            EdgeField.MODEL_NUMBER,
        }
        assert "limit" not in request.model_fields_set

    async def test_load_without_enterprise_id(
        self, mock_client: FakeEdgeClient
    ) -> None:
        r = EdgeResolver(_client_protocol(mock_client))
        await r.load(ResolverContext())
        # Should still work, enterprise_id stays MISSING
        result = await r.resolve("Branch-NYC")
        assert result.id == 1

    async def test_edges_with_none_name_skipped(
        self, mock_client: FakeEdgeClient
    ) -> None:
        mock_client.edges = [
            _edge(id_=1, name="Branch-NYC", logical_id=EDGE1_UUID),
            _edge(id_=3, name=None, logical_id=uuid.UUID(int=3)),
        ]
        r = EdgeResolver(_client_protocol(mock_client))
        await r.load(ResolverContext())
        assert (await r.resolve("Branch-NYC")).id == 1
        with pytest.raises(KeyError, match="Unknown edge"):
            _ = await r.resolve("None")

    async def test_resolve_case_insensitive(self, resolver: EdgeResolver) -> None:
        identity = await resolver.resolve("branch-nyc")
        assert identity.name == "Branch-NYC"
        assert identity.id == 1

    async def test_resolve_case_insensitive_upper(self, resolver: EdgeResolver) -> None:
        identity = await resolver.resolve("BRANCH-LAX")
        assert identity.name == "Branch-LAX"
        assert identity.id == 2

    async def test_resolve_near_miss_raises(self, mock_client: FakeEdgeClient) -> None:
        mock_client.edges = [
            _edge(id_=1, name="Example-Edge", logical_id=EDGE1_UUID),
            _edge(id_=2, name="DC-Primary", logical_id=EDGE2_UUID),
        ]
        r = EdgeResolver(_client_protocol(mock_client))
        await r.load(ResolverContext())
        with pytest.raises(KeyError, match="Did you mean"):
            _ = await r.resolve("Example-Edg")

    async def test_resolve_fuzzy_ambiguous(self, resolver: EdgeResolver) -> None:
        with pytest.raises(KeyError, match="Did you mean"):
            _ = await resolver.resolve("Branch")
