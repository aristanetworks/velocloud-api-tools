import uuid
from unittest.mock import AsyncMock

import pytest
from pydantic import MISSING
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.enterprise import EnterpriseResult
from pyvelo.core.identity import EnterpriseId, EnterpriseIdentity, EnterpriseName
from pyvelo.resolvers.base import ResolverContext
from pyvelo.resolvers.enterprise import EnterpriseResolver, enterprise_logical_id

LOGICAL_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def _client(**extra: object) -> AsyncMock:
    client = AsyncMock()
    wire = {"id": 7, "created": "2020-01-01T00:00:00.000Z", "name": "Ent", **extra}
    client.get_enterprise.return_value = EnterpriseResult.model_validate(wire)
    return client


def _as_protocol(client: AsyncMock) -> VcoClientProtocol:
    return client


@pytest.mark.asyncio
async def test_the_logical_id_of_an_enterprise() -> None:
    client = _client(logicalId=LOGICAL_ID)
    assert await enterprise_logical_id(_as_protocol(client), 7) == uuid.UUID(LOGICAL_ID)
    assert client.get_enterprise.await_args.args[0].enterprise_id == 7


@pytest.mark.asyncio
async def test_the_logical_id_without_an_enterprise_id_asks_for_none() -> None:
    client = _client(logicalId=LOGICAL_ID)
    await enterprise_logical_id(_as_protocol(client), None)
    assert client.get_enterprise.await_args.args[0].enterprise_id is MISSING


@pytest.mark.asyncio
async def test_an_answer_without_a_logical_id_names_the_enterprise() -> None:
    with pytest.raises(VcoOperationError, match="Ent"):
        await enterprise_logical_id(_as_protocol(_client()), 7)


@pytest.mark.asyncio
async def test_the_resolver_finds_the_enterprise_by_id_and_name() -> None:
    resolver = EnterpriseResolver(_as_protocol(_client(logicalId=LOGICAL_ID)))
    await resolver.load(ResolverContext(enterprise_id=7))
    identity = resolver.lookup_key(EnterpriseId(7))
    assert identity.logical_id == uuid.UUID(LOGICAL_ID)
    assert identity == EnterpriseIdentity(7, uuid.UUID(LOGICAL_ID), "Ent")
    assert resolver.lookup_key(EnterpriseName("ent")) == identity
