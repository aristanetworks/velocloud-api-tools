import uuid
from unittest.mock import AsyncMock

import pytest
from pydantic import MISSING
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.groups.enterprise import enterprise_identity
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.enterprise import EnterpriseResult
from pyvelo.core.identity import EnterpriseId, EnterpriseIdentity, EnterpriseName
from pyvelo.resolvers.base import ResolverContext
from pyvelo.resolvers.enterprise import EnterpriseResolver

LOGICAL_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def _client(**extra: object) -> AsyncMock:
    client = AsyncMock(spec=VcoClientProtocol)
    client.enterprise = AsyncMock()
    wire = {"id": 7, "created": "2020-01-01T00:00:00.000Z", "name": "Ent", **extra}
    client.enterprise.get_enterprise.send.return_value = (
        EnterpriseResult.model_validate(wire)
    )
    return client


async def test_the_identity_of_an_enterprise() -> None:
    client = _client(logicalId=LOGICAL_ID)
    identity = await enterprise_identity(client.enterprise, 7)
    assert identity == EnterpriseIdentity(7, uuid.UUID(LOGICAL_ID), "Ent")
    assert client.enterprise.get_enterprise.send.await_args.args[0].enterprise_id == 7


async def test_the_identity_without_an_enterprise_id_asks_for_none() -> None:
    client = _client(logicalId=LOGICAL_ID)
    await enterprise_identity(client.enterprise, None)
    assert (
        client.enterprise.get_enterprise.send.await_args.args[0].enterprise_id
        is MISSING
    )


async def test_an_answer_without_a_logical_id_names_the_enterprise() -> None:
    with pytest.raises(VcoOperationError, match="Ent"):
        await enterprise_identity(_client().enterprise, 7)


async def test_the_resolver_finds_the_enterprise_by_id_and_name() -> None:
    resolver = EnterpriseResolver(_client(logicalId=LOGICAL_ID))
    await resolver.load(ResolverContext(enterprise_id=7))
    identity = resolver.lookup_key(EnterpriseId(7))
    assert identity.logical_id == uuid.UUID(LOGICAL_ID)
    assert identity == EnterpriseIdentity(7, uuid.UUID(LOGICAL_ID), "Ent")
    assert resolver.lookup_key(EnterpriseName("ent")) == identity
