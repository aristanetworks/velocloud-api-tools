import uuid
from typing import Final
from unittest.mock import AsyncMock

import httpx2
import pytest
from manage_testing import RpcError
from pydantic import MISSING
from pyvelo.client import VcoClient
from pyvelo.client.exceptions import VcoOperationError, is_user_type_refusal
from pyvelo.client.groups.enterprise import EnterpriseGroup, enterprise_identity
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.enterprise import EnterpriseResult
from pyvelo.core.identity import (
    EnterpriseId,
    EnterpriseIdentity,
    EnterpriseName,
    ResolutionError,
    ResolverNotLoadedError,
)
from pyvelo.resolvers.base import ResolverContext
from pyvelo.resolvers.enterprise import EnterpriseResolver
from pyvelo.testing import make_jsonrpc_response
from token_vco import MSP_LIST as MSP
from token_vco import OPERATOR_LIST as OPERATOR
from token_vco import OWN_ENTERPRISE as OWN
from token_vco import closed_to

from ._client_support import make_client
from ._type_support import JsonObject, JsonValue, parse_json_object

LOGICAL_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
OTHER_LOGICAL_ID: Final = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
ACME_ROW: Final[JsonObject] = {
    "id": 7,
    "created": "2020-01-01T00:00:00.000Z",
    "name": "Acme",
    "logicalId": LOGICAL_ID,
}
OTHER_ROW: Final[JsonObject] = {
    **ACME_ROW,
    "id": 9,
    "name": "Other",
    "logicalId": OTHER_LOGICAL_ID,
}
ACME: Final = EnterpriseIdentity(7, uuid.UUID(LOGICAL_ID), "Acme")
OTHER: Final = EnterpriseIdentity(9, uuid.UUID(OTHER_LOGICAL_ID), "Other")


class Vco:
    def __init__(self, answers: dict[str, JsonValue | RpcError]) -> None:
        self.answers: dict[str, JsonValue | RpcError] = answers
        self.sent: list[tuple[JsonValue, JsonValue]] = []

    @property
    def methods(self) -> list[JsonValue]:
        return [method for method, _ in self.sent]

    def client(self) -> VcoClient:
        return make_client(self._answer)

    def _answer(self, request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        method = body["method"]
        assert isinstance(method, str)
        self.sent.append((method, body["params"]))
        answer = self.answers[method]
        if isinstance(answer, RpcError):
            error = {"code": answer.code, "message": answer.message}
            return httpx2.Response(
                200, json={"jsonrpc": "2.0", "id": 1, "error": error}
            )
        return httpx2.Response(200, json=make_jsonrpc_response(answer))


async def _loaded(vco: Vco) -> EnterpriseResolver:
    async with vco.client() as client:
        resolver = EnterpriseResolver(client)
        await resolver.load(ResolverContext())
    return resolver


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


async def test_an_operator_finds_every_enterprise() -> None:
    vco = Vco({OPERATOR: [ACME_ROW, OTHER_ROW]})
    resolver = await _loaded(vco)
    assert vco.methods == [OPERATOR]
    assert resolver.lookup("acme").enterprise_id == 7
    assert resolver.identities() == [ACME, OTHER]
    assert resolver.by_field("logical_id", uuid.UUID(OTHER_LOGICAL_ID)) == OTHER


async def test_a_name_of_two_enterprises_is_refused_with_both_ids() -> None:
    resolver = await _loaded(Vco({OPERATOR: [ACME_ROW, {**OTHER_ROW, "name": "Acme"}]}))
    with pytest.raises(ResolutionError, match=r"7.*9"):
        _ = resolver.lookup("Acme")


async def test_an_msp_finds_its_own_enterprises() -> None:
    vco = Vco({OPERATOR: closed_to("MSP_USER", OPERATOR), MSP: [ACME_ROW, OTHER_ROW]})
    resolver = await _loaded(vco)
    assert vco.methods == [OPERATOR, MSP]
    assert resolver.identities() == [ACME, OTHER]


async def test_an_enterprise_finds_itself() -> None:
    vco = Vco(
        {
            OPERATOR: closed_to("ENTERPRISE_USER", OPERATOR),
            MSP: closed_to("ENTERPRISE_USER", MSP),
            OWN: ACME_ROW,
        }
    )
    resolver = await _loaded(vco)
    assert vco.sent[-1] == (OWN, {})
    assert vco.methods == [OPERATOR, MSP, OWN]
    assert resolver.identities() == [ACME]


async def test_an_msp_without_customers_finds_none() -> None:
    vco = Vco({OPERATOR: closed_to("MSP_USER", OPERATOR), MSP: []})
    resolver = await _loaded(vco)
    assert vco.methods == [OPERATOR, MSP]
    assert resolver.loaded
    assert resolver.identities() == []


@pytest.mark.parametrize("right", [" [READ:ENTERPRISE]", "s"])
async def test_a_missing_right_ends_the_search(right: str) -> None:
    text = f"user does not have privilege{right} required to access [{OPERATOR}]"
    vco = Vco({OPERATOR: RpcError(-32603, text)})
    with pytest.raises(VcoOperationError) as refused:
        _ = await _loaded(vco)
    assert refused.value.error == text
    assert vco.methods == [OPERATOR]


async def test_another_error_ends_the_search() -> None:
    ended = RpcError(-32000, "tokenError [api token invalid]")
    vco = Vco({OPERATOR: closed_to("MSP_USER", OPERATOR), MSP: ended})
    with pytest.raises(VcoOperationError) as refused:
        _ = await _loaded(vco)
    assert (refused.value.code, refused.value.error) == (-32000, ended.message)
    assert vco.methods == [OPERATOR, MSP]


async def test_the_first_refusal_is_told_when_all_refuse() -> None:
    methods = (OPERATOR, MSP, OWN)
    vco = Vco({method: closed_to("OTHER_USER", method) for method in methods})
    with pytest.raises(VcoOperationError) as refused:
        _ = await _loaded(vco)
    assert refused.value.error == closed_to("OTHER_USER", OPERATOR).message
    assert vco.methods == [*methods]


async def test_a_named_enterprise_is_read_alone() -> None:
    vco = Vco({OWN: ACME_ROW})
    async with vco.client() as client:
        resolver = EnterpriseResolver(client)
        await resolver.load(ResolverContext(enterprise_id=7))
    assert vco.sent == [(OWN, {"enterpriseId": 7})]
    assert resolver.identities() == [ACME]


async def test_a_group_s_own_enterprise_is_read_alone() -> None:
    vco = Vco({OWN: ACME_ROW})
    async with vco.client() as client:
        client.enterprise = EnterpriseGroup(client, enterprise_id=7)
        resolver = EnterpriseResolver(client)
        await resolver.load(ResolverContext())
    assert vco.sent == [(OWN, {"enterpriseId": 7})]
    assert resolver.identities() == [ACME]


async def test_rows_without_a_name_or_logical_id_are_left_out() -> None:
    rows: list[JsonValue] = [
        {"id": 1, "logicalId": OTHER_LOGICAL_ID},
        {"id": 2, "name": None, "logicalId": OTHER_LOGICAL_ID},
        {"id": 3, "name": "Unfinished", "logicalId": None},
        ACME_ROW,
    ]
    vco = Vco({OPERATOR: closed_to("MSP_USER", OPERATOR), MSP: rows})
    assert (await _loaded(vco)).identities() == [ACME]


def test_a_lookup_before_the_load_says_so() -> None:
    resolver = EnterpriseResolver(Vco({}).client())
    with pytest.raises(ResolverNotLoadedError):
        _ = resolver.lookup("Acme")


async def test_a_failed_reload_keeps_what_was_loaded() -> None:
    vco = Vco({OPERATOR: [ACME_ROW]})
    async with vco.client() as client:
        resolver = EnterpriseResolver(client)
        await resolver.load(ResolverContext())
        vco.answers[OPERATOR] = RpcError(-32603, "not found")
        with pytest.raises(VcoOperationError):
            await resolver.load(ResolverContext())
    assert resolver.lookup("Acme") == ACME


def test_a_refusal_of_the_user_type_is_told_from_other_refusals() -> None:
    refusal = closed_to("MSP_USER", OPERATOR).message
    no_right = f"user does not have privileges required to access [{OPERATOR}]"
    assert is_user_type_refusal(VcoOperationError(OPERATOR, refusal, code=-32603))
    assert not is_user_type_refusal(VcoOperationError(OPERATOR, refusal, code=-32000))
    assert not is_user_type_refusal(VcoOperationError(OPERATOR, no_right, code=-32603))
