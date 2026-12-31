from datetime import UTC, datetime
from typing import Final

import httpx2
import pytest
from pydantic import SecretStr
from pyvelo.client import VcoClient
from pyvelo.client.exceptions import VcoReadOnlyError
from pyvelo.client.schemas.edge import (
    ActivationKeyResult,
    CancelEdgeReactivation,
    RenewEdgeActivationKey,
    RequestEdgeReactivation,
)
from pyvelo.testing import make_jsonrpc_response

from ._client_support import make_client
from ._type_support import JsonObject, parse_json_object

REQUESTED: Final = RequestEdgeReactivation(edge_id=7, enterprise_id=1)
CANCELED: Final = CancelEdgeReactivation(id_=7, enterprise_id=1)
RENEWED: Final = RenewEdgeActivationKey(id_=7, enterprise_id=1)
KEY: Final[JsonObject] = {
    "activationKey": "0000-0000-0000-0001",
    "activationKeyExpires": "2027-01-28T10:00:00.000Z",
}


def client_into(
    arrived: list[JsonObject], result: JsonObject, *, read_only: bool = False
) -> VcoClient:
    def answer(request: httpx2.Request) -> httpx2.Response:
        arrived.append(parse_json_object(request.content))
        return httpx2.Response(200, json=make_jsonrpc_response(result))

    return make_client(answer, read_only=read_only)


async def test_a_request_names_the_edge_by_edge_id_and_the_other_calls_by_id() -> None:
    arrived: list[JsonObject] = []
    _ = await client_into(arrived, KEY).edge.request_edge_reactivation.send(REQUESTED)
    canceled = await client_into(
        arrived, {"rows": 1}
    ).edge.cancel_edge_reactivation.send(CANCELED)
    _ = await client_into(arrived, KEY).edge.renew_edge_activation_key.send(RENEWED)
    assert [(one["method"], one["params"]) for one in arrived] == [
        ("edge/edgeRequestReactivation", {"edgeId": 7, "enterpriseId": 1}),
        ("edge/edgeCancelReactivation", {"id": 7, "enterpriseId": 1}),
        ("edge/updateEdgeActivationKeyExpires", {"id": 7, "enterpriseId": 1}),
    ]
    assert canceled.rows == 1


async def test_a_request_and_a_renewal_answer_the_new_key_and_its_expiry() -> None:
    edge = client_into([], KEY).edge
    requested = await edge.request_edge_reactivation.send(REQUESTED)
    renewed = await edge.renew_edge_activation_key.send(RENEWED)
    assert (
        requested
        == renewed
        == ActivationKeyResult(
            activation_key=SecretStr("0000-0000-0000-0001"),
            activation_key_expires=datetime(2027, 1, 28, 10, tzinfo=UTC),
        )
    )


async def test_a_read_only_client_sends_none_of_them() -> None:
    arrived: list[JsonObject] = []
    edge = client_into(arrived, KEY, read_only=True).edge
    with pytest.raises(VcoReadOnlyError, match="edge/edgeRequestReactivation"):
        _ = await edge.request_edge_reactivation.send(REQUESTED)
    with pytest.raises(VcoReadOnlyError, match="edge/edgeCancelReactivation"):
        _ = await edge.cancel_edge_reactivation.send(CANCELED)
    with pytest.raises(VcoReadOnlyError, match="edge/updateEdgeActivationKeyExpires"):
        _ = await edge.renew_edge_activation_key.send(RENEWED)
    assert arrived == []
