from collections.abc import Awaitable, Callable
from typing import Any, NamedTuple

import httpx2
import pytest
from pydantic import MISSING
from pyvelo.client import VcoClient
from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.schemas.edge import GetEdgeConfigurationStack
from pyvelo.client.schemas.enterprise import (
    GetEnterpriseEdgeList,
    GetEnterpriseEdges,
    GetEnterpriseServices,
    GetObjectGroups,
)
from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.core.filters import F
from pyvelo.testing import make_jsonrpc_response

from ._client_support import make_client
from ._type_support import JsonObject, JsonValue, parse_json_object

ROWS: list[JsonValue] = [
    {"id": 1, "name": "a", "unknownKey": {"nested": [1, None]}},
    {"id": 2, "name": "b", "anotherUnknown": True},
]

type Read = Callable[[VcoClient, int | MISSING], Awaitable[list[dict[str, Any]]]]


class ReadCase(NamedTuple):
    method: str
    answer: JsonValue
    read: Read
    params: JsonObject


READS: list[ReadCase] = [
    ReadCase(
        "enterprise/getEnterpriseConfigurations",
        ROWS,
        lambda c, enterprise_id: c.enterprise.get_enterprise_configuration_rows(
            GetEnterpriseConfigurations(enterprise_id=enterprise_id)
        ),
        {"enterpriseId": 1},
    ),
    ReadCase(
        "enterprise/getEnterpriseServices",
        ROWS,
        lambda c, enterprise_id: c.enterprise.get_enterprise_service_rows(
            GetEnterpriseServices(enterprise_id=enterprise_id)
        ),
        {"enterpriseId": 1},
    ),
    ReadCase(
        "enterprise/getObjectGroups",
        ROWS,
        lambda c, enterprise_id: c.enterprise.get_object_group_rows(
            GetObjectGroups(
                enterprise_id=enterprise_id, type_=ObjectGroupType.ADDRESS_GROUP
            )
        ),
        {"enterpriseId": 1, "type": "address_group"},
    ),
    ReadCase(
        "enterprise/getEnterpriseEdgeList",
        {"data": ROWS, "metaData": {"more": False}},
        lambda c, enterprise_id: c.enterprise.get_enterprise_edge_list_rows(
            GetEnterpriseEdgeList(enterprise_id=enterprise_id)
        ),
        {
            "enterpriseId": 1,
            "limit": 2000,
            "_filterSpec": True,
            "sortBy": [{"attribute": "id", "type": "ASC"}],
        },
    ),
    ReadCase(
        "enterprise/getEnterpriseEdges",
        {"data": ROWS, "metaData": {"more": False}},
        lambda c, enterprise_id: c.enterprise.get_enterprise_edge_rows(
            GetEnterpriseEdges(enterprise_id=enterprise_id, limit=100),
            F.edge_state == "CONNECTED",
        ),
        {
            "enterpriseId": 1,
            "limit": 100,
            "_filterSpec": True,
            "filters": {"field": "edgeState", "operator": "is", "value": "CONNECTED"},
        },
    ),
    ReadCase(
        "edge/getEdgeConfigurationStack",
        ROWS,
        lambda c, enterprise_id: c.edge.get_edge_configuration_stack_rows(
            GetEdgeConfigurationStack(edge_id=7, enterprise_id=enterprise_id)
        ),
        {"edgeId": 7, "enterpriseId": 1},
    ),
]


def _answering(
    result: JsonValue, sent: list[JsonObject]
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handle(request: httpx2.Request) -> httpx2.Response:
        sent.append(parse_json_object(request.content))
        return httpx2.Response(200, json=make_jsonrpc_response(result))

    return handle


@pytest.mark.parametrize("case", READS, ids=[case.method for case in READS])
@pytest.mark.parametrize("read_only", [False, True])
@pytest.mark.parametrize(
    ("client_default", "enterprise_id"),
    [(None, 1), (1, MISSING)],
    ids=["stated enterprise", "default enterprise"],
)
async def test_rows_come_back_as_sent_unknown_keys_included(
    case: ReadCase,
    client_default: int | None,
    enterprise_id: int | MISSING,
    *,
    read_only: bool,
) -> None:
    sent: list[JsonObject] = []
    client = make_client(
        _answering(case.answer, sent), enterprise_id=client_default, read_only=read_only
    )
    assert await case.read(client, enterprise_id) == ROWS
    assert [(body["method"], body["params"]) for body in sent] == [
        (case.method, case.params)
    ]
