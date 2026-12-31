from collections.abc import Awaitable, Callable
from typing import NamedTuple

import httpx2
import pytest
from pydantic import MISSING
from pyvelo.client.exceptions import (
    VcoNothingChangedError,
    VcoReadOnlyError,
    VcoUnconfirmedError,
)
from pyvelo.client.method_classes import READ_METHODS, WRITE_METHODS
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    ConfigurationUpdate,
    UpdateConfiguration,
)
from pyvelo.client.schemas.diagnostic_bundles import (
    DeleteDiagnosticBundle,
    UpdateDiagnosticBundle,
    UpdateDiagnosticBundleFields,
)
from pyvelo.client.schemas.edge import (
    EdgeAttributesUpdate,
    RequestEdgeHaFailover,
    SetEdgeEnterpriseConfiguration,
    SetSecureDeviceSecretsOption,
    UpdateEdgeAttributes,
)
from pyvelo.testing import make_jsonrpc_response

from ._client_support import make_client, whole_or_of_enterprise_1
from ._type_support import JsonObject, parse_json_object

type Write = Callable[[VcoClientProtocol, int | MISSING], Awaitable[None]]


class WriteCase(NamedTuple):
    method: str
    write: Write
    params: JsonObject


WRITES: list[WriteCase] = [
    WriteCase(
        "edge/setSecureDeviceSecretsOption",
        lambda c, enterprise_id: c.edge.set_secure_device_secrets_option.send(
            SetSecureDeviceSecretsOption(
                edge_id=7, value=False, enterprise_id=enterprise_id
            )
        ),
        {"edgeId": 7, "value": False, "enterpriseId": 1},
    ),
    WriteCase(
        "edge/setEdgeEnterpriseConfiguration",
        lambda c, enterprise_id: c.edge.set_edge_enterprise_configuration.send(
            SetEdgeEnterpriseConfiguration(
                edge_id=7, configuration_id=11, enterprise_id=enterprise_id
            )
        ),
        {"edgeId": 7, "configurationId": 11, "enterpriseId": 1},
    ),
    WriteCase(
        "configuration/updateConfiguration",
        lambda c, enterprise_id: c.configuration.update_configuration.send(
            UpdateConfiguration(
                id_=11,
                enterprise_id=enterprise_id,
                update=ConfigurationUpdate(name="ut1-spoke-x"),
            )
        ),
        {"id": 11, "enterpriseId": 1, "_update": {"name": "ut1-spoke-x"}},
    ),
    WriteCase(
        "edge/updateEdgeAttributes",
        lambda c, enterprise_id: c.edge.update_edge_attributes.send(
            UpdateEdgeAttributes(
                id_=7,
                enterprise_id=enterprise_id,
                update=EdgeAttributesUpdate(name="ut1-core-1"),
            )
        ),
        {"id": 7, "enterpriseId": 1, "_update": {"name": "ut1-core-1"}},
    ),
    WriteCase(
        "edge/edgeRequestEdgeHaFailover",
        lambda c, enterprise_id: c.edge.request_edge_ha_failover.send(
            RequestEdgeHaFailover(edge_id=7, enterprise_id=enterprise_id)
        ),
        {"edgeId": 7, "enterpriseId": 1},
    ),
    WriteCase(
        "diagnosticBundle/deleteDiagnosticBundle",
        lambda c, enterprise_id: c.diagnostic_bundle.delete_diagnostic_bundle.send(
            DeleteDiagnosticBundle(id_=5, enterprise_id=enterprise_id)
        ),
        {"id": 5, "enterpriseId": 1},
    ),
    WriteCase(
        "diagnosticBundle/updateDiagnosticBundle",
        lambda c, enterprise_id: c.diagnostic_bundle.update_diagnostic_bundle.send(
            UpdateDiagnosticBundle(
                id_=5,
                enterprise_id=enterprise_id,
                update=UpdateDiagnosticBundleFields(age_out_time=None),
            )
        ),
        {"id": 5, "enterpriseId": 1, "_update": {"ageOutTime": None}},
    ),
]
IDS = [case.method for case in WRITES]


def _capture(
    sent: list[JsonObject], answer: JsonObject | None = None
) -> Callable[[httpx2.Request], httpx2.Response]:
    result = {"rows": 1} if answer is None else answer

    def handle(request: httpx2.Request) -> httpx2.Response:
        sent.append(parse_json_object(request.content))
        return httpx2.Response(200, json=make_jsonrpc_response(result))

    return handle


@pytest.mark.parametrize("case", WRITES, ids=IDS)
@pytest.mark.parametrize(
    ("of_one_enterprise", "enterprise_id"),
    [(False, 1), (True, MISSING)],
    ids=["stated enterprise", "enterprise of the client"],
)
async def test_each_write_sends_its_method_and_params(
    case: WriteCase, enterprise_id: int | MISSING, *, of_one_enterprise: bool
) -> None:
    sent: list[JsonObject] = []
    whole = make_client(_capture(sent))
    client = whole_or_of_enterprise_1(whole, of_one_enterprise=of_one_enterprise)
    await case.write(client, enterprise_id)
    assert [(body["method"], body["params"]) for body in sent] == [
        (case.method, case.params)
    ]


@pytest.mark.parametrize("case", WRITES, ids=IDS)
async def test_a_read_only_client_refuses_each_write_before_sending(
    case: WriteCase,
) -> None:
    sent: list[JsonObject] = []
    client = make_client(_capture(sent), read_only=True)
    with pytest.raises(VcoReadOnlyError, match=case.method):
        await case.write(client, 1)
    assert sent == []
    assert case.method in WRITE_METHODS
    assert case.method not in READ_METHODS


@pytest.mark.parametrize("case", WRITES, ids=IDS)
async def test_each_write_answered_with_an_error_raises_it(case: WriteCase) -> None:
    client = make_client(_capture([], {"rows": 1, "error": "busy"}))
    with pytest.raises(VcoUnconfirmedError) as caught:
        await case.write(client, 1)
    assert caught.value.error == "busy"


UNCOUNTED = "edge/edgeRequestEdgeHaFailover"


@pytest.mark.parametrize("answer", [{}, {"rows": 0}], ids=["no count", "no rows"])
@pytest.mark.parametrize("case", WRITES, ids=IDS)
async def test_only_a_failover_needs_no_changed_row(
    case: WriteCase, answer: JsonObject
) -> None:
    client = make_client(_capture([], answer))
    if case.method == UNCOUNTED:
        await case.write(client, 1)
        return
    with pytest.raises(VcoUnconfirmedError) as caught:
        await case.write(client, 1)
    assert isinstance(caught.value, VcoNothingChangedError) is ("rows" in answer)
