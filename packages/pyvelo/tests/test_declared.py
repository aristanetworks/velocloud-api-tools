from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from enum import Enum
from typing import Final, NamedTuple, cast, get_args
from uuid import UUID

import httpx2
import pytest
from pydantic import MISSING, ValidationError
from pyvelo.client import VcoClient
from pyvelo.client.endpoints import (
    Call,
    Counted,
    CountedRead,
    Declared,
    PagedRead,
)
from pyvelo.client.enums.metrics import FirewallIdpsViewBy
from pyvelo.client.enums.software_update import SoftwareUpdateType
from pyvelo.client.exceptions import (
    PRECONDITION_FAILED,
    ConfigConflictError,
    LayerUnknownError,
    VcoError,
    VcoOperationError,
)
from pyvelo.client.filters.spec import FilterError
from pyvelo.client.groups.edge import EdgeGroup
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.event import EventGroup
from pyvelo.client.groups.metrics import MetricsGroup
from pyvelo.client.operations.metrics import MetricsMixin
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleUpdate,
    GetConfigurationModules,
    UpdateConfigurationModule,
)
from pyvelo.client.schemas.edge_filter_spec import EVERY_EDGE_STATE
from pyvelo.client.schemas.enterprise import GetEnterpriseEdgeList, GetEnterpriseEdges
from pyvelo.client.schemas.event import GetEnterpriseEvents, GetEnterpriseEventsItem
from pyvelo.client.schemas.metrics import (
    GetEdgeAppMetrics,
    GetEdgeAppSeries,
    GetEdgeFirewallIdpsMetrics,
    GetEdgeFlowVisibilityMetrics,
)
from pyvelo.client.schemas.monitoring import (
    GetLinkDegradationDetails,
    LinkInsightsInterval,
)
from pyvelo.core import ApiInterval, VcoModel
from pyvelo.core.base import CountResult
from pyvelo.core.filters import All, F, S, Sort
from pyvelo.core.layers import Edge, Profile
from pyvelo.testing import MockVcoClientFactory, make_jsonrpc_response

from ._type_support import (
    JsonObject,
    JsonValue,
    paged_rows_handler,
    parse_json_object,
    recorder,
)

_PAGE: JsonObject = {"metaData": {"more": False}, "data": []}
_RESULTS: dict[str, object] = {
    "edge/getEdge": {"id": 7},
    "enterprise/getEnterpriseEdges": _PAGE,
    "event/getEnterpriseEventsList": _PAGE,
    "metrics/getEdgeLinkMetrics": [],
    "metrics/getEdgeLinkSeries": [],
}
_HOUR = ApiInterval(start=datetime(2026, 12, 1, tzinfo=UTC))
_LINK_EVENTS = F.event == "LINK_DEAD"


def _recorder(
    sent: list[JsonObject], answer: Callable[[str], object]
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(body)
        method = body["method"]
        assert isinstance(method, str)
        return httpx2.Response(200, json=make_jsonrpc_response(result=answer(method)))

    return handler


async def test_a_named_enterprise_wins_over_the_default(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(_recorder(sent, _RESULTS.__getitem__)) as client:
        _ = await EdgeGroup(client, enterprise_id=42).get_edge(enterprise_id=5, id_=7)
        _ = await client.edge.get_edge(id_=7)

    assert [body["params"] for body in sent] == [
        {"enterpriseId": 5, "id": 7},
        {"id": 7},
    ]


_CURRENT_OPERATIONS: Final = frozenset(
    name for name in vars(MetricsMixin) if not name.startswith("_")
)
_DECLARED: Final[Mapping[str, Declared[..., VcoModel, object]]] = {
    name: value
    for name, value in vars(MetricsGroup).items()
    if isinstance(value, Declared)
}
_PEER: Final = UUID("00000000-0000-4000-8000-000000000001")


def _value_for(annotation: object) -> JsonValue:
    if annotation is int:
        return 7
    if annotation is UUID:
        return str(_PEER)
    if annotation is ApiInterval:
        return _HOUR.model_dump(mode="json")
    if isinstance(annotation, type) and issubclass(annotation, Enum):
        return next(iter(annotation)).value
    args = get_args(annotation)
    if args and isinstance(args[0], type) and issubclass(args[0], Enum):
        return [next(iter(args[0])).value]
    return []


def _minimal_request(declared: Declared[..., VcoModel, object]) -> VcoModel:
    model = cast("type[VcoModel]", declared.request)  # every request is a model class
    return model.model_validate(
        {
            name: _value_for(field.annotation)
            for name, field in model.model_fields.items()
            if field.is_required()
        }
    )


def _answer(declared: Declared[..., VcoModel, object]) -> JsonValue:
    if isinstance(declared, Call):
        return {}
    if isinstance(declared, PagedRead):
        return {"metaData": {"more": False}, "data": []}
    return []


def test_the_metrics_group_declares_every_metrics_operation() -> None:
    assert set(_DECLARED) == _CURRENT_OPERATIONS


@pytest.mark.parametrize("name", sorted(_DECLARED))
async def test_each_metrics_endpoint_sends_what_its_operation_sends(
    name: str, mock_vco_client: MockVcoClientFactory
) -> None:
    declared = _DECLARED[name]
    request = _minimal_request(declared)
    sent: list[JsonObject] = []
    answer = _answer(declared)
    async with await mock_vco_client(_recorder(sent, lambda _: answer)) as client:
        _ = await getattr(client, name)(request)
        _ = await getattr(client.metrics, name).send(request)
    assert len(sent) == 2
    assert {**sent[0], "id": None} == {**sent[1], "id": None}


async def test_filtered_and_sorted_metrics_reads_send_what_the_operations_send(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    app = GetEdgeAppMetrics(edge_id=1, interval=_HOUR, limit=5)
    app_series = GetEdgeAppSeries(edge_id=1, interval=_HOUR)
    idps = GetEdgeFirewallIdpsMetrics(
        edge_id=1, interval=_HOUR, view_by=FirewallIdpsViewBy.SIGNATURE_NAME
    )
    flows = GetEdgeFlowVisibilityMetrics(edge_id=1, interval=_HOUR)
    by_bytes: Sort = [S.bytes_rx.desc()]
    sent: list[JsonObject] = []
    async with await mock_vco_client(recorder(sent, [])) as client:
        metrics = client.metrics
        _ = await client.get_edge_app_metrics(app, filters=F.app_id == 5, sort=by_bytes)
        _ = await metrics.get_edge_app_metrics.where(F.app_id == 5, sort=by_bytes).send(
            app
        )
        _ = await client.get_edge_app_series(app_series, filters=F.dest_port == 443)
        _ = await metrics.get_edge_app_series.where(F.dest_port == 443).send(app_series)
        idps_sort: Sort = [S.threats_count.desc()]
        _ = await client.get_edge_firewall_idps_metrics(idps, sort=idps_sort)
        _ = await metrics.get_edge_firewall_idps_metrics.where(sort=idps_sort).send(
            idps
        )
    paged: list[JsonObject] = []
    async with await mock_vco_client(paged_rows_handler(paged, [])) as client:
        flow_filter = All(all=[F.app_id == 1, F.next_hop == "hub"])
        _ = await client.get_edge_flow_visibility_metrics(
            flows, filters=flow_filter, quick_search="hub"
        )
        _ = await client.metrics.get_edge_flow_visibility_metrics.where(
            flow_filter, quick_search="hub"
        ).send(flows)
    assert len(sent) == 6
    for index in range(0, len(sent), 2):
        assert sent[index] == sent[index + 1]
    assert sent[0]["sort"] == "bytesRx"
    assert len(paged) == 2
    assert paged[0] == paged[1]


_PRECONDITION_ERROR: Final[JsonObject] = {
    "code": -32003,
    "message": "validationError",
    "data": {
        "valid": False,
        "error": [{"code": PRECONDITION_FAILED, "message": "module 7 has changed"}],
    },
}


def _fixed(
    sent: list[JsonObject], status: int, envelope: Mapping[str, object]
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append({**body, "id": None})
        return httpx2.Response(status, json=envelope)

    return handler


async def _outcome(call: Awaitable[object]) -> object:
    try:
        return await call
    except VcoError as error:
        return type(error)


async def _both(
    mock_vco_client: MockVcoClientFactory,
    handler: Callable[[list[JsonObject]], Callable[[httpx2.Request], httpx2.Response]],
    today: Callable[[VcoClient], Awaitable[object]],
    declared: Callable[[VcoClient], Awaitable[object]],
) -> tuple[list[JsonObject], list[object]]:
    sent: list[JsonObject] = []
    async with await mock_vco_client(handler(sent)) as client:
        outcomes = [
            await _outcome(today(client)),
            await _outcome(declared(client)),
        ]
    return sent, outcomes


def _update(*, version: str | None, return_data: bool) -> UpdateConfigurationModule:
    return UpdateConfigurationModule(
        configuration_module_id=7,
        version=MISSING if version is None else version,
        return_data=True if return_data else MISSING,
        update=ConfigurationModuleUpdate(data={"segments": []}),
    )


class _UpdateCase(NamedTuple):
    status: int
    answer: Mapping[str, object]
    version: str | None
    return_data: bool
    expected: type[VcoError] | None


_UPDATE_CASES: Final = [
    _UpdateCase(
        200,
        make_jsonrpc_response(result={"rows": 1}),
        "3",
        return_data=False,
        expected=None,
    ),
    _UpdateCase(
        200,
        make_jsonrpc_response(result={"rows": 0}),
        "3",
        return_data=False,
        expected=ConfigConflictError,
    ),
    _UpdateCase(
        200,
        make_jsonrpc_response(error=_PRECONDITION_ERROR),
        "3",
        return_data=False,
        expected=ConfigConflictError,
    ),
    _UpdateCase(
        412,
        make_jsonrpc_response(error=_PRECONDITION_ERROR),
        "3",
        return_data=True,
        expected=ConfigConflictError,
    ),
    _UpdateCase(
        200,
        make_jsonrpc_response(result={"rows": 1}),
        None,
        return_data=True,
        expected=None,
    ),
    _UpdateCase(
        200,
        make_jsonrpc_response(result={"name": "firewall", "id": 3}),
        None,
        return_data=True,
        expected=LayerUnknownError,
    ),
]


@pytest.mark.parametrize("case", _UPDATE_CASES)
async def test_the_hand_written_update_answers_as_the_operation_does(
    mock_vco_client: MockVcoClientFactory, case: _UpdateCase
) -> None:
    request = _update(version=case.version, return_data=case.return_data)
    sent, outcomes = await _both(
        mock_vco_client,
        lambda sent: _fixed(sent, case.status, case.answer),
        lambda client: client.update_configuration_module(request),
        lambda vco: vco.configuration.update_configuration_module(request),
    )
    assert outcomes == [case.expected, case.expected]
    assert sent[0] == sent[1]


async def test_the_hand_written_module_reads_send_what_the_operations_send(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    modules = GetConfigurationModules(configuration_id=9)
    answer = make_jsonrpc_response(result=[])
    for today, declared in [
        (
            lambda client: client.get_configuration_modules(modules, layer=Edge),
            lambda vco: vco.configuration.get_configuration_modules(
                modules, layer=Edge
            ),
        ),
        (
            lambda client: client.get_configuration_modules(modules, layer=Profile),
            lambda vco: vco.configuration.get_configuration_modules(
                modules, layer=Profile
            ),
        ),
        (
            lambda client: client.get_configuration_module_versions(modules),
            lambda vco: vco.configuration.get_configuration_module_versions.send(
                modules
            ),
        ),
    ]:
        sent, outcomes = await _both(
            mock_vco_client, lambda sent: _fixed(sent, 200, answer), today, declared
        )
        assert outcomes == [[], []]
        assert sent[0] == sent[1]


async def test_the_hand_written_edge_links_read_matches_the_operation(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    edges = GetEnterpriseEdges(enterprise_id=42)
    page = make_jsonrpc_response(
        result={
            "metaData": {"more": False},
            "data": [{"id": 7, "links": [{"id": 1}, {"id": 2}]}, {"id": 8}],
        }
    )
    sent, outcomes = await _both(
        mock_vco_client,
        lambda sent: _fixed(sent, 200, page),
        lambda client: client.get_enterprise_edge_links(
            edges, filters=EVERY_EDGE_STATE
        ),
        lambda vco: vco.enterprise.get_enterprise_edge_links.where(
            EVERY_EDGE_STATE
        ).send(edges),
    )
    assert sent[0] == sent[1]
    assert outcomes[0] == outcomes[1]
    assert isinstance(outcomes[0], list)
    assert len(outcomes[0]) == 2


@pytest.mark.parametrize(
    "fields",
    [
        {"quick_search": "x"},
        {"quickSearch": "x"},
        {"sort_by": []},
        {"sortBy": []},
        {"filters": {"and": []}},
    ],
)
def test_a_field_pyvelo_fills_is_refused_however_it_is_spelled(
    fields: Mapping[str, object],
) -> None:
    with pytest.raises(ValidationError, match="to the operation as"):
        _ = GetEnterpriseEdgeList.model_validate({"enterpriseId": 1, **fields})


def test_a_hidden_field_with_no_refusal_is_accepted() -> None:
    request = GetEnterpriseEdgeList.model_validate(
        {"enterpriseId": 1, "nextPageLink": "c", "_filterSpec": False, "_count": True}
    )
    assert request.next_page_link == "c"
    assert request.filter_spec is False
    assert request.count is True


async def test_a_resumed_read_starts_where_the_saved_link_says(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    edges = GetEnterpriseEdges(enterprise_id=42)
    page = make_jsonrpc_response(result={"metaData": {"more": False}, "data": []})
    sent, _ = await _both(
        mock_vco_client,
        lambda sent: _fixed(sent, 200, page),
        lambda client: client.get_enterprise_edges(
            edges.model_copy(update={"next_page_link": "saved"}),
            filters=EVERY_EDGE_STATE,
        ),
        lambda vco: (
            vco.enterprise.get_enterprise_edges.where(EVERY_EDGE_STATE)
            .resume("saved")
            .send(edges)
        ),
    )
    assert sent[0] == sent[1]
    params = sent[0]["params"]
    assert isinstance(params, dict)
    assert params["nextPageLink"] == "saved"


_DEGRADATION_DAY = LinkInsightsInterval(
    start=datetime(2026, 8, 1, tzinfo=UTC), end=datetime(2026, 8, 2, tzinfo=UTC)
)


async def test_the_declared_count_sends_and_answers_as_the_count_operation(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    request = GetLinkDegradationDetails(interval=_DEGRADATION_DAY)
    answer = make_jsonrpc_response(result={"totalCount": 7})
    sent, outcomes = await _both(
        mock_vco_client,
        lambda sent: _fixed(sent, 200, answer),
        lambda client: client.count_link_degradation_details(
            request, filters=F.isp.contains("Com"), quick_search="Com"
        ),
        lambda vco: vco.monitoring.get_link_degradation_details.where(
            F.isp.contains("Com"), quick_search="Com"
        ).count_of(request),
    )
    assert sent[0] == sent[1]
    assert outcomes == [7, 7]


@pytest.mark.parametrize(
    ("answer", "outcome"),
    [({"totalCount": None}, VcoOperationError), ({}, VcoOperationError)],
)
async def test_a_count_answer_without_a_total_fails_as_the_count_operation(
    mock_vco_client: MockVcoClientFactory, answer: JsonObject, outcome: type[VcoError]
) -> None:
    request = GetLinkDegradationDetails(interval=_DEGRADATION_DAY)
    _, outcomes = await _both(
        mock_vco_client,
        lambda sent: _fixed(sent, 200, make_jsonrpc_response(result=answer)),
        lambda client: client.count_link_degradation_details(request),
        lambda vco: vco.monitoring.get_link_degradation_details.count_of(request),
    )
    assert outcomes == [outcome, outcome]


async def test_a_count_refuses_a_filter_pyvelo_would_apply_before_sending(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(_fixed(sent, 200, _PAGE)) as client:
        read = client.monitoring.get_link_degradation_details
        with pytest.raises(FilterError, match="current_state"):
            _ = await read.where(F.current_state == "DOWN").count(
                interval=_DEGRADATION_DAY
            )
    assert sent == []


def _count_or_rows(
    sent: list[JsonObject], count: int
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(body)
        params = body["params"]
        counted = isinstance(params, dict) and params.get("_count") is True
        result = {"count": count, "metaData": {"more": False}} if counted else _PAGE
        return httpx2.Response(200, json=make_jsonrpc_response(result=result))

    return handler


async def test_the_edge_list_count_sends_the_read_it_counts_with_count(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(_count_or_rows(sent, 39)) as client:
        read = EnterpriseGroup(client, enterprise_id=42).get_enterprise_edge_list
        chosen = read.where(EVERY_EDGE_STATE, quick_search="b1")
        counted = await chosen.count(only_hub_edges=True)
        _ = await chosen(only_hub_edges=True)
    assert counted == 39
    count_params, read_params = (body["params"] for body in sent)
    assert isinstance(count_params, dict)
    assert isinstance(read_params, dict)
    assert count_params.pop("_count") is True
    assert count_params.pop("limit") == 200
    assert read_params.pop("limit") == GetEnterpriseEdgeList.max_page_size
    assert count_params == read_params


async def test_the_firmware_count_sends_its_update_types(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    answer = make_jsonrpc_response(result={"count": 4})
    async with await mock_vco_client(_fixed(sent, 200, answer)) as client:
        counted = await client.software_update.get_firmware_updates_list.count()
    assert counted == 4
    assert sent[0]["method"] == "softwareUpdate/getFirmwareUpdatesList"
    params = sent[0]["params"]
    assert isinstance(params, dict)
    assert params["_count"] is True
    assert params["updateType"] == ["modemimage", "platformimage", "factoryimage"]


def test_a_counted_read_needs_a_request_with_a_count_field() -> None:
    with pytest.raises(TypeError, match="no count field"):
        _ = CountedRead(
            attributes=EventGroup.get_enterprise_events.attributes,
            method="event/getEnterpriseEventsList",
            request=GetEnterpriseEvents,
            item=GetEnterpriseEventsItem,
            count=Counted(answer=CountResult, total=lambda a: a.count),
        )


async def test_update_count_rejects_contradictory_types(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(
        _fixed(sent, 200, make_jsonrpc_response(result={"count": 4}))
    ) as client:
        with pytest.raises(ValueError, match="update_type"):
            _ = await client.software_update.get_software_updates_list.count(
                update_type=[SoftwareUpdateType.MODEM_IMAGE]
            )
        assert not sent
        _ = await client.software_update.get_software_updates_list.count()
    assert isinstance(sent[0]["params"], dict)
    assert sent[0]["params"]["updateType"] == ["image"]


async def test_module_version_read_refuses_data(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(recorder(sent, [])) as client:
        with pytest.raises(ValueError, match="no_data"):
            _ = await client.configuration.get_configuration_module_versions(
                configuration_id=7, no_data=False
            )
    assert not sent
