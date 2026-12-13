from collections.abc import Callable, Collection
from datetime import UTC, datetime
from typing import Any, cast, final, get_args
from uuid import UUID

import httpx2
import pytest
from pydantic import BaseModel, ValidationError
from pyvelo.client import FilterError
from pyvelo.client.enums.metrics import (
    EnterpriseFirewallIdpsViewBy,
    EnterpriseFirewallUrlCategoryViewBy,
    FirewallUrlCategoryViewBy,
)
from pyvelo.client.filters.spec import FilterSpec
from pyvelo.client.filters.translate import split
from pyvelo.client.schemas import metrics as m
from pyvelo.core import ApiInterval
from pyvelo.core.filters import F, Filter, S, Sort
from pyvelo.core.identity import EdgeIdentity, ResolutionError

from ._type_support import (
    JsonObject,
    JsonValue,
    MockVcoClientFactory,
    json_object,
    parse_json_object,
)

INTERVAL = ApiInterval(
    start=datetime(2026, 12, 1, tzinfo=UTC), end=datetime(2026, 12, 2, tzinfo=UTC)
)
EDGE_LOGICAL = UUID("00000000-0000-4000-8000-000000000007")
IDPS = m.GetEnterpriseFirewallIdpsMetrics.filterable
URL_CATEGORY = m.GetEdgeFirewallUrlCategoryMetrics.filterable
FIREWALL_READS: list[type[BaseModel]] = [
    m.GetEnterpriseFirewallIdpsMetrics,
    m.GetEdgeFirewallUrlCategoryMetrics,
    m.GetEnterpriseFirewallUrlCategoryMetrics,
]


@final
class Ids:
    def __init__(self, *identities: object) -> None:
        self._identities = identities

    def lookup_by[T](
        self, identity_type: type[T], accessor: Callable[[T], object], value: object, /
    ) -> T:
        for identity in self.identities(identity_type):
            if accessor(identity) == value:
                return identity
        raise ResolutionError(
            name=str(value), identity_type=identity_type, candidates=[]
        )

    def identities[T](self, identity_type: type[T], /) -> Collection[T]:
        return [i for i in self._identities if isinstance(i, identity_type)]


def _spec(request_type: type[BaseModel]) -> FilterSpec[Any]:
    return cast("FilterSpec[Any]", cast("Any", request_type).filterable)


def _wire(
    spec: FilterSpec[Any], filter_: Filter, ids: Ids | None = None
) -> list[object]:
    server = cast("list[BaseModel]", split(filter_, spec, ids).server)
    return [leaf.model_dump(by_alias=True) for leaf in server]


def test_firewall_reads_send_a_list_as_repeated_leaves_with_numbers_as_text() -> None:
    assert _wire(IDPS, F.dest_port.in_([0, 443])) == [
        {"field": "destPort", "op": "is", "value": "0"},
        {"field": "destPort", "op": "is", "value": "443"},
    ]


def test_firewall_reads_rank_by_threats_count_unless_told_and_report_it() -> None:
    plan = split(None, IDPS, None)
    sent = plan.request(
        m.GetEnterpriseFirewallIdpsMetrics(
            interval=INTERVAL, view_by=EnterpriseFirewallIdpsViewBy.SIGNATURE_NAME
        )
    )
    assert sent.sort == "threatsCount"
    assert plan.report.sort_sent == (S.threats_count.desc(),)


@pytest.mark.parametrize(
    "sort", [[S.threats_count.asc()], [S.threats_count.desc(), S.threats_count.desc()]]
)
@pytest.mark.parametrize("request_type", FIREWALL_READS, ids=lambda t: t.__name__)
def test_firewall_reads_refuse_an_ascending_or_second_rank(
    request_type: type[BaseModel], sort: Sort
) -> None:
    with pytest.raises(FilterError, match="ranked by one of"):
        _ = split(None, _spec(request_type), None, sort=sort)


@pytest.mark.parametrize(
    "filter_",
    [
        F.dest_ip == "10.0.0.1",
        F.action == "blocked",
        F.url_category == "News",
        F.domain_name == "example.com",
        F.rule_logical_id == "r",
    ],
)
def test_url_category_refuses_fields_its_table_does_not_filter(filter_: Filter) -> None:
    for spec in (URL_CATEGORY, m.GetEnterpriseFirewallUrlCategoryMetrics.filterable):
        with pytest.raises(FilterError, match="source_ip"):
            _ = split(filter_, spec, None)


def test_idps_refuses_alert_threat_impact_and_ranks_the_vco_fails_on() -> None:
    for filter_ in (F.alert == "x", F.threat_impact_alias == "x"):
        with pytest.raises(FilterError):
            _ = split(filter_, IDPS, None)
    with pytest.raises(FilterError, match="ranked by one of"):
        _ = split(None, IDPS, None, sort=[S.critical_threats_count.desc()])


def test_enterprise_firewall_edge_id_resolves_to_its_logical_id() -> None:
    ids = Ids(EdgeIdentity(name="e7", id=7, logical_id=EDGE_LOGICAL))
    for request_type in (
        m.GetEnterpriseFirewallIdpsMetrics,
        m.GetEnterpriseFirewallUrlCategoryMetrics,
    ):
        assert _wire(_spec(request_type), F.edge_id == 7, ids) == [
            {"field": "edgeLogicalId", "op": "is", "value": str(EDGE_LOGICAL)}
        ]


def test_firewall_requests_refuse_raw_filters_and_rank() -> None:
    base: dict[str, object] = {
        "interval": {"start": "2026-12-01T00:00:00Z"},
        "viewBy": EnterpriseFirewallUrlCategoryViewBy.URL_CATEGORY.value,
    }
    with pytest.raises(ValidationError, match="Pass the filter"):
        _ = m.GetEnterpriseFirewallIdpsMetrics.model_validate(
            {
                **base,
                "viewBy": "signatureName",
                "filters": [{"field": "sourceIp", "op": "is", "value": "10.0.0.1"}],
            }
        )
    with pytest.raises(ValidationError, match="Pass the sort"):
        _ = m.GetEnterpriseFirewallIdpsMetrics.model_validate(
            {**base, "viewBy": "signatureName", "sort": "threatsCount"}
        )
    with pytest.raises(ValidationError, match="Pass the sort"):
        _ = m.GetEnterpriseFirewallUrlCategoryMetrics.model_validate(
            {**base, "sort": "urlsBlockedCount"}
        )
    with pytest.raises(ValidationError, match="Pass the filter"):
        _ = m.GetEdgeFirewallUrlCategoryMetrics.model_validate(
            {**base, "edgeId": 1, "filters": [{"field": "sourceIp"}]}
        )


@pytest.mark.parametrize("request_type", FIREWALL_READS, ids=lambda t: t.__name__)
def test_every_firewall_rank_is_a_sort_value_the_request_takes(
    request_type: type[BaseModel],
) -> None:
    enum = get_args(request_type.model_fields["sort"].annotation)[0]
    for vco in _spec(request_type).ranks.values():
        assert vco in {str(member) for member in enum}


def test_firewall_refuses_an_empty_text() -> None:
    with pytest.raises(FilterError, match="empty text"):
        _ = split(F.source_ip == "", URL_CATEGORY, None)


def recorder(
    sent: list[JsonObject], result: JsonValue
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(json_object(body["params"]))
        return httpx2.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": result}
        )

    return handler


async def test_firewall_operations_send_the_flat_list_and_rank(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    client = await mock_vco_client(recorder(sent, [{"name": "a", "threatsCount": 3}]))
    given = F.source_ip.in_(["10.0.0.1", "10.0.0.2"]) & (F.dest_port == 0)
    idps = await client.get_enterprise_firewall_idps_metrics(
        m.GetEnterpriseFirewallIdpsMetrics(
            enterprise_id=1,
            view_by=EnterpriseFirewallIdpsViewBy.SIGNATURE_NAME,
            interval=INTERVAL,
        ),
        filters=given,
    )
    edge = await client.get_edge_firewall_url_category_metrics(
        m.GetEdgeFirewallUrlCategoryMetrics(
            edge_id=1, view_by=FirewallUrlCategoryViewBy.URL_CATEGORY, interval=INTERVAL
        ),
        filters=F.source_ip == "10.0.0.1",
        sort=[S.urls_blocked_count.desc()],
    )
    enterprise = await client.get_enterprise_firewall_url_category_metrics(
        m.GetEnterpriseFirewallUrlCategoryMetrics(
            enterprise_id=1,
            view_by=EnterpriseFirewallUrlCategoryViewBy.URL_CATEGORY,
            interval=INTERVAL,
        ),
        filters=F.segment_logical_id == "seg",
    )
    assert sent[0]["filters"] == [
        {"field": "sourceIp", "op": "is", "value": "10.0.0.1"},
        {"field": "sourceIp", "op": "is", "value": "10.0.0.2"},
        {"field": "destPort", "op": "is", "value": "0"},
    ]
    assert sent[0]["sort"] == "threatsCount"
    assert sent[1]["sort"] == "urlsBlockedCount"
    assert sent[2]["filters"] == [
        {"field": "segmentLogicalId", "op": "is", "value": "seg"}
    ]
    assert idps.filter_report is not None
    assert idps.filter_report.sent == (
        F.source_ip.in_(["10.0.0.1", "10.0.0.2"]),
        F.dest_port == 0,
    )
    assert [row.threats_count for row in idps.result] == [3]
    assert edge.filter_report is not None
    assert edge.filter_report.sort_sent == (S.urls_blocked_count.desc(),)
    assert enterprise.filter_report is not None


async def test_firewall_operation_refuses_an_integer_edge_id_without_a_lookup(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    client = await mock_vco_client(recorder(sent, []))
    with pytest.raises(FilterError, match="edge"):
        await client.get_enterprise_firewall_idps_metrics(
            m.GetEnterpriseFirewallIdpsMetrics(
                enterprise_id=1,
                view_by=EnterpriseFirewallIdpsViewBy.SIGNATURE_NAME,
                interval=INTERVAL,
            ),
            filters=F.edge_id == 42,
        )
    assert sent == []


async def test_firewall_operation_keeps_its_report_on_an_empty_result(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(recorder([], None))
    read = await client.get_edge_firewall_url_category_metrics(
        m.GetEdgeFirewallUrlCategoryMetrics(
            edge_id=1, view_by=FirewallUrlCategoryViewBy.URL_CATEGORY, interval=INTERVAL
        ),
        filters=F.source_ip == "10.0.0.1",
    )
    assert read.result == []
    assert read.filter_report is not None
    assert read.filter_report.sent == (F.source_ip == "10.0.0.1",)
