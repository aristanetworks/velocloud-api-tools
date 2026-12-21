from collections.abc import Callable, Collection
from datetime import UTC, datetime
from typing import Any, cast, final, get_args
from uuid import UUID

import pytest
from pydantic import BaseModel, ValidationError
from pyvelo.client import FilterError
from pyvelo.client.enums.metrics import AppMetric, DestAttribute
from pyvelo.client.filters.report import QuickSearchReport
from pyvelo.client.filters.spec import FilterSpec, Param, Server
from pyvelo.client.filters.translate import split
from pyvelo.client.filters.wire import FLAT_OPS, FlatWire
from pyvelo.client.schemas import metrics as m
from pyvelo.client.schemas.flow_filter_spec import RANKS
from pyvelo.core import ApiInterval, VcoModel
from pyvelo.core.filters import All, Any_, Condition, F, Filter, S, Sort
from pyvelo.core.identity import EdgeIdentity, ResolutionError
from pyvelo.testing import MockVcoClientFactory

from ._type_support import JsonObject, JsonValue, paged_rows_handler, recorder

INTERVAL = ApiInterval(
    start=datetime(2026, 12, 1, tzinfo=UTC), end=datetime(2026, 12, 2, tzinfo=UTC)
)
EDGE_LOGICAL = UUID("00000000-0000-4000-8000-000000000007")
APP = m.GetEdgeAppMetrics.filterable
ENTERPRISE = m.GetEnterpriseFlowMetrics.filterable
VISIBILITY = m.GetEdgeFlowVisibilityMetrics.filterable

RANKED: list[type[BaseModel]] = [
    m.GetEnterpriseFlowMetrics,
    m.GetEdgeAppMetrics,
    m.GetEdgeDeviceMetrics,
    m.GetEdgeCategoryMetrics,
    m.GetEdgeDestMetrics,
    m.GetEdgeSegmentMetrics,
    m.GetEdgeAppSeries,
    m.GetEdgeCategorySeries,
    m.GetEdgeDestSeries,
    m.GetEdgeDeviceSeries,
    m.GetEdgeSegmentSeries,
]
FLOW_READS: list[type[BaseModel]] = [
    *RANKED,
    m.GetEdgeAppLinkMetrics,
    m.GetEdgeAppLinkSeries,
    m.GetEdgeFlowVisibilityMetrics,
]


@final
class _Ids:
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


def _wire(spec: FilterSpec[Any], filter_: Filter, sort: Sort | None = None) -> object:
    server = split(filter_, spec, None, sort=sort).server
    if isinstance(server, list):
        return [cast("BaseModel", leaf).model_dump(by_alias=True) for leaf in server]
    return cast("BaseModel", server).model_dump(by_alias=True)


def test_edge_reads_send_every_value_as_a_list_so_a_zero_survives() -> None:
    assert _wire(APP, (F.segment_id == 0) & F.dest_port.not_in([1, 2])) == [
        {"field": "segmentId", "op": "is", "values": [0]},
        {"field": "destPort", "op": "isNot", "values": [1, 2]},
    ]


def test_enterprise_read_repeats_scalar_leaves_with_numbers_as_text() -> None:
    assert _wire(ENTERPRISE, F.app_id.in_([0, 5]) & (F.dest_port >= 0)) == [
        {"field": "application", "op": "is", "value": "0"},
        {"field": "application", "op": "is", "value": "5"},
        {"field": "destPort", "op": "greaterOrEquals", "value": "0"},
    ]


def test_visibility_sends_one_and_list_with_list_values_for_membership() -> None:
    assert _wire(VISIBILITY, F.app_id.in_([1, 2]) & (F.segment_id == 0)) == {
        "and": [
            {"field": "application", "operator": "is", "value": [1, 2]},
            {"field": "segmentId", "operator": "is", "value": 0},
        ]
    }


def test_any_of_one_fields_equalities_is_one_membership_leaf() -> None:
    either = Any_(any=[F.dest_port == 80, F.dest_port.in_([443, 80])])
    assert _wire(APP, either) == [
        {"field": "destPort", "op": "is", "values": [80, 443]}
    ]


def test_between_is_sent_as_two_bounds() -> None:
    assert _wire(APP, F.dest_port.between(1000, 2000)) == [
        {"field": "destPort", "op": "greaterOrEquals", "values": [1000]},
        {"field": "destPort", "op": "lesserOrEquals", "values": [2000]},
    ]


def test_repeated_negations_are_sent_and_meant_together() -> None:
    assert _wire(
        APP, (F.source_ip.not_contains("10.")) & F.source_ip.not_contains("192.")
    ) == [
        {"field": "sourceIp", "op": "notContains", "values": ["10."]},
        {"field": "sourceIp", "op": "notContains", "values": ["192."]},
    ]


@pytest.mark.parametrize(
    ("filter_", "reason"),
    [
        ((F.dest_port == 80) & (F.dest_port == 443), "ORs the values"),
        (F.source_ip.contains("10_"), "LIKE patterns"),
        (Any_(any=[F.dest_port == 80, F.segment_id == 1]), "read as all"),
    ],
)
def test_ranked_read_refuses_what_the_flat_list_would_misread(
    filter_: Filter, reason: str
) -> None:
    with pytest.raises(FilterError, match="ranked") as raised:
        _ = split(filter_, APP, None)
    if reason != "ORs the values":
        assert reason in str(raised.value)


def test_enterprise_read_refuses_an_empty_text() -> None:
    with pytest.raises(FilterError, match="empty text"):
        _ = split(F.source_ip == "", ENTERPRISE, None)


def test_selector_takes_top_level_equality_and_the_flat_list_the_rest() -> None:
    plan = split(F.app_id.in_([1, 2]) & (F.app_id != 2), APP, None)
    assert plan.params == {"applications": [1, 2]}
    assert _wire(APP, F.app_id != 2) == [
        {"field": "application", "op": "isNot", "values": [2]}
    ]
    request = plan.request(m.GetEdgeAppMetrics(edge_id=1, interval=INTERVAL))
    assert request.model_dump(by_alias=True, mode="json")["applications"] == ["1", "2"]


@pytest.mark.parametrize(
    ("request_type", "selector", "sent"),
    [
        (m.GetEdgeAppSeries, "applications", ["7"]),
        (m.GetEdgeCategorySeries, "categories", ["7"]),
        (m.GetEdgeSegmentSeries, "segments", ["7"]),
        (m.GetEdgeCategoryMetrics, "categories", [7]),
        (m.GetEdgeSegmentMetrics, "segments", [7]),
        (m.GetEdgeAppLinkSeries, "links", [7]),
    ],
)
def test_selectors_carry_the_vco_value_type(
    request_type: type[VcoModel], selector: str, sent: list[JsonValue]
) -> None:
    spec = _spec(request_type)
    field_ = next(f for f in spec.fields if isinstance(f.where, Param))
    plan = split(Condition(field=field_.name, op="==", value=7), spec, None)
    fields: dict[str, Any] = {"interval": INTERVAL}
    fields["id_" if "AppLink" in request_type.__name__ else "edge_id"] = 1
    request = plan.request(request_type(**fields))
    assert request.model_dump(by_alias=True, mode="json")[selector] == sent


def test_destination_reads_select_by_their_grouping_attribute() -> None:
    spec = m.dest_filterable(DestAttribute.DEST_FQDN)
    plan = split(F.dest_fqdn.in_(["a.example"]) & (F.dest_ip == "10.0.0.1"), spec, None)
    assert plan.params == {"destinations": ["a.example"]}
    assert _wire(spec, F.dest_ip == "10.0.0.1") == [
        {"field": "destIp", "op": "is", "values": ["10.0.0.1"]}
    ]


def test_ranked_reads_rank_by_total_bytes_unless_told_and_report_it() -> None:
    plan = split(None, APP, None)
    assert plan.rank == "totalBytes"
    assert plan.report.sort_sent == (S.total_bytes.desc(),)
    assert split(None, APP, None, sort=[S.packets_rx.desc()]).rank == "packetsRx"


@pytest.mark.parametrize(
    "sort",
    [
        [S.total_bytes.asc()],
        [S.total_bytes.desc(), S.bytes_rx.desc()],
        [S.app_id.desc()],
    ],
)
def test_ranked_reads_refuse_any_other_order(sort: Sort) -> None:
    with pytest.raises(FilterError):
        _ = split(None, APP, None, sort=sort)


def test_app_link_reads_take_no_sort() -> None:
    with pytest.raises(FilterError, match="no filter field"):
        _ = split(
            None, m.GetEdgeAppLinkMetrics.filterable, None, sort=[S.total_bytes.desc()]
        )


def test_rank_joins_a_metrics_list_that_lacks_it() -> None:
    request = m.GetEdgeAppMetrics(
        edge_id=1, interval=INTERVAL, metrics=[AppMetric.BYTES_RX]
    )
    sent = split(None, APP, None, sort=[S.bytes_tx.desc()]).request(request)
    dumped = sent.model_dump(by_alias=True, mode="json")
    assert dumped["sort"] == "bytesTx"
    assert dumped["metrics"] == ["bytesRx", "bytesTx"]


@pytest.mark.parametrize("request_type", RANKED, ids=lambda t: t.__name__)
def test_every_rank_is_a_sort_value_the_request_takes(
    request_type: type[BaseModel],
) -> None:
    for vco in RANKS.values():
        enum = get_args(request_type.model_fields["sort"].annotation)[0]
        assert vco in {str(member) for member in enum}


@pytest.mark.parametrize("request_type", FLOW_READS, ids=lambda t: t.__name__)
def test_every_declared_operator_reaches_the_flat_list(
    request_type: type[BaseModel],
) -> None:
    spec = _spec(request_type)
    wire = cast("FlatWire[Any, Any]", spec.wire)
    assert wire.ops is FLAT_OPS
    for field_ in spec.fields:
        if not isinstance(field_.where, Server | Param):
            continue
        for op in field_.server_ops or field_.effective_ops:
            names = (">=", "<=") if op == "between" else (op,)
            assert all(n in wire.ops for n in names), (field_.name, op)


def test_ranked_requests_refuse_a_raw_rank() -> None:
    with pytest.raises(ValidationError, match="Pass the sort"):
        _ = m.GetEdgeAppMetrics.model_validate(
            {
                "edgeId": 1,
                "interval": {"start": "2026-12-01T00:00:00Z"},
                "sort": "bytesRx",
            }
        )


def test_device_metrics_refuse_a_filter_key() -> None:
    with pytest.raises(ValidationError, match="filter"):
        _ = m.GetEdgeDeviceMetrics.model_validate(
            {
                "edgeId": 1,
                "interval": {"start": "2026-12-01T00:00:00Z"},
                "filter": {"rules": []},
            }
        )


def test_enterprise_edge_id_resolves_to_its_logical_id() -> None:
    ids = _Ids(EdgeIdentity(name="e7", id=7, logical_id=EDGE_LOGICAL))
    plan = split(F.edge_id == 7, ENTERPRISE, ids)
    assert [
        leaf.model_dump(by_alias=True) for leaf in cast("list[BaseModel]", plan.server)
    ] == [{"field": "edgeLogicalId", "op": "is", "value": str(EDGE_LOGICAL)}]


def test_visibility_ranks_by_a_metric_descending_in_place_of_sort_by() -> None:
    plan = split(None, VISIBILITY, None, sort=[S.total_bytes.desc()])
    assert (plan.rank, plan.sort_by, plan.sort_key) == ("totalBytes", [], None)
    by_attribute = split(None, VISIBILITY, None, sort=[S.dest_fqdn.asc()])
    assert by_attribute.rank is None
    assert [k.model_dump(by_alias=True) for k in by_attribute.sort_by] == [
        {"attribute": "destFqdn", "type": "ASC"}
    ]


def test_visibility_sorts_an_ascending_metric_here() -> None:
    plan = split(None, VISIBILITY, None, sort=[S.total_bytes.asc()])
    assert plan.rank is None
    assert plan.report.sort_local == (S.total_bytes.asc(),)


def _flow(**fields: JsonValue) -> m.FlowVisibilityItem:
    return m.FlowVisibilityItem.model_validate(fields)


def test_visibility_local_text_tests_keep_the_vcos_case() -> None:
    either = Any_(any=[F.dest_domain.contains("Shop"), F.next_hop == "hub"])
    plan = split(either, VISIBILITY, None)
    assert plan.server is None
    assert plan.client is not None
    assert not plan.client(_flow(destDomain="shop.test", nextHop="gw"))
    assert plan.client(_flow(destDomain="Shop.test", nextHop="gw"))


def test_visibility_rule_names_ignore_case_here_as_at_the_vco() -> None:
    either = Any_(any=[F.business_rule_name == "Voice", F.next_hop == "hub"])
    plan = split(either, VISIBILITY, None)
    assert plan.client is not None
    assert plan.client(_flow(businessRuleName="voice", nextHop="gw"))


def test_visibility_isp_match_is_applied_here() -> None:
    plan = split(F.isp.contains("Tel") & (F.link_id == 9), VISIBILITY, None)
    assert _wire(VISIBILITY, F.link_id == 9) == {
        "and": [{"field": "linkId", "operator": "is", "value": 9}]
    }
    assert plan.report.local == (F.isp.contains("Tel"),)


async def test_ranked_operation_sends_its_plan_and_reports_it(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    client = await mock_vco_client(recorder(sent, [{"name": 5, "application": 5}]))
    read = await client.metrics.get_edge_app_metrics.where(
        filters=F.app_id == 5, sort=[S.bytes_rx.desc()]
    ).send(m.GetEdgeAppMetrics(edge_id=1, interval=INTERVAL, limit=5))
    assert [row.application for row in read.result] == [5]
    assert sent[0]["applications"] == ["5"]
    assert sent[0]["sort"] == "bytesRx"
    assert read.filter_report is not None
    assert read.filter_report.sent == (F.app_id == 5,)


async def test_empty_ranked_result_keeps_its_report(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(recorder([], None))
    read = await client.metrics.get_edge_app_series.where(
        filters=F.dest_port == 443
    ).send(m.GetEdgeAppSeries(edge_id=1, interval=INTERVAL))
    assert read.result == []
    assert read.filter_report is not None
    assert read.filter_report.sort_sent == (S.total_bytes.desc(),)


async def test_visibility_operation_pages_with_the_vcos_part_and_filters_the_rest(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    rows: list[JsonObject] = [
        {"application": 1, "nextHop": "hub", "totalBytes": 5},
        {"application": 1, "nextHop": "gw", "totalBytes": 9},
        {"name": "other", "count": 2},
    ]
    client = await mock_vco_client(paged_rows_handler(sent, rows))
    found = await client.metrics.get_edge_flow_visibility_metrics.where(
        filters=All(all=[F.app_id == 1, F.next_hop == "hub"]),
        sort=[S.total_bytes.desc()],
    ).send(m.GetEdgeFlowVisibilityMetrics(edge_id=1, interval=INTERVAL))
    assert [row.next_hop for row in found] == ["hub"]
    assert sent[0]["filters"] == {
        "and": [{"field": "application", "operator": "is", "value": 1}]
    }
    assert sent[0]["sort"] == "totalBytes"
    assert "sortBy" not in sent[0]


def test_names_the_vco_resolves_from_their_first_value_take_one_value() -> None:
    plan = split(F.isp.in_(["A", "B"]) & (F.isp == "A"), VISIBILITY, None)
    assert plan.report.local == (F.isp.in_(["A", "B"]),)
    assert _wire(VISIBILITY, F.isp == "A") == {
        "and": [{"field": "isp", "operator": "is", "value": "A"}]
    }
    with pytest.raises(FilterError, match="first value only"):
        _ = split(F.host_name.in_(["pc-1", "pc-2"]), APP, None)
    with pytest.raises(FilterError, match="first value only"):
        _ = split(Any_(any=[F.host_name == "pc-1", F.host_name == "pc-2"]), APP, None)


def test_two_fields_on_one_vco_field_are_not_sent_as_one_or() -> None:
    ids = _Ids(EdgeIdentity(name="e7", id=7, logical_id=EDGE_LOGICAL))
    with pytest.raises(FilterError, match="ORs the values"):
        _ = split(
            (F.edge_id == 7) & (F.edge_logical_id == str(EDGE_LOGICAL)), ENTERPRISE, ids
        )


async def test_visibility_quick_search_is_sent_and_reported(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    client = await mock_vco_client(paged_rows_handler(sent, []))
    found = client.metrics.get_edge_flow_visibility_metrics.where(
        quick_search="10.0"
    ).send(m.GetEdgeFlowVisibilityMetrics(edge_id=1, interval=INTERVAL))
    _ = await found
    assert sent[0]["quickSearch"] == "10.0"
    assert found.filter_report is not None
    quick = m.GetEdgeFlowVisibilityMetrics.filterable.quick_search
    assert quick is not None
    assert found.filter_report.quick_search == QuickSearchReport("10.0", quick.fields)
