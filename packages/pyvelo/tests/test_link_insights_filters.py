import dataclasses
import datetime as dt
import hashlib
import json
import uuid
from collections.abc import Callable, Collection
from typing import Any, ClassVar, cast

import httpx2
import pytest
from pydantic import MISSING, BaseModel, ValidationError
from pyvelo.client import FilterError
from pyvelo.client.enums.link_quality import TrafficType
from pyvelo.client.enums.monitoring import DegradationDetailsSortAttribute
from pyvelo.client.filters.spec import (
    Field,
    FilterSpec,
    Number,
    Server,
    Text,
    param,
    server,
)
from pyvelo.client.filters.translate import sort_split, split
from pyvelo.client.filters.wire import (
    ALERTS_WIRE,
    EDGES_WIRE,
    EVENTS_WIRE,
    LINK_INSIGHTS_WIRE,
    TreeWire,
)
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges
from pyvelo.client.schemas.event import (
    GetEnterpriseAlertsList,
    GetEnterpriseEvents,
    GetOperatorEventsList,
    GetProxyEventsList,
)
from pyvelo.client.schemas.monitoring import (
    DegradationDetailItem,
    GetLinkDegradationDetails,
    GetLinkDegradationSummary,
    GetLinkDegradationSummaryResult,
    GetLinkFlapSummary,
    GetLinkInsightsOverview,
    LinkInsightsInterval,
    LinkInsightsRequest,
)
from pyvelo.core.base import ApiFilterTree, ApiTreeFilter
from pyvelo.core.filters import All, Any_, F, Filter, S, SortKey
from pyvelo.core.identity import EdgeIdentity, LinkIdentity, ResolutionError

from ._type_support import JsonObject, MockVcoClientFactory, parse_json_object

INTERVAL = LinkInsightsInterval(
    start=dt.datetime(2026, 8, 1, tzinfo=dt.UTC),
    end=dt.datetime(2026, 8, 2, tzinfo=dt.UTC),
)
EDGE_LOGICAL = uuid.UUID("11111111-1111-1111-1111-111111111111")
LINK_INTERNAL = uuid.UUID("22222222-2222-2222-2222-222222222222")

SPECS: list[tuple[str, type[BaseModel]]] = [
    ("overview", GetLinkInsightsOverview),
    ("flap_summary", GetLinkFlapSummary),
    ("degradation_summary", GetLinkDegradationSummary),
    ("details", GetLinkDegradationDetails),
]


class _Ids:
    def __init__(self, *identities: object) -> None:
        self._identities: tuple[object, ...] = identities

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


IDS = _Ids(
    EdgeIdentity(name="e7", id=7, logical_id=EDGE_LOGICAL),
    LinkIdentity(
        name="l9", id=9, logical_id="ab", internal_id=LINK_INTERNAL, edge_id=7
    ),
)


def _row(isp: str, uptime: float, state: str) -> dict[str, Any]:
    return {
        "edgeLogicalId": str(EDGE_LOGICAL),
        "linkLogicalId": str(LINK_INTERNAL),
        "isp": isp,
        "uptimePct": uptime,
        "currentState": state,
    }


class _Recorder:
    def __init__(self, result: dict[str, Any]) -> None:
        self.result: dict[str, Any] = result
        self.sent: list[JsonObject] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.sent.append(
            cast("JsonObject", parse_json_object(request.content)["params"])
        )
        return httpx2.Response(200, json={"result": self.result})


def _pages(rows: list[dict[str, Any]]) -> _Recorder:
    return _Recorder({"data": rows, "metaData": {"more": False}})


_PARAM_SPEC = FilterSpec(
    (
        Field("isp", Text, server("isp")),
        Field("link_id", Number, param("link_ids")),
    ),
    LINK_INSIGHTS_WIRE,
)


class _OverviewByLinks(GetLinkInsightsOverview):
    link_ids: list[int] | MISSING = MISSING

    filterable: ClassVar[FilterSpec[ApiFilterTree]] = _PARAM_SPEC


class _DetailsByLinks(GetLinkDegradationDetails):
    link_ids: list[int] | MISSING = MISSING

    filterable: ClassVar[FilterSpec[ApiFilterTree]] = _PARAM_SPEC


class _OverviewBadParam(GetLinkInsightsOverview):
    filterable: ClassVar[FilterSpec[ApiFilterTree]] = FilterSpec(
        (Field("link_id", Number, param("link_ids")),), LINK_INSIGHTS_WIRE
    )


def _details() -> GetLinkDegradationDetails:
    return GetLinkDegradationDetails(interval=INTERVAL)


def _summary() -> GetLinkDegradationSummary:
    return GetLinkDegradationSummary.model_validate(
        {"interval": INTERVAL, "viewBy": "link"}
    )


async def test_details_sends_tree_with_vco_names_and_ops(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _pages([])
    client = await mock_vco_client(recorder)

    _ = await client.get_link_degradation_details(
        _details(),
        filters=F.isp.contains("Com")
        & F.degradation_min_before_fair.between(1, 5)
        & (F.traffic_type == "VOICE"),
    ).collect(100)

    assert recorder.sent[0]["filters"] == {
        "and": [
            {"field": "isp", "operator": "contains", "value": "Com"},
            {
                "field": "degradation.before.fairMinutes",
                "operator": "greaterOrEquals",
                "value": 1,
            },
            {
                "field": "degradation.before.fairMinutes",
                "operator": "lesserOrEquals",
                "value": 5,
            },
            {"field": "trafficType", "operator": "is", "value": "VOICE"},
        ]
    }


async def test_count_sends_the_server_filter(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _Recorder({"totalCount": 3})
    client = await mock_vco_client(recorder)

    assert (
        await client.count_link_degradation_details(
            _details(), filters=F.isp.contains("Com")
        )
        == 3
    )
    assert recorder.sent[0]["filters"] == {
        "field": "isp",
        "operator": "contains",
        "value": "Com",
    }
    assert recorder.sent[0]["_count"] is True


async def test_count_refuses_a_condition_pyvelo_would_apply(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(_pages([]))

    with pytest.raises(FilterError, match="current_state"):
        _ = await client.count_link_degradation_details(
            _details(), filters=F.current_state == "DOWN"
        )


async def test_details_edge_id_sent_as_logical_id(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _pages([])
    client = await mock_vco_client(recorder)

    _ = await client.get_link_degradation_details(
        _details(), filters=F.edge_id.in_([7]) & (F.link_id == 9), ids=IDS
    ).collect(100)

    assert recorder.sent[0]["filters"] == {
        "and": [
            {"field": "edgeLogicalId", "operator": "in", "value": [str(EDGE_LOGICAL)]},
            {"field": "linkLogicalId", "operator": "is", "value": str(LINK_INTERNAL)},
        ]
    }


async def test_details_edge_id_without_ids_refused_naming_native_field(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(_pages([]))

    with pytest.raises(FilterError, match="edge_logical_id"):
        _ = client.get_link_degradation_details(_details(), filters=F.edge_id == 7)


async def test_details_client_condition_filters_items_and_reports(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _pages(
        [_row("A", 99.0, "DOWN"), _row("B", 50.0, "STABLE"), _row("C", 98.0, "DOWN")]
    )
    client = await mock_vco_client(recorder)
    condition = F.current_state == "DOWN"

    paged = client.get_link_degradation_details(
        _details(), filters=(F.uptime_pct > 90) & condition
    )
    got = await paged.collect(100)

    assert [item.isp for item in got.items] == ["A", "C"]
    assert recorder.sent[0]["filters"] == {
        "field": "uptimePct",
        "operator": "greaterThan",
        "value": 90,
    }
    report = paged.filter_report
    assert report is not None
    assert report.local == (condition,)
    assert report.sent == (F.uptime_pct > 90,)


async def test_details_text_goes_local_when_an_uptime_field_is_filtered(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _pages(
        [
            _row("Acme", 99.0, "DOWN"),
            _row("other", 99.0, "DOWN"),
            _row("ACME", 10.0, "STABLE"),
        ]
    )
    client = await mock_vco_client(recorder)
    text = F.isp.contains("acme")

    paged = client.get_link_degradation_details(
        _details(), filters=text & (F.uptime_pct >= 50)
    )
    got = await paged.collect(100)

    assert recorder.sent[0]["filters"] == {
        "field": "uptimePct",
        "operator": "greaterOrEquals",
        "value": 50,
    }
    assert [item.isp for item in got.items] == ["Acme", "ACME"]
    report = paged.filter_report
    assert report is not None
    assert report.local == (text,)
    assert report.sent == (F.uptime_pct >= 50,)


async def test_details_text_goes_local_when_a_flap_field_is_sorted(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _pages([_row("Acme", 1.0, "STABLE"), _row("other", 2.0, "STABLE")])
    client = await mock_vco_client(recorder)

    paged = client.get_link_degradation_details(
        _details(), filters=F.isp.not_contains("ACME"), sort=[S.total_flaps.desc()]
    )
    got = await paged.collect(100)

    assert "filters" not in recorder.sent[0]
    assert recorder.sent[0]["sortBy"] == [{"attribute": "totalFlaps", "type": "DESC"}]
    assert [item.isp for item in got.items] == ["other"]
    report = paged.filter_report
    assert report is not None
    assert report.local == (F.isp.not_contains("ACME"),)
    assert report.sent == ()


async def test_details_text_goes_local_when_sorted_by_flaps_ascending(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _pages([_row("Acme", 1.0, "STABLE"), _row("other", 2.0, "STABLE")])
    client = await mock_vco_client(recorder)

    paged = client.get_link_degradation_details(
        _details(), filters=F.isp.contains("x"), sort=[S.total_flaps.asc()]
    )
    got = await paged.collect(100)

    assert "filters" not in recorder.sent[0]
    assert recorder.sent[0]["sortBy"] == [{"attribute": "totalFlaps", "type": "ASC"}]
    assert got.items == []
    report = paged.filter_report
    assert report is not None
    assert report.local == (F.isp.contains("x"),)


async def test_details_text_alone_is_sent_to_the_vco(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _pages([])
    client = await mock_vco_client(recorder)

    paged = client.get_link_degradation_details(_details(), filters=F.isp.contains("x"))
    _ = await paged.collect(100)

    assert recorder.sent[0]["filters"] == {
        "field": "isp",
        "operator": "contains",
        "value": "x",
    }
    report = paged.filter_report
    assert report is not None
    assert report.local == ()


async def test_details_text_any_goes_local_whole_with_an_uptime_field(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _pages([_row("Acme", 5.0, "STABLE"), _row("zzz", 5.0, "STABLE")])
    client = await mock_vco_client(recorder)
    either = F.isp.contains("a") | F.link_name.contains("b")

    paged = client.get_link_degradation_details(
        _details(), filters=either & (F.uptime_pct > 1)
    )
    got = await paged.collect(100)

    assert recorder.sent[0]["filters"] == {
        "field": "uptimePct",
        "operator": "greaterThan",
        "value": 1,
    }
    assert [item.isp for item in got.items] == ["Acme"]
    report = paged.filter_report
    assert report is not None
    assert report.local == (either,)


async def test_details_equality_text_stays_with_the_vco_when_uptime_is_filtered(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _pages([])
    client = await mock_vco_client(recorder)

    _ = await client.get_link_degradation_details(
        _details(), filters=(F.isp == "x") & (F.uptime_pct > 1)
    ).collect(100)

    assert recorder.sent[0]["filters"] == {
        "and": [
            {"field": "isp", "operator": "is", "value": "x"},
            {"field": "uptimePct", "operator": "greaterThan", "value": 1},
        ]
    }


async def test_details_client_id_condition_compares_logical_ids(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    other = {**_row("B", 1.0, "DOWN"), "edgeLogicalId": str(uuid.uuid4())}
    client = await mock_vco_client(_pages([_row("A", 1.0, "DOWN"), other]))

    got = await client.get_link_degradation_details(
        _details(), filters=F.edge_id.in_([7]) | (F.current_state == "DEAD"), ids=IDS
    ).collect(100)

    assert [item.isp for item in got.items] == ["A"]


EDGE_42_LOGICAL = uuid.UUID("44444444-4444-4444-4444-444444444444")
OTHER_LOGICAL = uuid.UUID("55555555-5555-5555-5555-555555555555")


@pytest.fixture
def registry_with_edge_42() -> _Ids:
    return _Ids(EdgeIdentity(name="e42", id=42, logical_id=EDGE_42_LOGICAL))


def item(
    *,
    current_state: str,
    edge_logical_id: uuid.UUID = OTHER_LOGICAL,
    traffic_type: TrafficType | None = None,
) -> DegradationDetailItem:
    return DegradationDetailItem.model_validate(
        {
            "edgeLogicalId": str(edge_logical_id),
            "currentState": current_state,
            "trafficType": traffic_type,
        }
    )


def test_client_side_edge_id_compares_logical_ids(registry_with_edge_42: _Ids) -> None:
    spec = GetLinkDegradationDetails.filterable
    parts = split(
        (F.edge_id == 42) | (F.current_state == "STABLE"), spec, registry_with_edge_42
    )
    assert parts.client is not None
    assert parts.client(item(edge_logical_id=EDGE_42_LOGICAL, current_state="DOWN"))
    assert not parts.client(item(edge_logical_id=OTHER_LOGICAL, current_state="DOWN"))


async def test_summary_client_condition_refused_naming_server_fields(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _Recorder({"data": []})
    client = await mock_vco_client(recorder)

    deep: Filter = F.isp == "A"
    for _ in range(LINK_INSIGHTS_WIRE.max_depth):
        deep = Any_(any=[All(all=[deep, F.isp == "B"]), F.isp == "C"])

    with pytest.raises(FilterError, match="ranked") as raised:
        _ = await client.get_link_degradation_summary(
            _summary(), filters=deep & (F.uptime_pct > 1)
        )

    assert "'link_name'" in str(raised.value)
    assert "'uptime_pct'" in str(raised.value)
    assert recorder.sent == []


async def test_summary_sends_server_filter(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _Recorder({"data": []})
    client = await mock_vco_client(recorder)

    _ = await client.get_link_degradation_summary(
        _summary(), filters=F.wan_link_mode == "PRIVATE"
    )

    assert recorder.sent[0]["filters"] == {
        "field": "wanLinkMode",
        "operator": "is",
        "value": "PRIVATE",
    }


@pytest.mark.parametrize(
    ("condition", "named"),
    [(F.traffic_type == "VOICE", "'traffic_type'"), (F.uptime_pct > 1, "'uptime_pct'")],
    ids=["traffic_type", "uptime_pct"],
)
async def test_flap_summary_refuses_fields_it_does_not_declare(
    mock_vco_client: MockVcoClientFactory, condition: Filter, named: str
) -> None:
    recorder = _Recorder({"data": []})
    client = await mock_vco_client(recorder)
    request = GetLinkFlapSummary.model_validate(
        {"interval": INTERVAL, "viewBy": "link"}
    )

    with pytest.raises(FilterError, match=named) as raised:
        _ = await client.get_link_flap_summary(request, filters=condition)

    assert "Declared fields" in str(raised.value)

    assert recorder.sent == []


async def test_overview_sends_server_filter(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _Recorder({})
    client = await mock_vco_client(recorder)

    _ = await client.get_link_insights_overview(
        GetLinkInsightsOverview(interval=INTERVAL), filters=F.total_flaps >= 2
    )

    assert recorder.sent[0]["filters"] == {
        "field": "totalFlaps",
        "operator": "greaterOrEquals",
        "value": 2,
    }


async def test_param_part_reaches_the_request(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _Recorder({})
    client = await mock_vco_client(recorder)

    _ = await client.get_link_insights_overview(
        _OverviewByLinks(interval=INTERVAL),
        filters=F.link_id.in_([3, 4]) & (F.isp == "a"),
    )

    assert recorder.sent[0]["linkIds"] == [3, 4]
    assert recorder.sent[0]["filters"] == {
        "field": "isp",
        "operator": "is",
        "value": "a",
    }


async def test_details_param_part_reaches_the_request(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _pages([])
    client = await mock_vco_client(recorder)

    _ = await client.get_link_degradation_details(
        _DetailsByLinks(interval=INTERVAL), filters=F.link_id == 3
    ).collect(100)

    assert recorder.sent[0]["linkIds"] == [3]


async def test_param_not_a_request_field_refused_naming_fields(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _Recorder({})
    client = await mock_vco_client(recorder)

    with pytest.raises(FilterError, match=r"'link_ids'.*'interval'"):
        _ = await client.get_link_insights_overview(
            _OverviewBadParam(interval=INTERVAL), filters=F.link_id == 3
        )
    assert recorder.sent == []


def test_raw_request_filters_refused() -> None:
    with pytest.raises(ValidationError, match="filters="):
        _ = GetLinkFlapSummary.model_validate(
            {
                "interval": INTERVAL,
                "viewBy": "link",
                "filters": {"field": "isp", "operator": "is", "value": "A"},
            }
        )
    with pytest.raises(ValidationError, match="filters="):
        _ = GetLinkDegradationDetails(
            interval=INTERVAL,
            filters=ApiTreeFilter(field="isp", operator="is", value="A"),
        )


def test_raw_sort_by_refused() -> None:
    with pytest.raises(ValidationError, match="sort="):
        _ = GetLinkDegradationDetails.model_validate(
            {"interval": INTERVAL, "sortBy": [{"attribute": "isp", "type": "ASC"}]}
        )


@pytest.mark.parametrize("request_type", [t for _, t in SPECS])
def test_request_schema_hides_filters(request_type: type[BaseModel]) -> None:
    properties = request_type.model_json_schema(by_alias=True)["properties"]

    assert "filters" not in properties
    assert "sortBy" not in properties


@pytest.mark.parametrize("request_type", [t for _, t in SPECS])
def test_link_insights_text_equality_stays_exact(request_type: type[BaseModel]) -> None:
    spec = cast("FilterSpec[ApiFilterTree]", cast("Any", request_type).filterable)
    assert not spec.text_equality_ignores_case


class _OverviewWithDefault(GetLinkInsightsOverview):
    filterable: ClassVar[FilterSpec[ApiFilterTree]] = FilterSpec(
        (Field("isp", Text, server("isp")),),
        LINK_INSIGHTS_WIRE,
        defaults=(F.isp == "default",),
    )


async def test_spec_defaults_never_meet_a_raw_filter(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _Recorder({})
    client = await mock_vco_client(recorder)

    with pytest.raises(ValidationError, match="filters="):
        _ = _OverviewWithDefault.model_validate(
            {
                "interval": INTERVAL,
                "filters": {"field": "isp", "operator": "is", "value": "A"},
            }
        )
    _ = await client.get_link_insights_overview(_OverviewWithDefault(interval=INTERVAL))

    assert recorder.sent[0]["filters"] == {
        "field": "isp",
        "operator": "is",
        "value": "default",
    }


async def test_second_page_keeps_server_filter(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        sent.append(cast("JsonObject", parse_json_object(request.content)["params"]))
        more = len(sent) == 1
        meta: dict[str, Any] = {"more": more}
        if more:
            meta["nextPageLink"] = "page-2"
        row = _row("A", float(len(sent)), "STABLE")
        return httpx2.Response(200, json={"result": {"data": [row], "metaData": meta}})

    client = await mock_vco_client(handler)

    paged = client.get_link_degradation_details(
        _details(), filters=F.isp == "A", sort=[S.isp.desc()]
    )
    got = await paged.collect(100)

    isp_a = {"field": "isp", "operator": "is", "value": "A"}
    assert [p["filters"] for p in sent] == [isp_a, isp_a]
    assert [p["sortBy"] for p in sent] == [[{"attribute": "isp", "type": "DESC"}]] * 2
    assert sent[1]["nextPageLink"] == "page-2"
    assert len(got.items) == 2


async def test_ranked_result_reports_filter(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(_Recorder({"data": []}))
    request = GetLinkFlapSummary.model_validate(
        {"interval": INTERVAL, "viewBy": "link"}
    )

    result = await client.get_link_flap_summary(request, filters=F.isp == "A")
    unfiltered = await client.get_link_flap_summary(request)
    summary = await client.get_link_degradation_summary(
        _summary(), filters=F.isp == "B"
    )
    overview = await client.get_link_insights_overview(
        GetLinkInsightsOverview(interval=INTERVAL), filters=F.isp == "C"
    )

    assert result.filter_report is not None
    assert result.filter_report.sent == (F.isp == "A",)
    assert result.filter_report.local == ()
    assert unfiltered.filter_report is None
    assert summary.filter_report is not None
    assert summary.filter_report.sent == (F.isp == "B",)
    assert overview.filter_report is not None
    assert overview.filter_report.sent == (F.isp == "C",)


async def test_a_read_reports_its_default_filters_when_the_caller_gave_none(
    mock_vco_client: MockVcoClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = dataclasses.replace(
        GetLinkFlapSummary.filterable, defaults=(F.isp != "hidden",)
    )
    monkeypatch.setattr(GetLinkFlapSummary, "filterable", spec)
    client = await mock_vco_client(_Recorder({"data": []}))
    request = GetLinkFlapSummary.model_validate(
        {"interval": INTERVAL, "viewBy": "link"}
    )

    result = await client.get_link_flap_summary(request)

    assert result.filter_report is not None
    assert result.filter_report.sent == (F.isp != "hidden",)


async def test_details_sort_server_and_client(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    recorder = _pages(
        [_row("A", 1.0, "STABLE"), _row("A", 2.0, "DOWN"), _row("B", 3.0, "DOWN")]
    )
    client = await mock_vco_client(recorder)

    paged = client.get_link_degradation_details(
        _details(),
        sort=[
            S.isp.desc(),
            S.degradation_min_after_critical.asc(),
            S.current_state.asc(),
        ],
    )
    got = await paged.collect(100)

    assert recorder.sent[0]["sortBy"] == [
        {"attribute": "isp", "type": "DESC"},
        {"attribute": "degradation.after.criticalMinutes", "type": "ASC"},
    ]
    assert [(i.isp, i.uptime_pct) for i in got.items] == [
        ("B", 3.0),
        ("A", 2.0),
        ("A", 1.0),
    ]
    report = paged.filter_report
    assert report is not None
    assert [k.field for k in report.sort_local] == ["current_state"]


def test_details_server_sort_keys_are_the_vco_sort_attributes() -> None:
    spec = GetLinkDegradationDetails.filterable
    sent = {
        f.sort_name or (f.where.vco_name if isinstance(f.where, Server) else "")
        for f in spec.fields
        if f.sort == "server"
    }

    assert sent == {a.value for a in DegradationDetailsSortAttribute}


WIRED_SPECS: list[tuple[str, type[BaseModel], TreeWire]] = [
    *((name, request_type, LINK_INSIGHTS_WIRE) for name, request_type in SPECS),
    ("enterprise_edges", GetEnterpriseEdges, EDGES_WIRE),
    ("enterprise_alerts", GetEnterpriseAlertsList, ALERTS_WIRE),
    ("enterprise_events", GetEnterpriseEvents, EVENTS_WIRE),
    ("operator_events", GetOperatorEventsList, EVENTS_WIRE),
    ("proxy_events", GetProxyEventsList, EVENTS_WIRE),
]


def _spec_of(request_type: type[BaseModel]) -> FilterSpec[ApiFilterTree]:
    return cast("FilterSpec[ApiFilterTree]", cast("Any", request_type).filterable)


SORTED_SPECS = [(n, t) for n, t, _ in WIRED_SPECS if _spec_of(t).sort_item is not None]


@pytest.mark.parametrize(
    ("name", "request_type"), SORTED_SPECS, ids=[n for n, _ in SORTED_SPECS]
)
def test_every_server_sort_field_builds_a_sort_item(
    name: str, request_type: type[BaseModel]
) -> None:
    spec = _spec_of(request_type)
    assert spec.sort_item is not None
    for field_ in spec.fields:
        if field_.sort == "server":
            attribute = field_.sort_name or cast("Server", field_.where).vco_name
            sent = spec.sort_item(attribute, "ASC").model_dump(by_alias=True)
            assert sent["attribute"] == attribute, (name, field_.name)


EVENT_SORT_NAMES: dict[type[BaseModel], str] = {
    GetEnterpriseEvents: (
        "eventTime event segmentName edgeName enterpriseUsername severity message"
    ),
    GetOperatorEventsList: (
        "eventTime event gatewayName operatorUsername severity message"
    ),
    GetProxyEventsList: (
        "eventTime event enterpriseName proxyUsername gatewayName severity message"
    ),
}


@pytest.mark.parametrize(
    "request_type", list(EVENT_SORT_NAMES), ids=lambda t: t.__name__
)
def test_event_reads_declare_exactly_the_vco_sort_names(
    request_type: type[BaseModel],
) -> None:
    spec = cast("FilterSpec[ApiFilterTree]", cast("Any", request_type).filterable)
    declared = {
        f.sort_name or cast("Server", f.where).vco_name
        for f in spec.fields
        if f.sort == "server"
    }
    assert declared == set(EVENT_SORT_NAMES[request_type].split())


@pytest.mark.parametrize(
    ("name", "request_type", "wire"), WIRED_SPECS, ids=[n for n, _, _ in WIRED_SPECS]
)
def test_every_declared_server_op_has_a_wire_name(
    name: str, request_type: type[BaseModel], wire: TreeWire
) -> None:
    spec = cast("FilterSpec[ApiFilterTree]", cast("Any", request_type).filterable)
    assert spec.wire is wire, name
    for field_ in spec.fields:
        if not isinstance(field_.where, Server):
            continue
        for op in field_.server_ops or field_.effective_ops:
            names = (">=", "<=") if op == "between" else (op,)
            assert all(n in wire.ops for n in names), (field_.name, op)


def test_traffic_type_filter_sends_and_tests_names() -> None:
    spec = GetLinkDegradationDetails.filterable
    parts = split(F.traffic_type == "VOICE", spec, None)
    assert parts.server is not None
    assert parts.server.model_dump(by_alias=True)["value"] == "VOICE"
    local = split(
        (F.traffic_type == "VOICE") | (F.current_state == "STABLE"), spec, None
    )
    assert local.client is not None
    assert local.client(item(traffic_type=TrafficType.VOICE, current_state="DOWN"))
    assert not local.client(item(traffic_type=TrafficType.VIDEO, current_state="DOWN"))
    with pytest.raises(FilterError, match="one of 'VOICE'"):
        split(F.traffic_type == 0, spec, None)


def test_traffic_types_sorted_here_order_by_name() -> None:
    sort = [SortKey(field="traffic_type"), SortKey(field="current_state")]
    key = sort_split(sort, GetLinkDegradationDetails.filterable).client_key
    assert key is not None
    rows = [item(traffic_type=t, current_state="DOWN") for t in TrafficType]
    ordered = [row.traffic_type for row in sorted(rows, key=key)]
    assert ordered == [TrafficType.TRANSACTIONAL, TrafficType.VIDEO, TrafficType.VOICE]


OPS_TEXT = ("==", "!=", "in", "not_in", "contains", "not_contains")
OPS_ID = ("==", "!=", "in", "not_in")
OPS_NUMBER = (">", ">=", "<", "<=", "between")
OPS_DATE = (
    "==",
    "!=",
    ">",
    ">=",
    "<",
    "<=",
    "between",
    "in",
    "not_in",
    "is_null",
    "is_not_null",
)

SNAPSHOT = {
    "GetLinkInsightsOverview": [
        (
            "link_name",
            "TextType",
            "Server(vco_name='linkName')",
            OPS_TEXT,
            None,
            None,
            "link_name",
        ),
        (
            "edge_name",
            "TextType",
            "Server(vco_name='edgeName')",
            OPS_TEXT,
            None,
            None,
            "edge_name",
        ),
        (
            "interface",
            "TextType",
            "Server(vco_name='interface')",
            OPS_TEXT,
            None,
            None,
            "interface",
        ),
        (
            "link_ip_address",
            "TextType",
            "Server(vco_name='linkIpAddress')",
            OPS_TEXT,
            None,
            None,
            "link_ip_address",
        ),
        ("isp", "TextType", "Server(vco_name='isp')", OPS_TEXT, None, None, "isp"),
        (
            "wan_link_mode",
            "EnumOf",
            "Server(vco_name='wanLinkMode')",
            OPS_ID,
            None,
            None,
            "wan_link_mode",
        ),
        (
            "wan_link_type",
            "EnumOf",
            "Server(vco_name='wanLinkType')",
            OPS_ID,
            None,
            None,
            "wan_link_type",
        ),
        (
            "edge_logical_id",
            "TextType",
            "Server(vco_name='edgeLogicalId')",
            OPS_ID,
            None,
            None,
            "edge_logical_id",
        ),
        (
            "link_internal_id",
            "TextType",
            "Server(vco_name='linkLogicalId')",
            OPS_ID,
            None,
            None,
            "link_logical_id",
        ),
        (
            "traffic_type",
            "EnumOf",
            "Server(vco_name='trafficType')",
            OPS_ID,
            None,
            None,
            "traffic_type",
        ),
        (
            "edge_id",
            "IdOf",
            "Server(vco_name='edgeLogicalId')",
            OPS_ID,
            None,
            None,
            "edge_logical_id",
        ),
        (
            "link_id",
            "IdOf",
            "Server(vco_name='linkLogicalId')",
            OPS_ID,
            None,
            None,
            "link_logical_id",
        ),
        (
            "degradation_min_before_fair",
            "NumberType",
            "Server(vco_name='degradation.before.fairMinutes')",
            OPS_NUMBER,
            None,
            None,
            "degradation.before.fair_minutes",
        ),
        (
            "degradation_min_before_critical",
            "NumberType",
            "Server(vco_name='degradation.before.criticalMinutes')",
            OPS_NUMBER,
            None,
            None,
            "degradation.before.critical_minutes",
        ),
        (
            "degradation_min_after_fair",
            "NumberType",
            "Server(vco_name='degradation.after.fairMinutes')",
            OPS_NUMBER,
            None,
            None,
            "degradation.after.fair_minutes",
        ),
        (
            "degradation_min_after_critical",
            "NumberType",
            "Server(vco_name='degradation.after.criticalMinutes')",
            OPS_NUMBER,
            None,
            None,
            "degradation.after.critical_minutes",
        ),
        (
            "latency_ms_rx",
            "NumberType",
            "Server(vco_name='latencyRx')",
            OPS_NUMBER,
            None,
            None,
            "latency_rx",
        ),
        (
            "latency_ms_tx",
            "NumberType",
            "Server(vco_name='latencyTx')",
            OPS_NUMBER,
            None,
            None,
            "latency_tx",
        ),
        (
            "jitter_ms_rx",
            "NumberType",
            "Server(vco_name='jitterRx')",
            OPS_NUMBER,
            None,
            None,
            "jitter_rx",
        ),
        (
            "jitter_ms_tx",
            "NumberType",
            "Server(vco_name='jitterTx')",
            OPS_NUMBER,
            None,
            None,
            "jitter_tx",
        ),
        (
            "packet_loss_pct_rx",
            "NumberType",
            "Server(vco_name='packetLossRx')",
            OPS_NUMBER,
            None,
            None,
            "packet_loss_rx",
        ),
        (
            "packet_loss_pct_tx",
            "NumberType",
            "Server(vco_name='packetLossTx')",
            OPS_NUMBER,
            None,
            None,
            "packet_loss_tx",
        ),
        (
            "uptime_pct",
            "NumberType",
            "Server(vco_name='uptimePct')",
            OPS_NUMBER,
            None,
            None,
            "uptime_pct",
        ),
        (
            "seconds_up",
            "NumberType",
            "Server(vco_name='secondsUp')",
            OPS_NUMBER,
            None,
            None,
            "seconds_up",
        ),
        (
            "seconds_down",
            "NumberType",
            "Server(vco_name='secondsDown')",
            OPS_NUMBER,
            None,
            None,
            "seconds_down",
        ),
        (
            "seconds_unknown",
            "NumberType",
            "Server(vco_name='secondsUnknown')",
            OPS_NUMBER,
            None,
            None,
            "seconds_unknown",
        ),
        (
            "total_flaps",
            "NumberType",
            "Server(vco_name='totalFlaps')",
            OPS_NUMBER,
            None,
            None,
            "total_flaps",
        ),
    ],
    "GetLinkFlapSummary": [
        (
            "link_name",
            "TextType",
            "Server(vco_name='linkName')",
            OPS_TEXT,
            None,
            None,
            "link_name",
        ),
        (
            "edge_name",
            "TextType",
            "Server(vco_name='edgeName')",
            OPS_TEXT,
            None,
            None,
            "edge_name",
        ),
        (
            "interface",
            "TextType",
            "Server(vco_name='interface')",
            OPS_TEXT,
            None,
            None,
            "interface",
        ),
        (
            "link_ip_address",
            "TextType",
            "Server(vco_name='linkIpAddress')",
            OPS_TEXT,
            None,
            None,
            "link_ip_address",
        ),
        ("isp", "TextType", "Server(vco_name='isp')", OPS_TEXT, None, None, "isp"),
        (
            "wan_link_mode",
            "EnumOf",
            "Server(vco_name='wanLinkMode')",
            OPS_ID,
            None,
            None,
            "wan_link_mode",
        ),
        (
            "wan_link_type",
            "EnumOf",
            "Server(vco_name='wanLinkType')",
            OPS_ID,
            None,
            None,
            "wan_link_type",
        ),
        (
            "edge_logical_id",
            "TextType",
            "Server(vco_name='edgeLogicalId')",
            OPS_ID,
            None,
            None,
            "edge_logical_id",
        ),
        (
            "link_internal_id",
            "TextType",
            "Server(vco_name='linkLogicalId')",
            OPS_ID,
            None,
            None,
            "link_logical_id",
        ),
        (
            "edge_id",
            "IdOf",
            "Server(vco_name='edgeLogicalId')",
            OPS_ID,
            None,
            None,
            "edge_logical_id",
        ),
        (
            "link_id",
            "IdOf",
            "Server(vco_name='linkLogicalId')",
            OPS_ID,
            None,
            None,
            "link_logical_id",
        ),
    ],
    "GetLinkDegradationSummary": [
        (
            "link_name",
            "TextType",
            "Server(vco_name='linkName')",
            OPS_TEXT,
            None,
            None,
            "link_name",
        ),
        (
            "edge_name",
            "TextType",
            "Server(vco_name='edgeName')",
            OPS_TEXT,
            None,
            None,
            "edge_name",
        ),
        (
            "interface",
            "TextType",
            "Server(vco_name='interface')",
            OPS_TEXT,
            None,
            None,
            "interface",
        ),
        (
            "link_ip_address",
            "TextType",
            "Server(vco_name='linkIpAddress')",
            OPS_TEXT,
            None,
            None,
            "link_ip_address",
        ),
        ("isp", "TextType", "Server(vco_name='isp')", OPS_TEXT, None, None, "isp"),
        (
            "wan_link_mode",
            "EnumOf",
            "Server(vco_name='wanLinkMode')",
            OPS_ID,
            None,
            None,
            "wan_link_mode",
        ),
        (
            "wan_link_type",
            "EnumOf",
            "Server(vco_name='wanLinkType')",
            OPS_ID,
            None,
            None,
            "wan_link_type",
        ),
        (
            "edge_logical_id",
            "TextType",
            "Server(vco_name='edgeLogicalId')",
            OPS_ID,
            None,
            None,
            "edge_logical_id",
        ),
        (
            "link_internal_id",
            "TextType",
            "Server(vco_name='linkLogicalId')",
            OPS_ID,
            None,
            None,
            "link_logical_id",
        ),
        (
            "traffic_type",
            "EnumOf",
            "Server(vco_name='trafficType')",
            OPS_ID,
            None,
            None,
            "traffic_type",
        ),
        (
            "edge_id",
            "IdOf",
            "Server(vco_name='edgeLogicalId')",
            OPS_ID,
            None,
            None,
            "edge_logical_id",
        ),
        (
            "link_id",
            "IdOf",
            "Server(vco_name='linkLogicalId')",
            OPS_ID,
            None,
            None,
            "link_logical_id",
        ),
        (
            "degradation_min_before_fair",
            "NumberType",
            "Server(vco_name='degradation.before.fairMinutes')",
            OPS_NUMBER,
            None,
            None,
            "degradation.before.fair_minutes",
        ),
        (
            "degradation_min_before_critical",
            "NumberType",
            "Server(vco_name='degradation.before.criticalMinutes')",
            OPS_NUMBER,
            None,
            None,
            "degradation.before.critical_minutes",
        ),
        (
            "degradation_min_after_fair",
            "NumberType",
            "Server(vco_name='degradation.after.fairMinutes')",
            OPS_NUMBER,
            None,
            None,
            "degradation.after.fair_minutes",
        ),
        (
            "degradation_min_after_critical",
            "NumberType",
            "Server(vco_name='degradation.after.criticalMinutes')",
            OPS_NUMBER,
            None,
            None,
            "degradation.after.critical_minutes",
        ),
        (
            "latency_ms_rx",
            "NumberType",
            "Server(vco_name='latencyRx')",
            OPS_NUMBER,
            None,
            None,
            "latency_rx",
        ),
        (
            "latency_ms_tx",
            "NumberType",
            "Server(vco_name='latencyTx')",
            OPS_NUMBER,
            None,
            None,
            "latency_tx",
        ),
        (
            "jitter_ms_rx",
            "NumberType",
            "Server(vco_name='jitterRx')",
            OPS_NUMBER,
            None,
            None,
            "jitter_rx",
        ),
        (
            "jitter_ms_tx",
            "NumberType",
            "Server(vco_name='jitterTx')",
            OPS_NUMBER,
            None,
            None,
            "jitter_tx",
        ),
        (
            "packet_loss_pct_rx",
            "NumberType",
            "Server(vco_name='packetLossRx')",
            OPS_NUMBER,
            None,
            None,
            "packet_loss_rx",
        ),
        (
            "packet_loss_pct_tx",
            "NumberType",
            "Server(vco_name='packetLossTx')",
            OPS_NUMBER,
            None,
            None,
            "packet_loss_tx",
        ),
        (
            "uptime_pct",
            "NumberType",
            "Server(vco_name='uptimePct')",
            OPS_NUMBER,
            None,
            None,
            "uptime_pct",
        ),
        (
            "seconds_up",
            "NumberType",
            "Server(vco_name='secondsUp')",
            OPS_NUMBER,
            None,
            None,
            "seconds_up",
        ),
        (
            "seconds_down",
            "NumberType",
            "Server(vco_name='secondsDown')",
            OPS_NUMBER,
            None,
            None,
            "seconds_down",
        ),
        (
            "seconds_unknown",
            "NumberType",
            "Server(vco_name='secondsUnknown')",
            OPS_NUMBER,
            None,
            None,
            "seconds_unknown",
        ),
        (
            "total_flaps",
            "NumberType",
            "Server(vco_name='totalFlaps')",
            OPS_NUMBER,
            None,
            None,
            "total_flaps",
        ),
    ],
    "GetLinkDegradationDetails": [
        (
            "link_name",
            "TextType",
            "Server(vco_name='linkName')",
            OPS_TEXT,
            "server",
            None,
            "link_name",
        ),
        (
            "edge_name",
            "TextType",
            "Server(vco_name='edgeName')",
            OPS_TEXT,
            "server",
            None,
            "edge_name",
        ),
        (
            "interface",
            "TextType",
            "Server(vco_name='interface')",
            OPS_TEXT,
            "server",
            None,
            "interface",
        ),
        (
            "link_ip_address",
            "TextType",
            "Server(vco_name='linkIpAddress')",
            OPS_TEXT,
            "server",
            None,
            "link_ip_address",
        ),
        ("isp", "TextType", "Server(vco_name='isp')", OPS_TEXT, "server", None, "isp"),
        (
            "wan_link_mode",
            "EnumOf",
            "Server(vco_name='wanLinkMode')",
            OPS_ID,
            "server",
            None,
            "wan_link_mode",
        ),
        (
            "wan_link_type",
            "EnumOf",
            "Server(vco_name='wanLinkType')",
            OPS_ID,
            "server",
            None,
            "wan_link_type",
        ),
        (
            "edge_logical_id",
            "TextType",
            "Server(vco_name='edgeLogicalId')",
            OPS_ID,
            "client",
            None,
            "edge_logical_id",
        ),
        (
            "link_internal_id",
            "TextType",
            "Server(vco_name='linkLogicalId')",
            OPS_ID,
            "client",
            None,
            "link_logical_id",
        ),
        (
            "traffic_type",
            "EnumOf",
            "Server(vco_name='trafficType')",
            OPS_ID,
            "server",
            None,
            "traffic_type",
        ),
        (
            "edge_id",
            "IdOf",
            "Server(vco_name='edgeLogicalId')",
            OPS_ID,
            None,
            None,
            "edge_logical_id",
        ),
        (
            "link_id",
            "IdOf",
            "Server(vco_name='linkLogicalId')",
            OPS_ID,
            None,
            None,
            "link_logical_id",
        ),
        (
            "degradation_min_before_fair",
            "NumberType",
            "Server(vco_name='degradation.before.fairMinutes')",
            OPS_NUMBER,
            "server",
            None,
            "degradation.before.fair_minutes",
        ),
        (
            "degradation_min_before_critical",
            "NumberType",
            "Server(vco_name='degradation.before.criticalMinutes')",
            OPS_NUMBER,
            "server",
            None,
            "degradation.before.critical_minutes",
        ),
        (
            "degradation_min_after_fair",
            "NumberType",
            "Server(vco_name='degradation.after.fairMinutes')",
            OPS_NUMBER,
            "server",
            None,
            "degradation.after.fair_minutes",
        ),
        (
            "degradation_min_after_critical",
            "NumberType",
            "Server(vco_name='degradation.after.criticalMinutes')",
            OPS_NUMBER,
            "server",
            None,
            "degradation.after.critical_minutes",
        ),
        (
            "latency_ms_rx",
            "NumberType",
            "Server(vco_name='latencyRx')",
            OPS_NUMBER,
            "server",
            None,
            "latency_rx",
        ),
        (
            "latency_ms_tx",
            "NumberType",
            "Server(vco_name='latencyTx')",
            OPS_NUMBER,
            "server",
            None,
            "latency_tx",
        ),
        (
            "jitter_ms_rx",
            "NumberType",
            "Server(vco_name='jitterRx')",
            OPS_NUMBER,
            "server",
            None,
            "jitter_rx",
        ),
        (
            "jitter_ms_tx",
            "NumberType",
            "Server(vco_name='jitterTx')",
            OPS_NUMBER,
            "server",
            None,
            "jitter_tx",
        ),
        (
            "packet_loss_pct_rx",
            "NumberType",
            "Server(vco_name='packetLossRx')",
            OPS_NUMBER,
            "server",
            None,
            "packet_loss_rx",
        ),
        (
            "packet_loss_pct_tx",
            "NumberType",
            "Server(vco_name='packetLossTx')",
            OPS_NUMBER,
            "server",
            None,
            "packet_loss_tx",
        ),
        (
            "uptime_pct",
            "NumberType",
            "Server(vco_name='uptimePct')",
            OPS_NUMBER,
            "server",
            None,
            "uptime_pct",
        ),
        (
            "seconds_up",
            "NumberType",
            "Server(vco_name='secondsUp')",
            OPS_NUMBER,
            "server",
            None,
            "seconds_up",
        ),
        (
            "seconds_down",
            "NumberType",
            "Server(vco_name='secondsDown')",
            OPS_NUMBER,
            "server",
            None,
            "seconds_down",
        ),
        (
            "seconds_unknown",
            "NumberType",
            "Server(vco_name='secondsUnknown')",
            OPS_NUMBER,
            "server",
            None,
            "seconds_unknown",
        ),
        (
            "total_flaps",
            "NumberType",
            "Server(vco_name='totalFlaps')",
            OPS_NUMBER,
            "server",
            None,
            "total_flaps",
        ),
        (
            "current_state",
            "EnumOf",
            "Client(accessor='current_state')",
            OPS_ID,
            "client",
            None,
            "current_state",
        ),
        (
            "last_updated",
            "DateType",
            "Client(accessor='last_updated')",
            OPS_DATE,
            "server",
            "lastUpdated",
            "last_updated",
        ),
    ],
}

SPEC_DIGESTS = {
    "GetLinkInsightsOverview": (
        [],
        "c40a637374a74051852f9bd3383565961cb37298e4f69a32e8f79a4a37d26c28",
    ),
    "GetLinkFlapSummary": (
        [],
        "e4bea7679c19122ae85234d8424d6092d7d8c4d72d571a108da523ed67eb12c1",
    ),
    "GetLinkDegradationSummary": (
        [],
        "c40a637374a74051852f9bd3383565961cb37298e4f69a32e8f79a4a37d26c28",
    ),
    "GetLinkDegradationDetails": (
        ["seconds_down", "seconds_unknown", "seconds_up", "total_flaps", "uptime_pct"],
        "1a95b801a56c6478e84eccd91025b431d354aaa9ce4872a8467530248fce2c0d",
    ),
}


@pytest.mark.parametrize(
    "request_type",
    [
        GetLinkInsightsOverview,
        GetLinkFlapSummary,
        GetLinkDegradationSummary,
        GetLinkDegradationDetails,
    ],
)
def test_declared_fields_unchanged(request_type: type[LinkInsightsRequest]) -> None:
    spec = request_type.filterable
    assert [
        (
            f.name,
            type(f.type).__name__,
            repr(f.where),
            f.effective_ops,
            f.sort,
            f.sort_name,
            f.item_path,
        )
        for f in spec.fields
    ] == SNAPSHOT[request_type.__name__]
    local_text, digest = SPEC_DIGESTS[request_type.__name__]
    assert sorted(spec.local_text_when) == local_text
    schema = json.dumps(spec.json_schema(), sort_keys=True)
    assert hashlib.sha256(schema.encode()).hexdigest() == digest


async def test_summary_returns_its_result_beside_the_filter_report(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(_Recorder({"data": []}))

    read = await client.get_link_degradation_summary(_summary(), filters=F.isp == "A")
    unfiltered = await client.get_link_degradation_summary(_summary())

    assert isinstance(read.result, GetLinkDegradationSummaryResult)
    assert read.filter_report is not None
    assert read.filter_report.sent == (F.isp == "A",)
    assert unfiltered.filter_report is None
