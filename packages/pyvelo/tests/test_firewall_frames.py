from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from uuid import UUID

import pytest
from firewall_ranks import VCO_RANK_NAMES
from pyvelo.client import FilterError
from pyvelo.core import ApiInterval
from pyvelo.core.filters import F, S
from pyvelo.core.identity import EdgeIdentity
from pyvelo.frames import reader as reader_module
from pyvelo.frames.enums import EnterpriseFirewallType, FirewallType
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import Display, FrameMeta
from pyvelo.frames.reader import FrameReader

from ._type_support import JsonObject, JsonValue, MockVcoClientFactory, recorder
from .test_firewall_filters import EDGE_LOGICAL, INTERVAL, Ids

type FrameCall = Callable[..., Awaitable[Frame]]

IDPS = EnterpriseFirewallType.IDPS
URL_CATEGORY = EnterpriseFirewallType.URL_CATEGORY
ROWS: list[JsonValue] = [
    {
        "name": "a",
        "threatsCount": 3,
        "urlsBlockedCount": 1,
        "signatureId": 9,
        "threatImpactAlias": "High",
        "edgeLogicalId": str(EDGE_LOGICAL),
    }
]


async def _reader(
    mock_vco_client: MockVcoClientFactory,
    sent: list[JsonObject],
    result: JsonValue = ROWS,
) -> FrameReader:
    return FrameReader(await mock_vco_client(recorder(sent, result)), enterprise_id=1)


def _meta(frame: Frame) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


async def test_firewall_idps_frame_reports_its_filter_and_default_rank(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent)

    frame = await reader.get_enterprise_firewall_metrics(
        INTERVAL, IDPS, filters=F.source_ip == "10.0.0.1"
    )

    meta = _meta(frame)
    assert meta.filters is not None
    assert meta.filters.sent == [F.source_ip == "10.0.0.1"]
    assert meta.filters.sort_sent == [S.threats_count.desc()]
    assert (meta.kind, meta.entity, meta.grain) == ("totals", "firewall_idps", ["name"])
    assert meta.enterprise_id == 1
    assert (meta.interval_start, meta.interval_end) == (INTERVAL.start, INTERVAL.end)
    assert meta.vantage is None
    assert meta.source.method == "get_enterprise_firewall_metrics"
    assert meta.source.params["type_"] == "idps"
    assert sent[0]["sort"] == "threatsCount"
    assert sent[0]["filters"] == [
        {"field": "sourceIp", "op": "is", "value": "10.0.0.1"}
    ]
    assert frame.rows[0]["threats_count"] == 3
    assert frame.rows[0]["signature_id"] == 9


@pytest.mark.parametrize("type_", [IDPS, URL_CATEGORY])
async def test_firewall_frames_declare_counts_as_unsummable_measures(
    mock_vco_client: MockVcoClientFactory, type_: EnterpriseFirewallType
) -> None:
    reader = await _reader(mock_vco_client, [])

    meta = _meta(await reader.get_enterprise_firewall_metrics(INTERVAL, type_))

    threats = meta.column("threats_count")
    assert (threats.role, threats.unit, threats.agg) == ("measure", "count", "none")
    assert meta.column("name").role == "dimension"
    measures = [c for c in meta.columns if c.role == "measure"]
    assert len(measures) == 4
    assert all((c.unit, c.agg) == ("count", "none") for c in measures)
    assert all(c.display is not None for c in meta.columns)
    if type_ is IDPS:
        attributes = [c.name for c in meta.columns if c.role == "attribute"]
        assert attributes == ["signature_id", "signature_category", "threat_impact"]


async def test_firewall_frame_with_edge_logical_id_keys_by_it(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent)

    frame = await reader.get_enterprise_firewall_metrics(
        INTERVAL, URL_CATEGORY, with_=["edgeLogicalId"]
    )

    assert _meta(frame).grain == ["name", "edge_logical_id"]
    assert frame.rows[0]["edge_logical_id"] == str(EDGE_LOGICAL)
    with pytest.raises(ValueError, match=r"^with_ 'edgeLogicalId' is not sent"):
        _ = await reader.get_enterprise_firewall_metrics(
            INTERVAL, IDPS, with_=["edgeLogicalId"]
        )
    assert len(sent) == 1


async def test_idps_with_sends_its_values_and_declares_their_columns(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent)

    frame = await reader.get_enterprise_firewall_metrics(
        INTERVAL, IDPS, with_=["signatureId", "threatImpactAlias"]
    )

    assert sent[0]["with"] == ["signatureId", "threatImpactAlias"]
    assert _meta(frame).column("threat_impact_alias").role == "attribute"
    assert _meta(frame).grain == ["name"]


@pytest.mark.parametrize(
    ("call", "message"),
    [
        (
            lambda r: r.get_enterprise_firewall_metrics(
                INTERVAL, IDPS, sort="threatsCount"
            ),
            (
                r"^sort is a rank, not the VCO metric name "
                r"'threatsCount': give \[S\.<rank>\.desc\(\)\]; ranks: "
                r"threats_count$"
            ),
        ),
        (
            lambda r: r.get_edge_firewall_metrics(
                1,
                INTERVAL,
                FirewallType.URL_CATEGORY,
                "urlCategory",
                sort="threatsCount",
            ),
            r"^sort is a rank, not the VCO metric name",
        ),
    ],
    ids=["idps-text", "edge-url-category-text"],
)
async def test_firewall_reads_refuse_a_text_sort(
    mock_vco_client: MockVcoClientFactory, call: FrameCall, message: str
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent)

    with pytest.raises(ValueError, match=message):
        _ = await call(reader)

    assert sent == []


async def test_firewall_read_refuses_a_sort_given_as_one_key(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent)

    with pytest.raises(FilterError, match=r"sort takes a list of keys"):
        _ = await reader.get_enterprise_firewall_metrics(
            INTERVAL,
            URL_CATEGORY,
            sort=S.threats_count.desc(),  # pyright: ignore[reportArgumentType]  # one key, not a list
        )

    assert sent == []


async def test_firewall_frame_reports_its_default_rank_without_a_filter(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent)

    meta = _meta(await reader.get_enterprise_firewall_metrics(INTERVAL, URL_CATEGORY))

    assert meta.filters is not None
    assert meta.filters.sort_sent == [S.threats_count.desc()]
    assert meta.filters.sent == []
    assert sent[0]["sort"] == "threatsCount"


@pytest.mark.parametrize("type_", [IDPS, URL_CATEGORY])
async def test_ranked_firewall_reads_refuse_edge_logical_ids(
    mock_vco_client: MockVcoClientFactory, type_: EnterpriseFirewallType
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent)

    with pytest.raises(ValueError, match=r"F\.edge_id"):
        _ = await reader.get_enterprise_firewall_metrics(
            INTERVAL, type_, edge_logical_ids=[str(EDGE_LOGICAL)]
        )

    assert sent == []


async def test_firewall_edge_id_resolves_only_when_named(
    mock_vco_client: MockVcoClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent)
    loads: list[int | None] = []

    async def load_ids(_client: object, enterprise_id: int | None) -> Ids:
        loads.append(enterprise_id)
        return Ids(EdgeIdentity(name="e7", id=7, logical_id=EDGE_LOGICAL))

    monkeypatch.setattr(reader_module, "load_ids", load_ids)

    _ = await reader.get_enterprise_firewall_metrics(
        INTERVAL, URL_CATEGORY, filters=F.source_ip == "10.0.0.1"
    )
    assert loads == []
    frame = await reader.get_enterprise_firewall_metrics(
        INTERVAL, IDPS, filters=F.edge_id == 7
    )

    assert loads == [1]
    assert sent[1]["filters"] == [
        {"field": "edgeLogicalId", "op": "is", "value": str(EDGE_LOGICAL)}
    ]
    assert _meta(frame).filters is not None


async def test_empty_firewall_frame_keeps_columns_and_report(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader = await _reader(mock_vco_client, [], None)
    before = datetime.now(UTC)

    frame = await reader.get_enterprise_firewall_metrics(
        ApiInterval(start=INTERVAL.start),
        URL_CATEGORY,
        filters=F.segment_logical_id == "seg",
    )

    meta = _meta(frame)
    assert frame.rows == []
    assert frame.columns == [
        "name",
        "threats_count",
        "urls_blocked_count",
        "urls_monitored_count",
        "urls_allowed_count",
    ]
    assert meta.filters is not None
    assert meta.filters.sent == [F.segment_logical_id == "seg"]
    assert meta.interval_end is not None
    assert before <= meta.interval_end <= datetime.now(UTC)


async def test_edge_url_category_frame_takes_filters(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent)

    frame = await reader.get_edge_firewall_metrics(
        1,
        INTERVAL,
        FirewallType.URL_CATEGORY,
        "urlCategory",
        filters=F.source_ip.in_(["10.0.0.1", "10.0.0.2"]),
        sort=[S.urls_blocked_count.desc()],
    )

    assert sent[0]["filters"] == [
        {"field": "sourceIp", "op": "is", "value": "10.0.0.1"},
        {"field": "sourceIp", "op": "is", "value": "10.0.0.2"},
    ]
    assert sent[0]["sort"] == "urlsBlockedCount"
    meta = _meta(frame)
    assert (meta.entity, meta.grain) == ("firewall_url_category", ["name"])
    assert meta.filters is not None
    assert meta.filters.sort_sent == [S.urls_blocked_count.desc()]
    assert meta.source.method == "get_edge_firewall_metrics"
    for undeclared in (F.edge_id == 7, F.edge_logical_id == str(EDGE_LOGICAL)):
        with pytest.raises(FilterError, match="source_ip"):
            _ = await reader.get_edge_firewall_metrics(
                1,
                INTERVAL,
                FirewallType.URL_CATEGORY,
                "urlCategory",
                filters=undeclared,
            )
    assert len(sent) == 1


async def test_edge_firewall_reads_refuse_filters_on_types_that_take_none(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent)

    with pytest.raises(ValueError, match=r"^filters is not sent for type idps"):
        _ = await reader.get_edge_firewall_metrics(
            1, INTERVAL, FirewallType.IDPS, "signatureName", filters=F.source_ip == "x"
        )

    assert sent == []


MALICIOUS_IP = EnterpriseFirewallType.MALICIOUS_IP
URL_REPUTATION = EnterpriseFirewallType.URL_REPUTATION
EDGE_SUMMARY = EnterpriseFirewallType.EDGE_SUMMARY
FULL_ROWS: list[JsonValue] = [
    {
        "name": "a",
        "threatsCount": 3,
        "criticalThreatsCount": 1,
        "majorThreatsCount": 1,
        "minorThreatsCount": 1,
        "signatureId": 9,
        "signatureCategory": "c",
        "threatImpact": "high",
        "monitoredThreatsCount": 2,
        "blockedThreatsCount": 1,
        "urlsHighRiskCount": 1,
        "urlsMediumRiskCount": 1,
        "urlsLowRiskCount": 1,
        "urlsTrustworthyCount": 1,
        "urlsSuspiciousCount": 1,
        "urlsBlockedCount": 1,
        "urlsMonitoredCount": 1,
        "urlsAllowedCount": 1,
        "edgeLogicalId": str(EDGE_LOGICAL),
    },
    {"name": "other"},
]
MALICIOUS_IP_RANK_LIST = ", ".join(VCO_RANK_NAMES["malicious_ip"])
URL_REPUTATION_RANK_LIST = ", ".join(VCO_RANK_NAMES["url_reputation"])
RANKS_ONLY_CALLS: list[
    tuple[str, FrameCall, EnterpriseFirewallType | FirewallType, str, str]
] = [
    (
        "edge-idps",
        lambda r, **kw: r.get_edge_firewall_metrics(
            1, INTERVAL, FirewallType.IDPS, "signatureName", **kw
        ),
        FirewallType.IDPS,
        "firewall_idps",
        "threats_count",
    ),
    (
        "edge-malicious-ip",
        lambda r, **kw: r.get_edge_firewall_metrics(
            1, INTERVAL, FirewallType.MALICIOUS_IP, "destIp", **kw
        ),
        FirewallType.MALICIOUS_IP,
        "firewall_malicious_ip",
        MALICIOUS_IP_RANK_LIST,
    ),
    (
        "malicious-ip",
        lambda r, **kw: r.get_enterprise_firewall_metrics(INTERVAL, MALICIOUS_IP, **kw),
        MALICIOUS_IP,
        "firewall_malicious_ip",
        MALICIOUS_IP_RANK_LIST,
    ),
    (
        "edge-url-reputation",
        lambda r, **kw: r.get_edge_firewall_metrics(
            1, INTERVAL, FirewallType.URL_REPUTATION, "domainName", **kw
        ),
        FirewallType.URL_REPUTATION,
        "firewall_url_reputation",
        URL_REPUTATION_RANK_LIST,
    ),
    (
        "url-reputation",
        lambda r, **kw: r.get_enterprise_firewall_metrics(
            INTERVAL, URL_REPUTATION, **kw
        ),
        URL_REPUTATION,
        "firewall_url_reputation",
        URL_REPUTATION_RANK_LIST,
    ),
]
RANKS_ONLY_FRAMES = [
    pytest.param(call, entity, id=id_) for id_, call, _, entity, _ in RANKS_ONLY_CALLS
]
RANKS_ONLY_REFUSALS = [
    pytest.param(call, type_, ranks, id=id_)
    for id_, call, type_, _, ranks in RANKS_ONLY_CALLS
]


@pytest.mark.parametrize(("call", "entity"), RANKS_ONLY_FRAMES)
async def test_ranks_only_firewall_frames_declare_columns_and_report_the_rank(
    mock_vco_client: MockVcoClientFactory, call: FrameCall, entity: str
) -> None:
    sent: list[JsonObject] = []
    full = await call(await _reader(mock_vco_client, sent, FULL_ROWS))
    empty = await call(await _reader(mock_vco_client, [], []))

    assert full.columns == empty.columns
    assert full.to_polars().schema == empty.to_polars().schema
    assert [row["name"] for row in full.rows] == ["a"]
    assert empty.rows == []
    meta = _meta(full)
    assert (meta.kind, meta.entity, meta.grain) == ("totals", entity, ["name"])
    assert (meta.interval_start, meta.interval_end) == (INTERVAL.start, INTERVAL.end)
    assert meta.filters is not None
    assert meta.filters.sort_sent == [S.threats_count.desc()]
    assert sent[0]["sort"] == "threatsCount"
    measures = [c for c in meta.columns if c.role == "measure"]
    assert all((c.unit, c.agg) == ("count", "none") for c in measures)
    assert all(c.display is not None for c in meta.columns)


NON_DEFAULT_RANKS = [
    pytest.param(call, rank, id=f"{id_}-{rank}")
    for id_, call, _, _, _ in RANKS_ONLY_CALLS
    for rank in {
        "edge-malicious-ip": ["blocked_threats_count"],
        "malicious-ip": ["monitored_threats_count"],
        "url-reputation": ["urls_high_risk_count"],
    }.get(id_, [])
]


@pytest.mark.parametrize(("call", "rank"), NON_DEFAULT_RANKS)
async def test_ranks_only_firewall_frames_send_and_report_a_rank_they_are_given(
    mock_vco_client: MockVcoClientFactory, call: FrameCall, rank: str
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent, FULL_ROWS)

    frame = await call(reader, sort=[getattr(S, rank).desc()])

    filters = _meta(frame).filters
    assert filters is not None
    assert filters.sort_sent == [getattr(S, rank).desc()]
    wire = {**VCO_RANK_NAMES["malicious_ip"], **VCO_RANK_NAMES["url_reputation"]}
    assert sent[0]["sort"] == wire[rank]


@pytest.mark.parametrize(("call", "type_", "ranks"), RANKS_ONLY_REFUSALS)
async def test_ranks_only_firewall_frames_refuse_a_text_sort_and_filters(
    mock_vco_client: MockVcoClientFactory,
    call: FrameCall,
    type_: EnterpriseFirewallType | FirewallType,
    ranks: str,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent, FULL_ROWS)

    with pytest.raises(
        ValueError,
        match=(
            r"^sort is a rank, not the VCO metric name "
            rf"'threatsCount': give \[S\.<rank>\.desc\(\)\]; ranks: {ranks}$"
        ),
    ):
        _ = await call(reader, sort="threatsCount")
    with pytest.raises(
        ValueError,
        match=(
            rf"^filters is not sent for type {type_.value}: "
            r"the VCO method for it takes no filters; leave it out$"
        ),
    ):
        _ = await call(reader, filters=F.source_ip == "10.0.0.1")

    assert sent == []


@pytest.mark.parametrize("type_", [MALICIOUS_IP, URL_REPUTATION])
async def test_ranks_only_enterprise_frames_send_with_and_edge_logical_ids(
    mock_vco_client: MockVcoClientFactory, type_: EnterpriseFirewallType
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent, FULL_ROWS)

    frame = await reader.get_enterprise_firewall_metrics(
        INTERVAL,
        type_,
        with_=["edgeLogicalId"],
        edge_logical_ids=[str(EDGE_LOGICAL)],
    )

    assert sent[0]["with"] == ["edgeLogicalId"]
    assert sent[0]["edgeLogicalIds"] == [str(EDGE_LOGICAL)]
    assert _meta(frame).grain == ["name", "edge_logical_id"]
    assert frame.rows[0]["edge_logical_id"] == str(EDGE_LOGICAL)


async def test_url_reputation_frame_ranks_by_a_risk_count(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent, FULL_ROWS)

    frame = await reader.get_edge_firewall_metrics(
        1,
        INTERVAL,
        FirewallType.URL_REPUTATION,
        "domainName",
        sort=[S.urls_high_risk_count.desc()],
    )

    assert sent[0]["sort"] == "urlsHighRiskCount"
    meta = _meta(frame)
    assert meta.filters is not None
    assert meta.filters.sort_sent == [S.urls_high_risk_count.desc()]
    assert frame.columns == [
        "name",
        "threats_count",
        "urls_high_risk_count",
        "urls_medium_risk_count",
        "urls_low_risk_count",
        "urls_trustworthy_count",
        "urls_suspicious_count",
        "urls_blocked_count",
        "urls_monitored_count",
        "urls_allowed_count",
    ]


async def test_edge_idps_frame_refuses_a_rank_the_vco_fails_on(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent, FULL_ROWS)

    with pytest.raises(FilterError, match="threats_count"):
        _ = await reader.get_edge_firewall_metrics(
            1,
            INTERVAL,
            FirewallType.IDPS,
            "signatureName",
            sort=[S.critical_threats_count.desc()],
        )

    assert sent == []


async def test_edge_summary_sends_and_reports_the_rank_it_is_given(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent, [])

    frame = await reader.get_enterprise_firewall_metrics(
        INTERVAL, EDGE_SUMMARY, sort=[S.total_threats_count.desc()]
    )

    filters = _meta(frame).filters
    assert filters is not None
    assert filters.sort_sent == [S.total_threats_count.desc()]
    assert [s["sort"] for s in sent] == ["totalActions"]


async def test_edge_summary_refuses_the_vco_name_of_its_rank(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent, [])

    with pytest.raises(ValueError, match=r"ranks: total_threats_count$"):
        _ = await reader.get_enterprise_firewall_metrics(
            INTERVAL,
            EDGE_SUMMARY,
            sort="totalActions",  # pyright: ignore[reportArgumentType]  # text, not keys
        )

    assert sent == []


async def test_edge_count_refuses_a_sort(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent, {})

    with pytest.raises(
        ValueError,
        match=(
            r"^sort is not sent for type edgeCount: "
            r"the VCO method for it takes no sort; leave it out$"
        ),
    ):
        _ = await reader.get_enterprise_firewall_metrics(
            INTERVAL,
            EnterpriseFirewallType.EDGE_COUNT,
            sort=[S.total_threats_count.desc()],
        )

    assert sent == []


EDGE_COUNT = EnterpriseFirewallType.EDGE_COUNT
SUMMARY_ROWS: list[JsonValue] = [
    {
        "name": "edge-a",
        "edgeLogicalId": str(EDGE_LOGICAL),
        "edgeId": 7,
        "idpsActions": {
            "threatsCount": 6,
            "detectedThreatsCount": 4,
            "preventedThreatsCount": 2,
        },
        "urlCatActions": {
            "threatsCount": 10,
            "urlsBlockedCount": 3,
            "urlsMonitoredCount": 2,
            "urlsAllowedCount": 5,
        },
        "urlRepActions": {
            "threatsCount": 36030,
            "urlsBlockedCount": 1,
            "urlsMonitoredCount": 36000,
            "urlsAllowedCount": 29,
        },
        "malIpActions": {
            "threatsCount": 2,
            "blockedThreatsCount": 1,
            "monitoredThreatsCount": 1,
        },
        "totalActions": {"threatsCount": 36048},
    },
    {
        "name": "edge-b",
        "edgeLogicalId": str(UUID(int=2)),
        "edgeId": 8,
        "idpsActions": {"threatsCount": 1, "detectedThreatsCount": 1},
        "totalActions": {"threatsCount": 1},
    },
    {"name": "other"},
]
SUMMARY_COLUMNS = [
    "name",
    "edge_logical_id",
    "edge_id",
    "idps_threats_count",
    "idps_detected_threats_count",
    "idps_prevented_threats_count",
    "url_category_threats_count",
    "url_category_urls_blocked_count",
    "url_category_urls_monitored_count",
    "url_category_urls_allowed_count",
    "url_reputation_threats_count",
    "url_reputation_urls_blocked_count",
    "url_reputation_urls_monitored_count",
    "url_reputation_urls_allowed_count",
    "malicious_ip_threats_count",
    "malicious_ip_blocked_threats_count",
    "malicious_ip_monitored_threats_count",
    "total_threats_count",
]


async def test_edge_summary_frame_takes_a_whole_float_count_as_an_integer(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    rows: list[JsonValue] = [
        {"name": "edge-a", "totalActions": {"threatsCount": 3.0}},
    ]
    reader = await _reader(mock_vco_client, [], rows)

    frame = await reader.get_enterprise_firewall_metrics(INTERVAL, EDGE_SUMMARY)

    assert [row["total_threats_count"] for row in frame.rows] == [3]


async def test_edge_summary_frame_flattens_each_action_count(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    full = await (
        await _reader(mock_vco_client, sent, SUMMARY_ROWS)
    ).get_enterprise_firewall_metrics(INTERVAL, EDGE_SUMMARY)
    empty = await (
        await _reader(mock_vco_client, [], [])
    ).get_enterprise_firewall_metrics(INTERVAL, EDGE_SUMMARY)

    assert full.columns == empty.columns == SUMMARY_COLUMNS
    assert full.to_polars().schema == empty.to_polars().schema
    first, second = full.rows
    assert first["edge_id"] == 7
    assert first["edge_logical_id"] == str(EDGE_LOGICAL)
    assert first["idps_detected_threats_count"] == 4
    assert first["url_reputation_urls_monitored_count"] == 36000
    assert first["malicious_ip_blocked_threats_count"] == 1
    assert first["total_threats_count"] == 36048
    assert second["idps_detected_threats_count"] == 1
    assert second["idps_prevented_threats_count"] is None
    assert second["malicious_ip_threats_count"] is None
    assert second["url_category_threats_count"] is None
    meta = _meta(full)
    assert (meta.kind, meta.entity, meta.grain) == (
        "totals",
        "firewall_edge",
        ["edge_logical_id"],
    )
    assert meta.filters is not None
    assert meta.filters.sort_sent == [S.total_threats_count.desc()]
    assert sent[0]["sort"] == "totalActions"
    assert sent[0]["metrics"] == [
        "idpsActions",
        "urlCatActions",
        "urlRepActions",
        "malIpActions",
    ]
    idps = meta.column("idps_detected_threats_count")
    assert (idps.metric, idps.unit, idps.agg) == (
        "detected_threats_count",
        "count",
        "none",
    )
    assert meta.column("idps_threats_count").display == Display(name="IDPS · Threats")
    assert meta.column("total_threats_count").display == Display(name="Total · Threats")
    assert all(c.display is not None for c in meta.columns)


async def test_edge_count_frame_is_one_row_of_counts(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    full = await (
        await _reader(
            mock_vco_client, sent, {"totalEdgesCount": 13, "impactedEdgesCount": 1}
        )
    ).get_enterprise_firewall_metrics(INTERVAL, EDGE_COUNT)
    empty = await (
        await _reader(mock_vco_client, [], {})
    ).get_enterprise_firewall_metrics(INTERVAL, EDGE_COUNT)

    assert full.rows == [{"total_edges_count": 13, "impacted_edges_count": 1}]
    assert empty.rows == []
    assert full.columns == empty.columns
    assert full.to_polars().schema == empty.to_polars().schema
    meta = _meta(full)
    assert (meta.kind, meta.entity, meta.grain) == ("totals", "firewall_edge_count", [])
    assert (meta.interval_start, meta.interval_end) == (INTERVAL.start, INTERVAL.end)
    assert meta.filters is None
    assert meta.source.method == "get_enterprise_firewall_metrics"
    assert "sort" not in sent[0]
    assert all(
        (c.role, c.unit, c.agg) == ("measure", "count", "none") for c in meta.columns
    )
    assert all(c.display is not None for c in meta.columns)


@pytest.mark.parametrize("type_", [EDGE_COUNT, EDGE_SUMMARY])
async def test_edge_count_and_summary_refuse_a_view_by(
    mock_vco_client: MockVcoClientFactory, type_: EnterpriseFirewallType
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent, [])

    with pytest.raises(
        ValueError,
        match=(
            rf"^view_by is not sent for type {type_.value}: "
            r"the VCO method for it takes no view_by; leave it out$"
        ),
    ):
        _ = await reader.get_enterprise_firewall_metrics(INTERVAL, type_, "edge")

    assert sent == []


@pytest.mark.parametrize("limit", [5, 0])
async def test_edge_count_refuses_a_limit(
    mock_vco_client: MockVcoClientFactory, limit: int
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent, {})

    with pytest.raises(
        ValueError,
        match=(
            r"^limit is not sent for type edgeCount: "
            r"the VCO method for it takes no limit; leave it out$"
        ),
    ):
        _ = await reader.get_enterprise_firewall_metrics(
            INTERVAL, EDGE_COUNT, limit=limit
        )

    assert sent == []


SERIES_ROWS: list[JsonValue] = [
    {
        "name": "high",
        "series": [
            {
                "metric": metric,
                "startTime": 1767225600000,
                "tickInterval": 300000,
                "data": [5, None],
            }
            for metric in (
                "threatsCount",
                "criticalThreatsCount",
                "majorThreatsCount",
                "minorThreatsCount",
                "informationalThreatsCount",
            )
        ],
    }
]


async def test_idps_series_frame_declares_its_columns_full_or_empty(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    full = await (
        await _reader(mock_vco_client, [], SERIES_ROWS)
    ).get_edge_firewall_series(1, INTERVAL, 2)
    empty = await (await _reader(mock_vco_client, [], [])).get_edge_firewall_series(
        1, INTERVAL, 2
    )

    assert full.columns == empty.columns
    assert full.to_polars().schema == empty.to_polars().schema
    assert full.columns == [
        "ts",
        "name",
        "threats_count",
        "critical_threats_count",
        "major_threats_count",
        "minor_threats_count",
        "informational_threats_count",
    ]
    assert [(row["name"], row["threats_count"]) for row in full.rows] == [
        ("high", 5),
        ("high", None),
    ]
    meta = _meta(full)
    assert (meta.kind, meta.entity, meta.grain) == (
        "series",
        "firewall_idps",
        ["name", "ts"],
    )
    assert meta.bucket_s == 300
    assert meta.source.method == "get_edge_firewall_series"
    assert _meta(empty).kind == "series"
    assert all(c.display is not None for c in meta.columns)
