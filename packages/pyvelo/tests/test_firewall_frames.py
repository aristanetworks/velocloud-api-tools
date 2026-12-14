from datetime import UTC, datetime
from typing import Any

import pytest
from pyvelo.client import FilterError
from pyvelo.core import ApiInterval
from pyvelo.core.filters import F, S
from pyvelo.core.identity import EdgeIdentity
from pyvelo.frames import reader as reader_module
from pyvelo.frames.enums import EnterpriseFirewallType, FirewallType
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import FrameMeta
from pyvelo.frames.reader import FrameReader

from ._type_support import JsonObject, JsonValue, MockVcoClientFactory, recorder
from .test_firewall_filters import EDGE_LOGICAL, INTERVAL, Ids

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
                r"^sort for type idps is a rank, not the VCO metric name "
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
            r"^sort for type urlCategory is a rank, not the VCO metric name",
        ),
    ],
    ids=["idps-text", "edge-url-category-text"],
)
async def test_firewall_reads_refuse_a_text_sort(
    mock_vco_client: MockVcoClientFactory, call: Any, message: str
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
            sort=S.threats_count.desc(),  # pyright: ignore[reportArgumentType]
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
MALICIOUS_IP_RANKS = "threats_count, monitored_threats_count, blocked_threats_count"
URL_REPUTATION_RANKS = (
    "threats_count, urls_blocked_count, urls_monitored_count, urls_allowed_count, "
    "urls_high_risk_count, urls_medium_risk_count, urls_low_risk_count, "
    "urls_trustworthy_count, urls_suspicious_count"
)
RANKS_ONLY = [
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
        MALICIOUS_IP_RANKS,
    ),
    (
        "malicious-ip",
        lambda r, **kw: r.get_enterprise_firewall_metrics(INTERVAL, MALICIOUS_IP, **kw),
        MALICIOUS_IP,
        "firewall_malicious_ip",
        MALICIOUS_IP_RANKS,
    ),
    (
        "edge-url-reputation",
        lambda r, **kw: r.get_edge_firewall_metrics(
            1, INTERVAL, FirewallType.URL_REPUTATION, "domainName", **kw
        ),
        FirewallType.URL_REPUTATION,
        "firewall_url_reputation",
        URL_REPUTATION_RANKS,
    ),
    (
        "url-reputation",
        lambda r, **kw: r.get_enterprise_firewall_metrics(
            INTERVAL, URL_REPUTATION, **kw
        ),
        URL_REPUTATION,
        "firewall_url_reputation",
        URL_REPUTATION_RANKS,
    ),
]
RANKS_ONLY_FRAMES = [
    pytest.param(call, entity, id=id_) for id_, call, _, entity, _ in RANKS_ONLY
]
RANKS_ONLY_REFUSALS = [
    pytest.param(call, type_, ranks, id=id_)
    for id_, call, type_, _, ranks in RANKS_ONLY
]


@pytest.mark.parametrize(("call", "entity"), RANKS_ONLY_FRAMES)
async def test_ranks_only_firewall_frames_declare_columns_and_report_the_rank(
    mock_vco_client: MockVcoClientFactory, call: Any, entity: str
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


@pytest.mark.parametrize(("call", "type_", "ranks"), RANKS_ONLY_REFUSALS)
async def test_ranks_only_firewall_frames_refuse_a_text_sort_and_filters(
    mock_vco_client: MockVcoClientFactory,
    call: Any,
    type_: EnterpriseFirewallType | FirewallType,
    ranks: str,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent, FULL_ROWS)

    with pytest.raises(
        ValueError,
        match=(
            rf"^sort for type {type_.value} is a rank, not the VCO metric name "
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


async def test_edge_summary_ranks_by_its_total_and_edge_count_takes_no_sort(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    reader = await _reader(mock_vco_client, sent, [])

    _ = await reader.get_enterprise_firewall_metrics(
        INTERVAL, EDGE_SUMMARY, sort=[S.total_threats_count.desc()]
    )
    with pytest.raises(ValueError, match=r"ranks: total_threats_count$"):
        _ = await reader.get_enterprise_firewall_metrics(
            INTERVAL,
            EDGE_SUMMARY,
            sort="totalActions",  # pyright: ignore[reportArgumentType]
        )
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

    assert [s["sort"] for s in sent] == ["totalActions"]
