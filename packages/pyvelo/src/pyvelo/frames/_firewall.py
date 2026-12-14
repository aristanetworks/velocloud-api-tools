from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Literal

import polars as pl
from pydantic import MISSING
from pydantic.alias_generators import to_camel

from pyvelo.client.enums.metrics import (
    EnterpriseFirewallEdgeSummaryMetric,
    EnterpriseFirewallIdpsMetric,
    EnterpriseFirewallIdpsViewBy,
    EnterpriseFirewallIdpsWith,
    EnterpriseFirewallMaliciousIpViewBy,
    EnterpriseFirewallMetricsWith,
    EnterpriseFirewallUrlCategoryViewBy,
    EnterpriseFirewallUrlReputationViewBy,
    FirewallIdpsMetric,
    FirewallIdpsSeriesViewBy,
    FirewallIdpsViewBy,
    FirewallMaliciousIpMetric,
    FirewallMaliciousIpViewBy,
    FirewallUrlCategoryMetric,
    FirewallUrlCategoryViewBy,
    FirewallUrlReputationMetric,
    FirewallUrlReputationViewBy,
)
from pyvelo.client.schemas.metrics import (
    FirewallEdgeSummaryMetricsItem,
    FirewallIdpsMetricsItem,
    FirewallMaliciousIpMetricsItem,
    FirewallUrlCategoryMetricsItem,
    FirewallUrlReputationMetricsItem,
    GetEdgeFirewallIdpsMetrics,
    GetEdgeFirewallIdpsSeries,
    GetEdgeFirewallMaliciousIpMetrics,
    GetEdgeFirewallUrlCategoryMetrics,
    GetEdgeFirewallUrlReputationMetrics,
    GetEnterpriseFirewallEdgeCountMetrics,
    GetEnterpriseFirewallEdgeSummaryMetrics,
    GetEnterpriseFirewallIdpsMetrics,
    GetEnterpriseFirewallMaliciousIpMetrics,
    GetEnterpriseFirewallUrlCategoryMetrics,
    GetEnterpriseFirewallUrlReputationMetrics,
)
from pyvelo.core import value_or
from pyvelo.frames._flow_columns import TS
from pyvelo.frames._helpers import (
    camel_to_snake,
    get_field,
    number_cell,
    without_synthetic_other,
)
from pyvelo.frames._inventory import plain
from pyvelo.frames._link_insights import INTERVAL_AS_REQUESTED
from pyvelo.frames._time import IRREGULAR, Grid, common_grid, utc_now
from pyvelo.frames.columns import Col, declared_frame
from pyvelo.frames.display_names import METRIC_NAMES, SEPARATOR
from pyvelo.frames.enums import EnterpriseFirewallType, FirewallType
from pyvelo.frames.id_columns import EDGE_ID, EDGE_LOGICAL_ID
from pyvelo.frames.meta import ColumnMeta, Display

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence
    from datetime import datetime

    from pyvelo.client.filters.report import Reported
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.core import ApiInterval
    from pyvelo.core.base import IdentityLookup
    from pyvelo.core.filters import Filter, Sort
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import AppliedFilter, Source


FILTERED_FIREWALL: Final = frozenset(
    {EnterpriseFirewallType.IDPS, EnterpriseFirewallType.URL_CATEGORY}
)

_TAKES: Final[dict[str, frozenset[EnterpriseFirewallType]]] = {
    "edge_logical_ids": frozenset(
        {
            EnterpriseFirewallType.EDGE_SUMMARY,
            EnterpriseFirewallType.MALICIOUS_IP,
            EnterpriseFirewallType.URL_REPUTATION,
        }
    ),
    "filters": FILTERED_FIREWALL,
    "limit": frozenset(EnterpriseFirewallType) - {EnterpriseFirewallType.EDGE_COUNT},
    "sort": frozenset(EnterpriseFirewallType) - {EnterpriseFirewallType.EDGE_COUNT},
    "view_by": frozenset(EnterpriseFirewallType)
    - {EnterpriseFirewallType.EDGE_COUNT, EnterpriseFirewallType.EDGE_SUMMARY},
    "with_": frozenset(
        {
            EnterpriseFirewallType.IDPS,
            EnterpriseFirewallType.MALICIOUS_IP,
            EnterpriseFirewallType.URL_CATEGORY,
            EnterpriseFirewallType.URL_REPUTATION,
        }
    ),
}
_EDGE_TAKES: Final[dict[str, frozenset[FirewallType]]] = {
    "filters": frozenset({FirewallType.URL_CATEGORY})
}


def refuse_unsent(
    type_: EnterpriseFirewallType | FirewallType, **given: object
) -> None:
    """Refuse each argument in *given* that a read of *type_* does not send."""
    takes: Mapping[str, frozenset[EnterpriseFirewallType | FirewallType]] = (
        _TAKES if isinstance(type_, EnterpriseFirewallType) else _EDGE_TAKES
    )
    for argument, value in given.items():
        if not value or type_ in takes[argument]:
            continue
        if argument == "edge_logical_ids" and type_ in FILTERED_FIREWALL:
            reason = "filter by edge with F.edge_id instead"
        else:
            reason = f"the VCO method for it takes no {argument}; leave it out"
        raise ValueError(f"{argument} is not sent for type {type_.value}: {reason}")


def ranked_sort(
    type_: EnterpriseFirewallType | FirewallType,
    sort: Sort | str | None,
    ranks: Iterable[str],
) -> Sort | None:
    """*sort* as one of *ranks*; the VCO metric name is refused."""
    if not isinstance(sort, str):
        return sort
    raise ValueError(
        f"sort for type {type_.value} is a rank, not the VCO metric name "
        f"{sort!r}: give [S.<rank>.desc()]; ranks: {', '.join(ranks)}"
    )


def _count(name: str, description: str) -> Col:
    meta = ColumnMeta(
        name=name, role="measure", unit="count", agg="none", description=description
    )
    return Col(meta, pl.Int64)


def _attribute(name: str, dtype: type[pl.DataType], description: str) -> Col:
    meta = ColumnMeta(name=name, role="attribute", agg="none", description=description)
    return Col(meta, dtype)


NAME: Final = Col(
    ColumnMeta(
        name="name",
        role="dimension",
        agg="none",
        description="The value of the view_by group the row counts.",
    ),
    pl.Utf8,
)
THREATS_COUNT: Final = _count("threats_count", "Threats seen in the group.")
SIGNATURE_ID: Final = _attribute("signature_id", pl.Int64, "The IDPS signature's ID.")
SIGNATURE_CATEGORY: Final = _attribute(
    "signature_category", pl.Utf8, "The IDPS signature's category."
)
THREAT_IMPACT_ALIAS: Final = _attribute(
    "threat_impact_alias", pl.Utf8, "The threat's impact level by name."
)
_IDPS_COUNTS: Final[tuple[Col, ...]] = (
    THREATS_COUNT,
    _count("critical_threats_count", "Critical threats seen in the group."),
    _count("major_threats_count", "Major threats seen in the group."),
    _count("minor_threats_count", "Minor threats seen in the group."),
)
IDPS_COLUMNS: Final[tuple[Col, ...]] = (
    NAME,
    *_IDPS_COUNTS,
    SIGNATURE_ID,
    SIGNATURE_CATEGORY,
    _attribute("threat_impact", pl.Utf8, "The threat's impact level."),
)
_URL_ACTION_COUNTS: Final[tuple[Col, ...]] = (
    _count("urls_blocked_count", "URLs blocked in the group."),
    _count("urls_monitored_count", "URLs monitored in the group."),
    _count("urls_allowed_count", "URLs allowed in the group."),
)
URL_CATEGORY_COLUMNS: Final[tuple[Col, ...]] = (
    NAME,
    THREATS_COUNT,
    *_URL_ACTION_COUNTS,
)
MALICIOUS_IP_COLUMNS: Final[tuple[Col, ...]] = (
    NAME,
    THREATS_COUNT,
    _count("monitored_threats_count", "Threats monitored in the group."),
    _count("blocked_threats_count", "Threats blocked in the group."),
)
URL_REPUTATION_COLUMNS: Final[tuple[Col, ...]] = (
    NAME,
    THREATS_COUNT,
    _count("urls_high_risk_count", "High-risk URLs in the group."),
    _count("urls_medium_risk_count", "Medium-risk URLs in the group."),
    _count("urls_low_risk_count", "Low-risk URLs in the group."),
    _count("urls_trustworthy_count", "Trustworthy URLs in the group."),
    _count("urls_suspicious_count", "Suspicious URLs in the group."),
    *_URL_ACTION_COUNTS,
)
IDPS_SERIES_COLUMNS: Final[tuple[Col, ...]] = (
    TS,
    NAME,
    *_IDPS_COUNTS,
    _count("informational_threats_count", "Informational threats seen in the group."),
)
EDGE_COUNT_COLUMNS: Final[tuple[Col, ...]] = (
    _count("total_edges_count", "Edges in the enterprise."),
    _count("impacted_edges_count", "Edges with a firewall action in the interval."),
)
_URL_ACTIONS: Final = (
    "threats_count",
    "urls_blocked_count",
    "urls_monitored_count",
    "urls_allowed_count",
)
_ACTIONS: Final[tuple[tuple[str, str, str, str, tuple[str, ...]], ...]] = (
    (
        "idps",
        "IDPS",
        "IDPS",
        "idps_actions",
        ("threats_count", "detected_threats_count", "prevented_threats_count"),
    ),
    (
        "url_category",
        "URL category",
        "URL category filtering",
        "url_cat_actions",
        _URL_ACTIONS,
    ),
    (
        "url_reputation",
        "URL reputation",
        "URL reputation filtering",
        "url_rep_actions",
        _URL_ACTIONS,
    ),
    (
        "malicious_ip",
        "Malicious IP",
        "malicious IP filtering",
        "mal_ip_actions",
        ("threats_count", "blocked_threats_count", "monitored_threats_count"),
    ),
    ("total", "Total", "every engine", "total_actions", ("threats_count",)),
)
_ACTION_KEYS: Final[dict[str, tuple[str, str]]] = {
    f"{prefix}_{metric}": (field, to_camel(metric))
    for prefix, _, _, field, metrics in _ACTIONS
    for metric in metrics
}


def _action_count(prefix: str, label: str, source: str, metric: str) -> Col:
    name = METRIC_NAMES[metric]
    meta = ColumnMeta(
        name=f"{prefix}_{metric}",
        role="measure",
        unit="count",
        agg="none",
        metric=metric,
        description=f"{name} on the edge, from {source}.",
        display=Display(name=f"{label}{SEPARATOR}{name}"),
    )
    return Col(meta, pl.Int64)


EDGE_SUMMARY_COLUMNS: Final[tuple[Col, ...]] = (
    Col(
        ColumnMeta(
            name="name", role="label", agg="none", description="The edge's name."
        ),
        pl.Utf8,
    ),
    EDGE_LOGICAL_ID,
    EDGE_ID,
    *(
        _action_count(prefix, label, source, metric)
        for prefix, label, source, _, metrics in _ACTIONS
        for metric in metrics
    ),
)
_WITH_COLUMNS: Final[dict[str, Col]] = {
    EnterpriseFirewallIdpsWith.SIGNATURE_ID: SIGNATURE_ID,
    EnterpriseFirewallIdpsWith.SIGNATURE_CATEGORY: SIGNATURE_CATEGORY,
    EnterpriseFirewallIdpsWith.THREAT_IMPACT_ALIAS: THREAT_IMPACT_ALIAS,
    EnterpriseFirewallIdpsWith.EDGE_LOGICAL_ID: EDGE_LOGICAL_ID,
}

type RankedRequest = (
    GetEnterpriseFirewallIdpsMetrics
    | GetEnterpriseFirewallUrlCategoryMetrics
    | GetEnterpriseFirewallMaliciousIpMetrics
    | GetEnterpriseFirewallUrlReputationMetrics
    | GetEdgeFirewallIdpsMetrics
    | GetEdgeFirewallUrlCategoryMetrics
    | GetEdgeFirewallMaliciousIpMetrics
    | GetEdgeFirewallUrlReputationMetrics
    | GetEnterpriseFirewallEdgeSummaryMetrics
)
type RankedItem = (
    FirewallEdgeSummaryMetricsItem
    | FirewallIdpsMetricsItem
    | FirewallUrlCategoryMetricsItem
    | FirewallMaliciousIpMetricsItem
    | FirewallUrlReputationMetricsItem
)
type RankedResult = (
    Reported[list[FirewallIdpsMetricsItem]]
    | Reported[list[FirewallUrlCategoryMetricsItem]]
    | Reported[list[FirewallMaliciousIpMetricsItem]]
    | Reported[list[FirewallUrlReputationMetricsItem]]
    | Reported[list[FirewallEdgeSummaryMetricsItem]]
)
type RankedEnterpriseType = Literal[
    EnterpriseFirewallType.IDPS,
    EnterpriseFirewallType.URL_CATEGORY,
    EnterpriseFirewallType.MALICIOUS_IP,
    EnterpriseFirewallType.URL_REPUTATION,
    EnterpriseFirewallType.EDGE_SUMMARY,
]


@dataclass(frozen=True, slots=True)
class FirewallContext:
    """The read a firewall frame answers; *sent_at* ends an open interval."""

    enterprise_id: int | None
    interval: ApiInterval
    sent_at: datetime
    source: Source
    filters: AppliedFilter | None

    def totals(self) -> dict[str, Any]:
        """The ``FrameMeta`` fields of a totals frame of the read."""
        return {
            "kind": "totals",
            "enterprise_id": self.enterprise_id,
            "interval_start": self.interval.start,
            "interval_end": value_or(self.interval.end, None) or self.sent_at,
            "source": self.source,
            "filters": self.filters,
        }


@dataclass(frozen=True, slots=True)
class RankedRead:
    """A ranked firewall request, and the columns and entity of its frame."""

    request: RankedRequest
    columns: tuple[Col, ...]
    entity: str
    grain: tuple[str, ...] = ("name", "edge_logical_id")

    async def read(  # noqa: C901, PLR0911 (one branch and return per VCO method)
        self,
        client: VcoClientProtocol,
        *,
        filters: Filter | None,
        ids: IdentityLookup | None,
        sort: Sort | None,
    ) -> RankedResult:
        """The VCO's top rows for the request, with where *filters* and *sort* went."""
        if filters is not None and not self.request.filterable.fields:
            raise ValueError(
                f"filters are not sent with {type(self.request).__name__}: it "
                "declares no filter fields, so the VCO would never apply them"
            )
        match self.request:
            case GetEnterpriseFirewallIdpsMetrics():
                return await client.get_enterprise_firewall_idps_metrics(
                    self.request, filters=filters, ids=ids, sort=sort
                )
            case GetEnterpriseFirewallUrlCategoryMetrics():
                return await client.get_enterprise_firewall_url_category_metrics(
                    self.request, filters=filters, ids=ids, sort=sort
                )
            case GetEdgeFirewallUrlCategoryMetrics():
                return await client.get_edge_firewall_url_category_metrics(
                    self.request, filters=filters, ids=ids, sort=sort
                )
            case GetEnterpriseFirewallMaliciousIpMetrics():
                return await client.get_enterprise_firewall_malicious_ip_metrics(
                    self.request, ids=ids, sort=sort
                )
            case GetEnterpriseFirewallUrlReputationMetrics():
                return await client.get_enterprise_firewall_url_reputation_metrics(
                    self.request, ids=ids, sort=sort
                )
            case GetEdgeFirewallIdpsMetrics():
                return await client.get_edge_firewall_idps_metrics(
                    self.request, ids=ids, sort=sort
                )
            case GetEdgeFirewallMaliciousIpMetrics():
                return await client.get_edge_firewall_malicious_ip_metrics(
                    self.request, ids=ids, sort=sort
                )
            case GetEdgeFirewallUrlReputationMetrics():
                return await client.get_edge_firewall_url_reputation_metrics(
                    self.request, ids=ids, sort=sort
                )
            case GetEnterpriseFirewallEdgeSummaryMetrics():
                return await client.get_enterprise_firewall_edge_summary_metrics(
                    self.request, ids=ids, sort=sort
                )

    def frame(self, items: Sequence[RankedItem], ctx: FirewallContext) -> Frame:
        """A totals frame of *items*, one row per group, without the VCO's other row."""
        names = [c.name for c in self.columns]
        measures = [c.name for c in self.columns if c.meta.role == "measure"]
        rows = [{name: _cell(item, name) for name in names} for item in items]
        return declared_frame(
            without_synthetic_other(rows, measures),
            self.columns,
            entity=self.entity,
            grain=[g for g in self.grain if g in names],
            **ctx.totals(),
        )


def _cell(item: RankedItem, name: str) -> object:
    """*name*'s cell of *item*; an edge summary count is read from its action object."""
    keys = _ACTION_KEYS.get(name)
    if keys is None:
        return plain(get_field(item, name))
    actions = get_field(item, keys[0])
    return actions.get(keys[1]) if isinstance(actions, dict) else None


def _with(columns: tuple[Col, ...], with_: list[str] | None) -> tuple[Col, ...]:
    added = {c.name: c for c in (_WITH_COLUMNS[w] for w in with_ or [])}
    names = {c.name for c in columns}
    return (*columns, *(c for name, c in added.items() if name not in names))


def enterprise_ranked(  # noqa: PLR0913 (one argument per VCO request field)
    type_: RankedEnterpriseType,
    interval: ApiInterval,
    view_by: str | None,
    *,
    enterprise_id: int | None,
    limit: int | None,
    with_: list[str] | None,
    edge_logical_ids: list[str] | None,
) -> RankedRead:
    """The enterprise read of *type_*, one with a frame of top rows by rank."""
    eid = enterprise_id if enterprise_id is not None else MISSING
    limit_val = limit if limit is not None else MISSING
    match type_:
        case EnterpriseFirewallType.IDPS:
            idps_with = [EnterpriseFirewallIdpsWith(w) for w in with_ or []]
            if EnterpriseFirewallIdpsWith.EDGE_LOGICAL_ID in idps_with:
                raise ValueError(
                    f"with_ {EnterpriseFirewallIdpsWith.EDGE_LOGICAL_ID.value!r} is "
                    f"not sent for type {type_.value}: the VCO refuses it on this read"
                )
            request = GetEnterpriseFirewallIdpsMetrics(
                interval=interval,
                enterprise_id=eid,
                view_by=EnterpriseFirewallIdpsViewBy(
                    view_by or EnterpriseFirewallIdpsViewBy.SIGNATURE_NAME
                ),
                limit=limit_val,
                metrics=list(EnterpriseFirewallIdpsMetric),
                with_=idps_with or MISSING,
            )
            return RankedRead(request, _with(IDPS_COLUMNS, with_), "firewall_idps")
        case EnterpriseFirewallType.URL_CATEGORY:
            request = GetEnterpriseFirewallUrlCategoryMetrics(
                interval=interval,
                enterprise_id=eid,
                view_by=EnterpriseFirewallUrlCategoryViewBy(
                    view_by or EnterpriseFirewallUrlCategoryViewBy.URL_CATEGORY
                ),
                limit=limit_val,
                metrics=list(FirewallUrlCategoryMetric),
                with_=_metrics_with(with_),
            )
            columns = _with(URL_CATEGORY_COLUMNS, with_)
            return RankedRead(request, columns, "firewall_url_category")
        case EnterpriseFirewallType.MALICIOUS_IP:
            request = GetEnterpriseFirewallMaliciousIpMetrics(
                interval=interval,
                enterprise_id=eid,
                view_by=EnterpriseFirewallMaliciousIpViewBy(
                    view_by or EnterpriseFirewallMaliciousIpViewBy.DEST_IP
                ),
                metrics=list(FirewallMaliciousIpMetric),
                limit=limit_val,
                with_=_metrics_with(with_),
                edge_logical_ids=edge_logical_ids or MISSING,
            )
            columns = _with(MALICIOUS_IP_COLUMNS, with_)
            return RankedRead(request, columns, "firewall_malicious_ip")
        case EnterpriseFirewallType.URL_REPUTATION:
            request = GetEnterpriseFirewallUrlReputationMetrics(
                interval=interval,
                enterprise_id=eid,
                view_by=EnterpriseFirewallUrlReputationViewBy(
                    view_by or EnterpriseFirewallUrlReputationViewBy.DOMAIN_NAME
                ),
                limit=limit_val,
                metrics=list(FirewallUrlReputationMetric),
                with_=_metrics_with(with_),
                edge_logical_ids=edge_logical_ids or MISSING,
            )
            columns = _with(URL_REPUTATION_COLUMNS, with_)
            return RankedRead(request, columns, "firewall_url_reputation")
        case EnterpriseFirewallType.EDGE_SUMMARY:
            request = GetEnterpriseFirewallEdgeSummaryMetrics(
                interval=interval,
                enterprise_id=eid,
                metrics=list(EnterpriseFirewallEdgeSummaryMetric),
                limit=limit_val,
                edge_logical_ids=edge_logical_ids or MISSING,
            )
            return RankedRead(
                request, EDGE_SUMMARY_COLUMNS, "firewall_edge", ("edge_logical_id",)
            )


def edge_ranked(  # noqa: PLR0913 (one argument per VCO request field)
    type_: FirewallType,
    edge_id: int,
    interval: ApiInterval,
    view_by: str,
    *,
    enterprise_id: int | None,
    limit: int | None,
) -> RankedRead:
    """The edge read of *type_*."""
    eid = enterprise_id if enterprise_id is not None else MISSING
    limit_val = limit if limit is not None else MISSING
    match type_:
        case FirewallType.IDPS:
            request = GetEdgeFirewallIdpsMetrics(
                edge_id=edge_id,
                interval=interval,
                enterprise_id=eid,
                view_by=FirewallIdpsViewBy(view_by),
                limit=limit_val,
                metrics=list(FirewallIdpsMetric),
            )
            return RankedRead(request, IDPS_COLUMNS, "firewall_idps")
        case FirewallType.URL_CATEGORY:
            request = GetEdgeFirewallUrlCategoryMetrics(
                edge_id=edge_id,
                interval=interval,
                enterprise_id=eid,
                view_by=FirewallUrlCategoryViewBy(view_by),
                limit=limit_val,
                metrics=list(FirewallUrlCategoryMetric),
            )
            return RankedRead(request, URL_CATEGORY_COLUMNS, "firewall_url_category")
        case FirewallType.MALICIOUS_IP:
            request = GetEdgeFirewallMaliciousIpMetrics(
                edge_id=edge_id,
                interval=interval,
                enterprise_id=eid,
                view_by=FirewallMaliciousIpViewBy(view_by),
                limit=limit_val,
                metrics=list(FirewallMaliciousIpMetric),
            )
            return RankedRead(request, MALICIOUS_IP_COLUMNS, "firewall_malicious_ip")
        case FirewallType.URL_REPUTATION:
            request = GetEdgeFirewallUrlReputationMetrics(
                edge_id=edge_id,
                interval=interval,
                enterprise_id=eid,
                view_by=FirewallUrlReputationViewBy(view_by),
                limit=limit_val,
                metrics=list(FirewallUrlReputationMetric),
            )
            return RankedRead(
                request, URL_REPUTATION_COLUMNS, "firewall_url_reputation"
            )


def _metrics_with(
    with_: list[str] | None,
) -> list[EnterpriseFirewallMetricsWith] | MISSING:
    return [EnterpriseFirewallMetricsWith(w) for w in with_] if with_ else MISSING


async def edge_count_frame(
    client: VcoClientProtocol,
    interval: ApiInterval,
    *,
    enterprise_id: int | None,
    source: Source,
) -> Frame:
    """The enterprise's total and impacted edge counts as one row; none when unset."""
    request = GetEnterpriseFirewallEdgeCountMetrics(
        interval=interval,
        enterprise_id=enterprise_id if enterprise_id is not None else MISSING,
    )
    sent_at = utc_now()
    result = await client.get_enterprise_firewall_edge_count_metrics(request)
    row = {c.name: plain(getattr(result, c.name, None)) for c in EDGE_COUNT_COLUMNS}
    ctx = FirewallContext(
        enterprise_id=enterprise_id,
        interval=interval,
        sent_at=sent_at,
        source=source,
        filters=None,
    )
    return declared_frame(
        [row] if any(v is not None for v in row.values()) else [],
        EDGE_COUNT_COLUMNS,
        entity="firewall_edge_count",
        grain=[],
        **ctx.totals(),
    )


async def edge_idps_series_frame(  # noqa: PLR0913 (one argument per VCO request field)
    client: VcoClientProtocol,
    edge_id: int,
    interval: ApiInterval,
    max_samples: int,
    *,
    enterprise_id: int | None,
    source: Source,
) -> Frame:
    """An edge's IDPS counts per threat impact and sample, samples aligned by time."""
    request = GetEdgeFirewallIdpsSeries(
        edge_id=edge_id,
        interval=interval,
        enterprise_id=enterprise_id if enterprise_id is not None else MISSING,
        view_by=FirewallIdpsSeriesViewBy.THREAT_IMPACT_ALIAS,
        max_samples=max_samples,
        metrics=list(FirewallIdpsMetric),
    )
    sent_at = utc_now()
    items = await client.get_edge_firewall_idps_series(request)
    grids: list[Grid] = []
    rows: list[dict[str, object]] = []
    for item in items:
        samples: dict[datetime, dict[str, object]] = {}
        for series in value_or(item.series, None) or []:
            grid = Grid(series.start_time, series.tick_interval, len(series.data))
            grids.append(grid)
            metric = camel_to_snake(str(series.metric))
            for ts, value in zip(grid.timestamps(), series.data, strict=True):
                samples.setdefault(ts, {})[metric] = number_cell(value)
        name = plain(item.name)
        rows.extend(
            {"ts": ts, "name": name, **cells} for ts, cells in sorted(samples.items())
        )
    return declared_frame(
        rows,
        IDPS_SERIES_COLUMNS,
        kind="series",
        entity="firewall_idps",
        grain=["name", "ts"],
        enterprise_id=enterprise_id,
        source=source,
        **_series_span(grids, interval, sent_at),
    )


def _series_span(
    grids: Sequence[Grid], interval: ApiInterval, sent_at: datetime
) -> dict[str, Any]:
    if not grids:
        return {
            "interval_start": interval.start,
            "interval_end": value_or(interval.end, None) or sent_at,
            "warnings": [INTERVAL_AS_REQUESTED, IRREGULAR],
        }
    common = common_grid(grids)
    bucket = None if common is None else common.bucket_s(None)
    return {
        "interval_start": min(g.start for g in grids),
        "interval_end": max(g.end for g in grids),
        "bucket_s": bucket,
        "warnings": [] if bucket is not None else [IRREGULAR],
    }
