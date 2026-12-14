from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final

import polars as pl
from pydantic import MISSING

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
from pyvelo.frames._helpers import (
    get_field,
    items_to_frame,
    without_synthetic_other,
)
from pyvelo.frames._inventory import plain
from pyvelo.frames._series import denormalize_timeseries
from pyvelo.frames.columns import Col, declared_frame
from pyvelo.frames.enums import EnterpriseFirewallType, FirewallType
from pyvelo.frames.frame import Frame
from pyvelo.frames.id_columns import EDGE_LOGICAL_ID
from pyvelo.frames.meta import ColumnMeta

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence
    from datetime import datetime

    from pyvelo.client.filters.report import Reported
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.core import ApiInterval
    from pyvelo.core.base import IdentityLookup
    from pyvelo.core.filters import Filter, Sort
    from pyvelo.frames.meta import AppliedFilter, Source


async def get_edge_firewall_series(
    client: VcoClientProtocol,
    edge_id: int,
    interval: ApiInterval,
    max_samples: int,
    *,
    enterprise_id: int | None = None,
) -> Frame:
    request = GetEdgeFirewallIdpsSeries(
        edge_id=edge_id,
        interval=interval,
        enterprise_id=enterprise_id if enterprise_id is not None else MISSING,
        view_by=FirewallIdpsSeriesViewBy.THREAT_IMPACT_ALIAS,
        max_samples=max_samples,
        metrics=list(FirewallIdpsMetric),
    )
    result = await client.get_edge_firewall_idps_series(request)
    return denormalize_timeseries(result, "name")


async def get_enterprise_firewall_metrics(  # noqa: PLR0913 (one argument per VCO request field)
    client: VcoClientProtocol,
    interval: ApiInterval,
    type_: EnterpriseFirewallType,
    *,
    enterprise_id: int | None = None,
    limit: int | None = None,
    sort: Sort | None = None,
    edge_logical_ids: list[str] | None = None,
) -> Frame:
    eid = enterprise_id if enterprise_id is not None else MISSING

    match type_:
        case EnterpriseFirewallType.EDGE_COUNT:
            request = GetEnterpriseFirewallEdgeCountMetrics(
                interval=interval, enterprise_id=eid
            )
            result = await client.get_enterprise_firewall_edge_count_metrics(request)
            row: dict[str, Any] = {}
            for field in ("total_edges_count", "impacted_edges_count"):
                val = getattr(result, field, None)
                if val is not MISSING:
                    row[field] = val
            cols = ["total_edges_count", "impacted_edges_count"]
            return Frame(columns=cols, rows=[row] if row else [])

        case EnterpriseFirewallType.EDGE_SUMMARY:
            request = GetEnterpriseFirewallEdgeSummaryMetrics(
                interval=interval,
                enterprise_id=eid,
                metrics=list(EnterpriseFirewallEdgeSummaryMetric),
                limit=limit if limit is not None else MISSING,
                edge_logical_ids=edge_logical_ids or MISSING,
            )
            ranks = GetEnterpriseFirewallEdgeSummaryMetrics.filterable.ranks
            result = (
                await client.get_enterprise_firewall_edge_summary_metrics(
                    request, sort=ranked_sort(type_, sort, ranks)
                )
            ).result
            return items_to_frame(result, _EDGE_SUMMARY_FIELDS)

        case _:
            raise ValueError(f"No plain frame for enterprise firewall type: {type_}")


FILTERED_FIREWALL: Final = frozenset(
    {EnterpriseFirewallType.IDPS, EnterpriseFirewallType.URL_CATEGORY}
)
PLAIN_FIREWALL: Final = frozenset(
    {EnterpriseFirewallType.EDGE_COUNT, EnterpriseFirewallType.EDGE_SUMMARY}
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
    "sort": frozenset(EnterpriseFirewallType) - {EnterpriseFirewallType.EDGE_COUNT},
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
IDPS_COLUMNS: Final[tuple[Col, ...]] = (
    NAME,
    THREATS_COUNT,
    _count("critical_threats_count", "Critical threats seen in the group."),
    _count("major_threats_count", "Major threats seen in the group."),
    _count("minor_threats_count", "Minor threats seen in the group."),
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
_WITH_COLUMNS: Final[dict[str, Col]] = {
    EnterpriseFirewallIdpsWith.SIGNATURE_ID: SIGNATURE_ID,
    EnterpriseFirewallIdpsWith.SIGNATURE_CATEGORY: SIGNATURE_CATEGORY,
    EnterpriseFirewallIdpsWith.THREAT_IMPACT_ALIAS: THREAT_IMPACT_ALIAS,
    EnterpriseFirewallIdpsWith.EDGE_LOGICAL_ID: EDGE_LOGICAL_ID,
}
_GRAIN: Final = ("name", "edge_logical_id")

type RankedRequest = (
    GetEnterpriseFirewallIdpsMetrics
    | GetEnterpriseFirewallUrlCategoryMetrics
    | GetEnterpriseFirewallMaliciousIpMetrics
    | GetEnterpriseFirewallUrlReputationMetrics
    | GetEdgeFirewallIdpsMetrics
    | GetEdgeFirewallUrlCategoryMetrics
    | GetEdgeFirewallMaliciousIpMetrics
    | GetEdgeFirewallUrlReputationMetrics
)
type RankedItem = (
    FirewallIdpsMetricsItem
    | FirewallUrlCategoryMetricsItem
    | FirewallMaliciousIpMetricsItem
    | FirewallUrlReputationMetricsItem
)
type RankedResult = (
    Reported[list[FirewallIdpsMetricsItem]]
    | Reported[list[FirewallUrlCategoryMetricsItem]]
    | Reported[list[FirewallMaliciousIpMetricsItem]]
    | Reported[list[FirewallUrlReputationMetricsItem]]
)


@dataclass(frozen=True, slots=True)
class FirewallContext:
    """The read a ranked firewall frame answers; *sent_at* ends an open interval."""

    enterprise_id: int | None
    interval: ApiInterval
    sent_at: datetime
    source: Source
    filters: AppliedFilter | None


@dataclass(frozen=True, slots=True)
class RankedRead:
    """A ranked firewall request, and the columns and entity of its frame."""

    request: RankedRequest
    columns: tuple[Col, ...]
    entity: str

    async def read(  # noqa: PLR0911 (one return per VCO method)
        self,
        client: VcoClientProtocol,
        *,
        filters: Filter | None,
        ids: IdentityLookup | None,
        sort: Sort | None,
    ) -> RankedResult:
        """The VCO's top rows for the request, with where *filters* and *sort* went."""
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

    def frame(self, items: Sequence[RankedItem], ctx: FirewallContext) -> Frame:
        """A totals frame of *items*, one row per group, without the VCO's other row."""
        names = [c.name for c in self.columns]
        measures = [c.name for c in self.columns if c.meta.role == "measure"]
        rows = [
            {name: plain(get_field(item, name)) for name in names}
            for item in without_synthetic_other(items, measures)
        ]
        return declared_frame(
            rows,
            self.columns,
            kind="totals",
            entity=self.entity,
            grain=[g for g in _GRAIN if g in names],
            enterprise_id=ctx.enterprise_id,
            interval_start=ctx.interval.start,
            interval_end=value_or(ctx.interval.end, None) or ctx.sent_at,
            source=ctx.source,
            filters=ctx.filters,
        )


def _with(columns: tuple[Col, ...], with_: list[str] | None) -> tuple[Col, ...]:
    added = {c.name: c for c in (_WITH_COLUMNS[w] for w in with_ or [])}
    names = {c.name for c in columns}
    return (*columns, *(c for name, c in added.items() if name not in names))


def enterprise_ranked(  # noqa: PLR0913 (one argument per VCO request field)
    type_: EnterpriseFirewallType,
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
        case EnterpriseFirewallType.EDGE_COUNT | EnterpriseFirewallType.EDGE_SUMMARY:
            raise ValueError(f"No ranked frame for enterprise firewall type: {type_}")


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


_EDGE_SUMMARY_FIELDS = [
    "name",
    "edge_logical_id",
    "edge_id",
    "idps_actions",
    "url_cat_actions",
    "url_rep_actions",
    "mal_ip_actions",
    "total_actions",
]
