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
    FirewallUrlCategoryMetricsItem,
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
from pyvelo.core.filters import S
from pyvelo.frames._helpers import (
    camel_to_snake,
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
    from collections.abc import Mapping, Sequence
    from datetime import datetime

    from pyvelo.client.filters.report import Reported
    from pyvelo.client.filters.request import FilterableRequest
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.core import ApiInterval
    from pyvelo.core.base import IdentityLookup
    from pyvelo.core.filters import Filter, Sort
    from pyvelo.frames.meta import AppliedFilter, Source


async def get_edge_firewall_metrics(  # noqa: PLR0913 (existing: split it when it next changes)
    client: VcoClientProtocol,
    edge_id: int,
    interval: ApiInterval,
    type_: FirewallType,
    view_by: str,
    *,
    enterprise_id: int | None = None,
    limit: int | None = None,
    sort: str | None = None,
) -> Frame:
    limit_val = limit if limit is not None else MISSING
    eid = enterprise_id if enterprise_id is not None else MISSING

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
            result = (
                await client.get_edge_firewall_idps_metrics(
                    request, sort=_text_rank(GetEdgeFirewallIdpsMetrics, sort)
                )
            ).result
            return items_to_frame(result, _IDPS_FIELDS)

        case FirewallType.MALICIOUS_IP:
            request = GetEdgeFirewallMaliciousIpMetrics(
                edge_id=edge_id,
                interval=interval,
                enterprise_id=eid,
                view_by=FirewallMaliciousIpViewBy(view_by),
                metrics=list(FirewallMaliciousIpMetric),
                limit=limit_val,
            )
            result = (
                await client.get_edge_firewall_malicious_ip_metrics(
                    request, sort=_text_rank(GetEdgeFirewallMaliciousIpMetrics, sort)
                )
            ).result
            return items_to_frame(result, _MAL_IP_FIELDS)

        case FirewallType.URL_REPUTATION:
            request = GetEdgeFirewallUrlReputationMetrics(
                edge_id=edge_id,
                interval=interval,
                enterprise_id=eid,
                view_by=FirewallUrlReputationViewBy(view_by),
                limit=limit_val,
                metrics=list(FirewallUrlReputationMetric),
            )
            result = (
                await client.get_edge_firewall_url_reputation_metrics(
                    request, sort=_text_rank(GetEdgeFirewallUrlReputationMetrics, sort)
                )
            ).result
            return items_to_frame(result, _URL_REP_FIELDS)

        case _:
            raise ValueError(f"No plain frame for firewall type: {type_}")


def _text_rank(request_type: type[FilterableRequest], sort: str | None) -> Sort | None:
    """The rank whose VCO name is *sort*, for the plain frames that take it as text."""
    if sort is None:
        return None
    ranks = request_type.filterable.ranks
    for name, vco_name in ranks.items():
        if vco_name == sort:
            return [getattr(S, name).desc()]
    raise ValueError(
        f"sort {sort!r} is not a metric this read ranks by; "
        f"ranks: {', '.join(ranks.values())}"
    )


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


async def get_enterprise_firewall_metrics(  # noqa: PLR0913 (existing: split it when it next changes)
    client: VcoClientProtocol,
    interval: ApiInterval,
    type_: EnterpriseFirewallType,
    view_by: str | None = None,
    *,
    enterprise_id: int | None = None,
    limit: int | None = None,
    sort: str | None = None,
    edge_logical_ids: list[str] | None = None,
    with_: list[str] | None = None,
) -> Frame:
    limit_val = limit if limit is not None else MISSING
    eid = enterprise_id if enterprise_id is not None else MISSING
    logical_ids = edge_logical_ids or MISSING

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
                limit=limit_val,
                edge_logical_ids=logical_ids,
            )
            result = (
                await client.get_enterprise_firewall_edge_summary_metrics(
                    request,
                    sort=_text_rank(GetEnterpriseFirewallEdgeSummaryMetrics, sort),
                )
            ).result
            return items_to_frame(result, _EDGE_SUMMARY_FIELDS)

        case EnterpriseFirewallType.MALICIOUS_IP:
            request = GetEnterpriseFirewallMaliciousIpMetrics(
                interval=interval,
                enterprise_id=eid,
                view_by=(
                    EnterpriseFirewallMaliciousIpViewBy(view_by)
                    if view_by
                    else EnterpriseFirewallMaliciousIpViewBy.DEST_IP
                ),
                metrics=list(FirewallMaliciousIpMetric),
                limit=limit_val,
                with_=_metrics_with(with_),
                edge_logical_ids=logical_ids,
            )
            result = (
                await client.get_enterprise_firewall_malicious_ip_metrics(
                    request,
                    sort=_text_rank(GetEnterpriseFirewallMaliciousIpMetrics, sort),
                )
            ).result
            return items_to_frame(result, _with_columns(_MAL_IP_FIELDS, with_))

        case EnterpriseFirewallType.URL_REPUTATION:
            request = GetEnterpriseFirewallUrlReputationMetrics(
                interval=interval,
                enterprise_id=eid,
                view_by=(
                    EnterpriseFirewallUrlReputationViewBy(view_by)
                    if view_by
                    else EnterpriseFirewallUrlReputationViewBy.DOMAIN_NAME
                ),
                limit=limit_val,
                metrics=list(FirewallUrlReputationMetric),
                with_=_metrics_with(with_),
                edge_logical_ids=logical_ids,
            )
            result = (
                await client.get_enterprise_firewall_url_reputation_metrics(
                    request,
                    sort=_text_rank(GetEnterpriseFirewallUrlReputationMetrics, sort),
                )
            ).result
            return items_to_frame(result, _with_columns(_URL_REP_FIELDS, with_))

        case _:
            raise ValueError(f"No plain frame for enterprise firewall type: {type_}")


RANKED_FIREWALL: Final = frozenset(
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
    "filters": RANKED_FIREWALL,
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
        if argument == "edge_logical_ids" and type_ in RANKED_FIREWALL:
            reason = "filter by edge with F.edge_id instead"
        else:
            reason = f"the VCO method for it takes no {argument}; leave it out"
        raise ValueError(f"{argument} is not sent for type {type_.value}: {reason}")


def vco_sort(
    type_: EnterpriseFirewallType | FirewallType, sort: Sort | str | None
) -> str | None:
    """*sort* as the VCO metric name a type outside its read's ranked ones takes."""
    if isinstance(sort, str):
        return sort
    if not sort:
        return None
    ranked = (
        sorted(RANKED_FIREWALL)
        if isinstance(type_, EnterpriseFirewallType)
        else sorted(_EDGE_TAKES["filters"])
    )
    names = " and ".join(t.value for t in ranked)
    kind = "types rank" if len(ranked) > 1 else "type ranks"
    raise ValueError(
        f"sort for type {type_.value} is the VCO metric name as text; "
        f"only the {names} {kind} by S keys on this read"
    )


def ranked_sort(
    type_: EnterpriseFirewallType | FirewallType,
    sort: Sort | str | None,
    read: RankedRead,
) -> Sort | None:
    """*sort* as the rank of a ranked firewall read; the VCO metric name is refused."""
    if not isinstance(sort, str):
        return sort
    ranks = ", ".join(read.request.filterable.ranks)
    raise ValueError(
        f"sort for type {type_.value} is a rank, not the VCO metric name "
        f"{sort!r}: give [S.<rank>.desc()]; ranks: {ranks}"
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
URL_CATEGORY_COLUMNS: Final[tuple[Col, ...]] = (
    NAME,
    THREATS_COUNT,
    _count("urls_blocked_count", "URLs blocked in the group."),
    _count("urls_monitored_count", "URLs monitored in the group."),
    _count("urls_allowed_count", "URLs allowed in the group."),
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
    | GetEdgeFirewallUrlCategoryMetrics
)
type RankedItem = FirewallIdpsMetricsItem | FirewallUrlCategoryMetricsItem
type RankedResult = (
    Reported[list[FirewallIdpsMetricsItem]]
    | Reported[list[FirewallUrlCategoryMetricsItem]]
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

    async def read(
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
) -> RankedRead:
    """The enterprise IDPS or URL category read of *type_*."""
    eid = enterprise_id if enterprise_id is not None else MISSING
    limit_val = limit if limit is not None else MISSING
    if type_ is EnterpriseFirewallType.IDPS:
        idps_with = [EnterpriseFirewallIdpsWith(w) for w in with_ or []]
        if EnterpriseFirewallIdpsWith.EDGE_LOGICAL_ID in idps_with:
            raise ValueError(
                f"with_ {EnterpriseFirewallIdpsWith.EDGE_LOGICAL_ID.value!r} is not "
                f"sent for type {type_.value}: the VCO refuses it on this read"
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
    return RankedRead(
        request, _with(URL_CATEGORY_COLUMNS, with_), "firewall_url_category"
    )


def edge_url_category(
    edge_id: int,
    interval: ApiInterval,
    view_by: str,
    *,
    enterprise_id: int | None,
    limit: int | None,
) -> RankedRead:
    """The edge URL category read."""
    request = GetEdgeFirewallUrlCategoryMetrics(
        edge_id=edge_id,
        interval=interval,
        enterprise_id=enterprise_id if enterprise_id is not None else MISSING,
        view_by=FirewallUrlCategoryViewBy(view_by),
        limit=limit if limit is not None else MISSING,
        metrics=list(FirewallUrlCategoryMetric),
    )
    return RankedRead(request, URL_CATEGORY_COLUMNS, "firewall_url_category")


def _metrics_with(
    with_: list[str] | None,
) -> list[EnterpriseFirewallMetricsWith] | MISSING:
    return [EnterpriseFirewallMetricsWith(w) for w in with_] if with_ else MISSING


def _with_columns(fields: list[str], with_: list[str] | None) -> list[str]:
    extra = [camel_to_snake(w) for w in with_ or []]
    return [*fields, *(c for c in dict.fromkeys(extra) if c not in fields)]


_IDPS_FIELDS = [
    "name",
    "threats_count",
    "critical_threats_count",
    "major_threats_count",
    "minor_threats_count",
    "signature_id",
    "signature_category",
    "threat_impact",
]

_MAL_IP_FIELDS = [
    "name",
    "threats_count",
    "monitored_threats_count",
    "blocked_threats_count",
]

_URL_REP_FIELDS = [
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
