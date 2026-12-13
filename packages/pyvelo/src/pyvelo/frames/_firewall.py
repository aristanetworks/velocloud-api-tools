from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pydantic import MISSING

from pyvelo.client.enums.metrics import (
    EnterpriseFirewallEdgeSummaryMetric,
    EnterpriseFirewallEdgeSummarySortMetric,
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
from pyvelo.frames._helpers import camel_to_snake, items_to_frame
from pyvelo.frames._series import denormalize_timeseries
from pyvelo.frames.enums import EnterpriseFirewallType, FirewallType
from pyvelo.frames.frame import Frame

if TYPE_CHECKING:
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.core import ApiInterval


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
                sort=FirewallIdpsMetric(sort) if sort else MISSING,
                metrics=list(FirewallIdpsMetric),
            )
            result = await client.get_edge_firewall_idps_metrics(request)
            return items_to_frame(result, _IDPS_FIELDS)

        case FirewallType.MALICIOUS_IP:
            request = GetEdgeFirewallMaliciousIpMetrics(
                edge_id=edge_id,
                interval=interval,
                enterprise_id=eid,
                view_by=FirewallMaliciousIpViewBy(view_by),
                metrics=list(FirewallMaliciousIpMetric),
                limit=limit_val,
                sort=FirewallMaliciousIpMetric(sort) if sort else MISSING,
            )
            result = await client.get_edge_firewall_malicious_ip_metrics(request)
            return items_to_frame(result, _MAL_IP_FIELDS)

        case FirewallType.URL_CATEGORY:
            _refuse_raw(type_.value, filters=None, sort=sort)
            request = GetEdgeFirewallUrlCategoryMetrics(
                edge_id=edge_id,
                interval=interval,
                enterprise_id=eid,
                view_by=FirewallUrlCategoryViewBy(view_by),
                limit=limit_val,
                metrics=list(FirewallUrlCategoryMetric),
            )
            result = (
                await client.get_edge_firewall_url_category_metrics(request)
            ).result
            return items_to_frame(result, _URL_CAT_FIELDS)

        case FirewallType.URL_REPUTATION:
            request = GetEdgeFirewallUrlReputationMetrics(
                edge_id=edge_id,
                interval=interval,
                enterprise_id=eid,
                view_by=FirewallUrlReputationViewBy(view_by),
                limit=limit_val,
                sort=FirewallUrlReputationMetric(sort) if sort else MISSING,
                metrics=list(FirewallUrlReputationMetric),
            )
            result = await client.get_edge_firewall_url_reputation_metrics(request)
            return items_to_frame(result, _URL_REP_FIELDS)

    raise ValueError(f"Unknown firewall type: {type_}")  # pyright: ignore[reportUnreachable]  # a caller may pass a value outside the enum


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
    filters: list[dict[str, Any]] | None = None,
    with_: list[str] | None = None,
) -> Frame:
    _refuse_unsent(
        type_, edge_logical_ids=edge_logical_ids, filters=filters, with_=with_
    )
    limit_val = limit if limit is not None else MISSING
    eid = enterprise_id if enterprise_id is not None else MISSING
    logical_ids = edge_logical_ids or MISSING

    match type_:
        case EnterpriseFirewallType.IDPS:
            _refuse_raw(type_.value, filters=filters, sort=sort)
            request = GetEnterpriseFirewallIdpsMetrics(
                interval=interval,
                enterprise_id=eid,
                view_by=(
                    EnterpriseFirewallIdpsViewBy(view_by)
                    if view_by
                    else EnterpriseFirewallIdpsViewBy.SIGNATURE_NAME
                ),
                limit=limit_val,
                metrics=list(EnterpriseFirewallIdpsMetric),
                with_=_idps_with(with_),
                edge_logical_ids=logical_ids,
            )
            result = (await client.get_enterprise_firewall_idps_metrics(request)).result
            return items_to_frame(result, _with_columns(_IDPS_FIELDS, with_))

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
                sort=EnterpriseFirewallEdgeSummarySortMetric(sort) if sort else MISSING,
                edge_logical_ids=logical_ids,
            )
            result = await client.get_enterprise_firewall_edge_summary_metrics(request)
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
                sort=FirewallMaliciousIpMetric(sort) if sort else MISSING,
                with_=_metrics_with(with_),
                edge_logical_ids=logical_ids,
            )
            result = await client.get_enterprise_firewall_malicious_ip_metrics(request)
            return items_to_frame(result, _with_columns(_MAL_IP_FIELDS, with_))

        case EnterpriseFirewallType.URL_CATEGORY:
            _refuse_raw(type_.value, filters=filters, sort=sort)
            request = GetEnterpriseFirewallUrlCategoryMetrics(
                interval=interval,
                enterprise_id=eid,
                view_by=(
                    EnterpriseFirewallUrlCategoryViewBy(view_by)
                    if view_by
                    else EnterpriseFirewallUrlCategoryViewBy.URL_CATEGORY
                ),
                limit=limit_val,
                metrics=list(FirewallUrlCategoryMetric),
                with_=_metrics_with(with_),
                edge_logical_ids=logical_ids,
            )
            result = (
                await client.get_enterprise_firewall_url_category_metrics(request)
            ).result
            return items_to_frame(result, _with_columns(_URL_CAT_FIELDS, with_))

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
                sort=FirewallUrlReputationMetric(sort) if sort else MISSING,
                metrics=list(FirewallUrlReputationMetric),
                with_=_metrics_with(with_),
                edge_logical_ids=logical_ids,
            )
            result = await client.get_enterprise_firewall_url_reputation_metrics(
                request
            )
            return items_to_frame(result, _with_columns(_URL_REP_FIELDS, with_))

    raise ValueError(f"Unknown enterprise firewall type: {type_}")  # pyright: ignore[reportUnreachable]  # a caller may pass a value outside the enum


_TAKES: dict[str, frozenset[EnterpriseFirewallType]] = {
    "edge_logical_ids": frozenset(
        {
            EnterpriseFirewallType.IDPS,
            EnterpriseFirewallType.EDGE_SUMMARY,
            EnterpriseFirewallType.MALICIOUS_IP,
            EnterpriseFirewallType.URL_CATEGORY,
            EnterpriseFirewallType.URL_REPUTATION,
        }
    ),
    "filters": frozenset(
        {EnterpriseFirewallType.IDPS, EnterpriseFirewallType.URL_CATEGORY}
    ),
    "with_": frozenset(
        {
            EnterpriseFirewallType.IDPS,
            EnterpriseFirewallType.MALICIOUS_IP,
            EnterpriseFirewallType.URL_CATEGORY,
            EnterpriseFirewallType.URL_REPUTATION,
        }
    ),
}


def _refuse_unsent(type_: EnterpriseFirewallType, **given: object) -> None:
    for argument, value in given.items():
        if value and type_ not in _TAKES[argument]:
            raise ValueError(
                f"{argument} is not sent for type {type_.value}: "
                f"the VCO method for it takes no {argument}; leave it out"
            )


def _refuse_raw(type_value: str, *, filters: object, sort: object) -> None:
    if filters or sort:
        raise ValueError(
            f"filters and sort are not sent for type {type_value} yet: the VCO "
            f"method takes only checked filter and sort expressions; leave them out"
        )


def _idps_with(with_: list[str] | None) -> list[EnterpriseFirewallIdpsWith] | Any:
    return [EnterpriseFirewallIdpsWith(w) for w in with_] if with_ else MISSING


def _metrics_with(with_: list[str] | None) -> list[EnterpriseFirewallMetricsWith] | Any:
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

_URL_CAT_FIELDS = [
    "name",
    "threats_count",
    "urls_blocked_count",
    "urls_monitored_count",
    "urls_allowed_count",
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
