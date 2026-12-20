from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal, NamedTuple, TypedDict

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
from pyvelo.client.groups.metrics import MetricsGroup
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.metrics import (
    FirewallEdgeSummaryMetricsItem,
    FirewallFilter,
    FirewallIdpsActions,
    FirewallIdpsMetricsItem,
    FirewallMaliciousIpActions,
    FirewallMaliciousIpMetricsItem,
    FirewallTotalActions,
    FirewallUrlActions,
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
from pyvelo.core import VcoModel, utc_now, value_or
from pyvelo.core.base import missing_if_none
from pyvelo.frames._calls import VcoCall
from pyvelo.frames._helpers import (
    camel_to_snake,
    field,
    get_field,
    number_cell,
    without_synthetic_other,
)
from pyvelo.frames._inventory import plain
from pyvelo.frames._time import Grid, series_span
from pyvelo.frames.columns import TS, Col, Output, declared_frame
from pyvelo.frames.display_names import METRIC_NAMES, SEPARATOR
from pyvelo.frames.enums import EnterpriseFirewallType, FirewallType
from pyvelo.frames.id_columns import EDGE_ID, EDGE_LOGICAL_ID
from pyvelo.frames.meta import ColumnMeta, Display

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping, Sequence
    from datetime import datetime

    from pyvelo.client.filters.report import Reported
    from pyvelo.core import ApiInterval
    from pyvelo.core.base import IdentityLookup
    from pyvelo.core.filters import Filter, Sort
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import AppliedFilter, Source


FILTERED_FIREWALL: Final = frozenset(
    {EnterpriseFirewallType.IDPS, EnterpriseFirewallType.URL_CATEGORY}
)

type EnterpriseFirewallArgument = Literal[
    "edge_logical_ids", "filters", "limit", "sort", "view_by", "with_"
]
type EdgeFirewallArgument = Literal["filters"]

ENTERPRISE_TAKES: Final[
    Mapping[EnterpriseFirewallArgument, frozenset[EnterpriseFirewallType]]
] = {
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
EDGE_TAKES: Final[Mapping[EdgeFirewallArgument, frozenset[FirewallType]]] = {
    "filters": frozenset({FirewallType.URL_CATEGORY})
}


def refuse_unsent(
    type_: EnterpriseFirewallType | FirewallType, **given: object
) -> None:
    """Refuse each argument set (not None or []) that *type_* does not send."""
    takes = (
        ENTERPRISE_TAKES if isinstance(type_, EnterpriseFirewallType) else EDGE_TAKES
    )
    sent = {argument for argument, types in takes.items() if type_ in types}
    for argument, value in given.items():
        if value is None or value == [] or argument in sent:
            continue
        if argument == "edge_logical_ids" and type_ in FILTERED_FIREWALL:
            reason = "filter by edge with F.edge_id instead"
        else:
            reason = f"the VCO method for it takes no {argument}; leave it out"
        raise ValueError(f"{argument} is not sent for type {type_.value}: {reason}")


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


class _Engine(NamedTuple):
    prefix: str
    label: str
    source: str
    field: str
    actions: type[VcoModel]


_ENGINES: Final = (
    _Engine("idps", "IDPS", "IDPS", "idps_actions", FirewallIdpsActions),
    _Engine(
        "url_category",
        "URL category",
        "URL category filtering",
        "url_cat_actions",
        FirewallUrlActions,
    ),
    _Engine(
        "url_reputation",
        "URL reputation",
        "URL reputation filtering",
        "url_rep_actions",
        FirewallUrlActions,
    ),
    _Engine(
        "malicious_ip",
        "Malicious IP",
        "malicious IP filtering",
        "mal_ip_actions",
        FirewallMaliciousIpActions,
    ),
    _Engine("total", "Total", "every engine", "total_actions", FirewallTotalActions),
)
_ACTION_KEYS: Final[dict[str, tuple[str, str]]] = {
    f"{engine.prefix}_{metric}": (engine.field, metric)
    for engine in _ENGINES
    for metric in engine.actions.model_fields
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
            name="name",
            role="label",
            agg="none",
            refers_to="edge",
            description="The edge's name.",
        ),
        pl.Utf8,
    ),
    EDGE_LOGICAL_ID,
    EDGE_ID,
    *(
        _action_count(engine.prefix, engine.label, engine.source, metric)
        for engine in _ENGINES
        for metric in engine.actions.model_fields
    ),
)
WITH_COLUMNS: Final[Mapping[str, Col]] = {
    EnterpriseFirewallIdpsWith.SIGNATURE_ID: SIGNATURE_ID,
    EnterpriseFirewallIdpsWith.SIGNATURE_CATEGORY: SIGNATURE_CATEGORY,
    EnterpriseFirewallIdpsWith.THREAT_IMPACT_ALIAS: THREAT_IMPACT_ALIAS,
    EnterpriseFirewallIdpsWith.EDGE_LOGICAL_ID: EDGE_LOGICAL_ID,
}

FIREWALL_OUTPUTS: Final[Mapping[EnterpriseFirewallType, Output]] = {
    EnterpriseFirewallType.IDPS: Output("firewall_idps", IDPS_COLUMNS),
    EnterpriseFirewallType.URL_CATEGORY: Output(
        "firewall_url_category", URL_CATEGORY_COLUMNS
    ),
    EnterpriseFirewallType.MALICIOUS_IP: Output(
        "firewall_malicious_ip", MALICIOUS_IP_COLUMNS
    ),
    EnterpriseFirewallType.URL_REPUTATION: Output(
        "firewall_url_reputation", URL_REPUTATION_COLUMNS
    ),
    EnterpriseFirewallType.EDGE_SUMMARY: Output("edge", EDGE_SUMMARY_COLUMNS),
    EnterpriseFirewallType.EDGE_COUNT: Output("enterprise", EDGE_COUNT_COLUMNS),
}
IDPS_SERIES: Final = Output("firewall_idps", IDPS_SERIES_COLUMNS)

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


type FirewallCall = VcoCall[
    list[FirewallFilter],
    Callable[
        [VcoClientProtocol], Callable[..., Callable[..., Awaitable[RankedResult]]]
    ],
]


ENTERPRISE_FIREWALL_CALLS: Final[Mapping[EnterpriseFirewallType, FirewallCall]] = {
    EnterpriseFirewallType.IDPS: VcoCall(
        MetricsGroup.get_enterprise_firewall_idps_metrics.method,
        GetEnterpriseFirewallIdpsMetrics.filterable,
        lambda c: (
            lambda **choices: (
                c.metrics.get_enterprise_firewall_idps_metrics.where(**choices).send
            )
        ),
    ),
    EnterpriseFirewallType.URL_CATEGORY: VcoCall(
        MetricsGroup.get_enterprise_firewall_url_category_metrics.method,
        GetEnterpriseFirewallUrlCategoryMetrics.filterable,
        lambda c: (
            lambda **choices: (
                c.metrics.get_enterprise_firewall_url_category_metrics.where(
                    **choices
                ).send
            )
        ),
    ),
    EnterpriseFirewallType.MALICIOUS_IP: VcoCall(
        MetricsGroup.get_enterprise_firewall_malicious_ip_metrics.method,
        GetEnterpriseFirewallMaliciousIpMetrics.filterable,
        lambda c: (
            lambda **choices: (
                c.metrics.get_enterprise_firewall_malicious_ip_metrics.where(
                    **choices
                ).send
            )
        ),
    ),
    EnterpriseFirewallType.URL_REPUTATION: VcoCall(
        MetricsGroup.get_enterprise_firewall_url_reputation_metrics.method,
        GetEnterpriseFirewallUrlReputationMetrics.filterable,
        lambda c: (
            lambda **choices: (
                c.metrics.get_enterprise_firewall_url_reputation_metrics.where(
                    **choices
                ).send
            )
        ),
    ),
    EnterpriseFirewallType.EDGE_SUMMARY: VcoCall(
        MetricsGroup.get_enterprise_firewall_edge_summary_metrics.method,
        GetEnterpriseFirewallEdgeSummaryMetrics.filterable,
        lambda c: (
            lambda **choices: (
                c.metrics.get_enterprise_firewall_edge_summary_metrics.where(
                    **choices
                ).send
            )
        ),
    ),
}
EDGE_FIREWALL_CALLS: Final[Mapping[FirewallType, FirewallCall]] = {
    FirewallType.IDPS: VcoCall(
        MetricsGroup.get_edge_firewall_idps_metrics.method,
        GetEdgeFirewallIdpsMetrics.filterable,
        lambda c: (
            lambda **choices: (
                c.metrics.get_edge_firewall_idps_metrics.where(**choices).send
            )
        ),
    ),
    FirewallType.URL_CATEGORY: VcoCall(
        MetricsGroup.get_edge_firewall_url_category_metrics.method,
        GetEdgeFirewallUrlCategoryMetrics.filterable,
        lambda c: (
            lambda **choices: (
                c.metrics.get_edge_firewall_url_category_metrics.where(**choices).send
            )
        ),
    ),
    FirewallType.MALICIOUS_IP: VcoCall(
        MetricsGroup.get_edge_firewall_malicious_ip_metrics.method,
        GetEdgeFirewallMaliciousIpMetrics.filterable,
        lambda c: (
            lambda **choices: (
                c.metrics.get_edge_firewall_malicious_ip_metrics.where(**choices).send
            )
        ),
    ),
    FirewallType.URL_REPUTATION: VcoCall(
        MetricsGroup.get_edge_firewall_url_reputation_metrics.method,
        GetEdgeFirewallUrlReputationMetrics.filterable,
        lambda c: (
            lambda **choices: (
                c.metrics.get_edge_firewall_url_reputation_metrics.where(**choices).send
            )
        ),
    ),
}


class Totals(TypedDict):
    """The ``FrameMeta`` fields of a firewall totals frame."""

    kind: Literal["totals"]
    enterprise_id: int | None
    interval_start: datetime
    interval_end: datetime
    source: Source
    filters: AppliedFilter | None


def _end(interval: ApiInterval, sent_at: datetime) -> datetime:
    return value_or(interval.end, None) or sent_at


def totals(
    enterprise_id: int | None,
    interval: ApiInterval,
    sent_at: datetime,
    source: Source,
    filters: AppliedFilter | None = None,
) -> Totals:
    """The ``FrameMeta`` fields of a totals frame; *sent_at* ends an open interval."""
    return Totals(
        kind="totals",
        enterprise_id=enterprise_id,
        interval_start=interval.start,
        interval_end=_end(interval, sent_at),
        source=source,
        filters=filters,
    )


@dataclass(frozen=True, slots=True)
class RankedRead:
    """A ranked firewall request, and the output of its frame."""

    request: RankedRequest
    call: FirewallCall
    output: Output
    grain: tuple[str, ...] = ("name", "edge_logical_id")

    async def read(
        self,
        client: VcoClientProtocol,
        *,
        filters: Filter | None,
        ids: IdentityLookup | None,
        sort: Sort | None,
    ) -> RankedResult:
        """The VCO's top rows for the request, with where *filters* and *sort* went."""
        given = {"filters": filters, "ids": ids}
        method = self.call.send(client)
        return await method(
            sort=sort, **{k: v for k, v in given.items() if v is not None}
        )(self.request)

    def frame(self, items: Sequence[RankedItem], meta: Totals) -> Frame:
        """A totals frame of *items*, one row per group, without the VCO's other row."""
        columns = self.output.columns
        names = [c.name for c in columns]
        measures = [c.name for c in columns if c.meta.role == "measure"]
        rows = [{name: _cell(item, name) for name in names} for item in items]
        return declared_frame(
            without_synthetic_other(rows, measures),
            columns,
            entity=self.output.entity,
            grain=[g for g in self.grain if g in names],
            **meta,
        )


def _cell(item: RankedItem, name: str) -> object:
    """*name*'s cell of *item*; an edge summary count is read from its action model."""
    keys = _ACTION_KEYS.get(name)
    if keys is None:
        return plain(get_field(item, name))
    return number_cell(field(get_field(item, keys[0]), keys[1]))


def with_output(output: Output, with_: Sequence[str] | None) -> Output:
    """*output* with a column added per value of *with_* it does not hold."""
    added = {c.name: c for c in (WITH_COLUMNS[w] for w in with_ or [])}
    names = {c.name for c in output.columns}
    extra = tuple(c for name, c in added.items() if name not in names)
    return Output(output.entity, (*output.columns, *extra))


def _ranked(
    request: RankedRequest, type_: EnterpriseFirewallType, with_: list[str] | None
) -> RankedRead:
    output = with_output(FIREWALL_OUTPUTS[type_], with_)
    return RankedRead(request, ENTERPRISE_FIREWALL_CALLS[type_], output)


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
    eid = missing_if_none(enterprise_id)
    limit_val = missing_if_none(limit)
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
            return _ranked(request, type_, with_)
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
            return _ranked(request, type_, with_)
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
            return _ranked(request, type_, with_)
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
            return _ranked(request, type_, with_)
        case EnterpriseFirewallType.EDGE_SUMMARY:
            request = GetEnterpriseFirewallEdgeSummaryMetrics(
                interval=interval,
                enterprise_id=eid,
                metrics=list(EnterpriseFirewallEdgeSummaryMetric),
                limit=limit_val,
                edge_logical_ids=edge_logical_ids or MISSING,
            )
            call, output = ENTERPRISE_FIREWALL_CALLS[type_], FIREWALL_OUTPUTS[type_]
            return RankedRead(request, call, output, ("edge_logical_id",))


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
    eid = missing_if_none(enterprise_id)
    limit_val = missing_if_none(limit)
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
            return _edge_ranked(request, type_)
        case FirewallType.URL_CATEGORY:
            request = GetEdgeFirewallUrlCategoryMetrics(
                edge_id=edge_id,
                interval=interval,
                enterprise_id=eid,
                view_by=FirewallUrlCategoryViewBy(view_by),
                limit=limit_val,
                metrics=list(FirewallUrlCategoryMetric),
            )
            return _edge_ranked(request, type_)
        case FirewallType.MALICIOUS_IP:
            request = GetEdgeFirewallMaliciousIpMetrics(
                edge_id=edge_id,
                interval=interval,
                enterprise_id=eid,
                view_by=FirewallMaliciousIpViewBy(view_by),
                limit=limit_val,
                metrics=list(FirewallMaliciousIpMetric),
            )
            return _edge_ranked(request, type_)
        case FirewallType.URL_REPUTATION:
            request = GetEdgeFirewallUrlReputationMetrics(
                edge_id=edge_id,
                interval=interval,
                enterprise_id=eid,
                view_by=FirewallUrlReputationViewBy(view_by),
                limit=limit_val,
                metrics=list(FirewallUrlReputationMetric),
            )
            return _edge_ranked(request, type_)


def _edge_ranked(request: RankedRequest, type_: FirewallType) -> RankedRead:
    output = FIREWALL_OUTPUTS[EnterpriseFirewallType(type_)]
    return RankedRead(request, EDGE_FIREWALL_CALLS[type_], output)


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
        enterprise_id=missing_if_none(enterprise_id),
    )
    sent_at = utc_now()
    result = await client.metrics.get_enterprise_firewall_edge_count_metrics.send(
        request
    )
    output = FIREWALL_OUTPUTS[EnterpriseFirewallType.EDGE_COUNT]
    row = {c.name: plain(getattr(result, c.name, None)) for c in output.columns}
    return declared_frame(
        [row] if any(v is not None for v in row.values()) else [],
        output.columns,
        entity=output.entity,
        grain=[],
        **totals(enterprise_id, interval, sent_at, source),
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
        enterprise_id=missing_if_none(enterprise_id),
        view_by=FirewallIdpsSeriesViewBy.THREAT_IMPACT_ALIAS,
        max_samples=max_samples,
        metrics=list(FirewallIdpsMetric),
    )
    sent_at = utc_now()
    items = await client.metrics.get_edge_firewall_idps_series.send(request)
    grids: list[Grid] = []
    rows: list[dict[str, object]] = []
    for item in items:
        samples: dict[datetime, dict[str, object]] = {}
        for series in value_or(item.series, None) or []:
            metric = camel_to_snake(str(series.metric))
            grid = Grid(series.start_time, series.tick_interval, len(series.data))
            grids.append(grid)
            for ts, value in zip(grid.timestamps(), series.data, strict=True):
                samples.setdefault(ts, {})[metric] = number_cell(value)
        name = plain(item.name)
        rows.extend(
            {TS.name: ts, NAME.name: name, **cells}
            for ts, cells in sorted(samples.items())
        )
    return declared_frame(
        rows,
        IDPS_SERIES.columns,
        kind="series",
        entity=IDPS_SERIES.entity,
        grain=["name", "ts"],
        enterprise_id=enterprise_id,
        source=source,
        **series_span(grids, interval.start, _end(interval, sent_at)),
    )
