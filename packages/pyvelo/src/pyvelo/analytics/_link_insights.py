"""Link insights frames: the overview, the summaries and the degradation details."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Literal, Protocol

import polars as pl

from pyvelo.analytics._inventory import UTC_TIMESTAMP, attr, plain
from pyvelo.analytics.columns import Col, declared_frame
from pyvelo.analytics.id_columns import (
    EDGE_ID,
    EDGE_LOGICAL_ID,
    EDGE_NAME,
    ENTERPRISE_ID,
    INTERFACE,
    ISP,
    LINK_ID,
    LINK_INTERNAL_ID,
    LINK_LOGICAL_ID,
    LINK_NAME,
)
from pyvelo.analytics.meta import ColumnMeta, Facets, Vantage
from pyvelo.client.enums.monitoring import DegradationViewBy
from pyvelo.core import value_or

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from datetime import datetime

    from pydantic import MISSING, JsonValue

    from pyvelo.analytics.frame import MetricFrame
    from pyvelo.analytics.meta import Direction, Severity, Source, Stage
    from pyvelo.client.schemas.monitoring import (
        DegradationDetailItem,
        DegradationSummaryDegradation,
        DegradationSummaryItem,
        DegradationTime,
        GetLinkDegradationSummaryResult,
        GetLinkFlapSummaryResult,
        GetLinkInsightsOverviewResult,
        LinkFlapSummaryItem,
    )
    from pyvelo.core.identity import EdgeIdentity, LinkIdentity

ZERO_UUID: Final = "00000000-0000-0000-0000-000000000000"
OTHERS_NAME: Final = "Others Avg"
INTERVAL_AS_REQUESTED: Final = "interval as requested"

STAGES: Final[tuple[Stage, ...]] = ("before", "after")
SEVERITIES: Final[tuple[Severity, ...]] = ("fair", "critical", "total")


class InsightsIds(Protocol):
    """Looks up the entities link insights name by logical or internal ID."""

    def edge(self, logical_id: str) -> EdgeIdentity | None:
        """The edge with *logical_id*, else ``None``."""
        ...

    def link(self, internal_id: str) -> LinkIdentity | None:
        """The link with *internal_id*, else ``None``."""
        ...


class InsightsItem(Protocol):
    """The labels every link insights item carries."""

    @property
    def link_logical_id(self) -> str | None | MISSING: ...
    @property
    def edge_logical_id(self) -> str | None | MISSING: ...
    @property
    def link_name(self) -> str | None | MISSING: ...
    @property
    def edge_name(self) -> str | None | MISSING: ...
    @property
    def interface(self) -> str | None | MISSING: ...
    @property
    def link_ip_address(self) -> str | None | MISSING: ...
    @property
    def isp(self) -> str | None | MISSING: ...
    @property
    def wan_link_type(self) -> str | None | MISSING: ...
    @property
    def wan_link_mode(self) -> str | None | MISSING: ...


@dataclass(frozen=True)
class InsightsContext:
    """The request a link insights frame answers, and the IDs it resolves with."""

    enterprise_id: int | None
    interval_start: datetime
    interval_end: datetime
    source: Source
    ids: InsightsIds | None


def _count(name: str, description: str, *, stat: Literal["count", "sum"]) -> Col:
    meta = ColumnMeta(
        name=name,
        role="measure",
        unit="count",
        stat=stat,
        agg="sum",
        description=description,
    )
    return Col(meta, pl.Int64)


def _degradation(stage: Stage, severity: Severity) -> Col:
    meta = ColumnMeta(
        name=f"degradation_min_{stage}_{severity}",
        role="measure",
        unit="min",
        stat="sum",
        agg="sum",
        metric="degradation_min",
        facets=Facets(stage=stage, severity=severity),
        description=f"Minutes of {severity} degradation {stage} remediation.",
    )
    return Col(meta, pl.Float64)


DEGRADATION_COLUMNS: Final[dict[Stage, list[Col]]] = {
    stage: [_degradation(stage, severity) for severity in SEVERITIES]
    for stage in STAGES
}

LINK_IP_ADDRESS: Final = attr("link_ip_address", pl.Utf8, "The link's IP address.")
WAN_LINK_TYPE: Final = attr(
    "wan_link_type", pl.Utf8, "The link's type, such as wired or wireless."
)
WAN_LINK_MODE: Final = attr(
    "wan_link_mode", pl.Utf8, "The link's mode, such as public or private."
)
RANK: Final = attr("rank", pl.Int64, "The row's place in the VCO's order, from 1.")

LINK_IDENTITY_COLUMNS: Final[tuple[Col, ...]] = (
    ENTERPRISE_ID,
    EDGE_ID,
    EDGE_NAME,
    EDGE_LOGICAL_ID,
    LINK_ID,
    LINK_NAME,
    LINK_LOGICAL_ID,
    LINK_INTERNAL_ID,
    INTERFACE,
    LINK_IP_ADDRESS,
    ISP,
    WAN_LINK_TYPE,
    WAN_LINK_MODE,
)
LINK_GRAIN: Final[tuple[str, ...]] = (
    "enterprise_id",
    "edge_id",
    "link_id",
    "link_internal_id",
    "edge_name",
    "link_name",
    "interface",
    "link_ip_address",
    "isp",
    "wan_link_type",
    "wan_link_mode",
)

_VIEW_COLUMNS: Final[Mapping[DegradationViewBy, tuple[Col, ...]]] = {
    DegradationViewBy.LINK: LINK_IDENTITY_COLUMNS,
    DegradationViewBy.EDGE: (ENTERPRISE_ID, EDGE_ID, EDGE_NAME, EDGE_LOGICAL_ID),
    DegradationViewBy.ISP: (ENTERPRISE_ID, ISP),
}
_VIEW_GRAIN: Final[Mapping[DegradationViewBy, tuple[str, ...]]] = {
    DegradationViewBy.LINK: LINK_GRAIN,
    DegradationViewBy.EDGE: (
        "enterprise_id",
        "edge_id",
        "edge_logical_id",
        "edge_name",
    ),
    DegradationViewBy.ISP: ("enterprise_id", "isp"),
}
_VIEW_NAME: Final[Mapping[DegradationViewBy, str]] = {
    DegradationViewBy.LINK: "link_name",
    DegradationViewBy.EDGE: "edge_name",
    DegradationViewBy.ISP: "isp",
}

NUM_LINKS: Final = _count("num_links", "Links in the row's entity.", stat="count")
NUM_EDGES: Final = _count("num_edges", "Edges in the row's entity.", stat="count")
NUM_DEGRADED_LINKS: Final = _count(
    "num_degraded_links", "Degraded links in the row's entity.", stat="count"
)
NUM_DEGRADED_EDGES: Final = _count(
    "num_degraded_edges",
    "Edges with a degraded link in the row's entity.",
    stat="count",
)
NUM_FLAPPING_LINKS: Final = _count(
    "num_flapping_links", "Flapping links in the row's entity.", stat="count"
)
NUM_FLAPPING_EDGES: Final = _count(
    "num_flapping_edges",
    "Edges with a flapping link in the row's entity.",
    stat="count",
)
TOTAL_FLAPS: Final = _count(
    "total_flaps", "Times the row's links went down and up again.", stat="sum"
)

_DEGRADATION_COUNTS: Final[Mapping[DegradationViewBy, tuple[Col, ...]]] = {
    DegradationViewBy.LINK: (),
    DegradationViewBy.EDGE: (NUM_LINKS, NUM_DEGRADED_LINKS),
    DegradationViewBy.ISP: (
        NUM_LINKS,
        NUM_EDGES,
        NUM_DEGRADED_LINKS,
        NUM_DEGRADED_EDGES,
    ),
}
_FLAP_COUNTS: Final[Mapping[DegradationViewBy, tuple[Col, ...]]] = {
    DegradationViewBy.LINK: (),
    DegradationViewBy.EDGE: (NUM_LINKS, NUM_FLAPPING_LINKS),
    DegradationViewBy.ISP: (
        NUM_LINKS,
        NUM_EDGES,
        NUM_FLAPPING_LINKS,
        NUM_FLAPPING_EDGES,
    ),
}
_DETAIL_KEYS: Final[Mapping[str, str]] = {
    "numLinks": "num_links",
    "numEdges": "num_edges",
    "numDegradedLinks": "num_degraded_links",
    "numDegradedEdges": "num_degraded_edges",
    "numFlappingLinks": "num_flapping_links",
    "numFlappingEdges": "num_flapping_edges",
}

_OVERVIEW_COUNTS: Final[tuple[Col, ...]] = tuple(
    _count(name, description, stat="count")
    for name, description in (
        ("total_links", "Links in the enterprise."),
        ("total_edges", "Edges in the enterprise."),
        ("total_isps", "ISPs in the enterprise."),
        ("flapping_links", "Links that flapped."),
        ("flapping_edges", "Edges with a link that flapped."),
        ("flapping_isps", "ISPs with a link that flapped."),
        ("degraded_links", "Links that were degraded."),
        ("degraded_edges", "Edges with a degraded link."),
        ("degraded_isps", "ISPs with a degraded link."),
    )
)
OVERVIEW_COLUMNS: Final[tuple[Col, ...]] = (
    ENTERPRISE_ID,
    *_OVERVIEW_COUNTS,
    *DEGRADATION_COLUMNS["before"],
    *DEGRADATION_COLUMNS["after"],
)


def degradation_values(
    stage: Stage, minutes: DegradationTime | DegradationSummaryDegradation | None
) -> dict[str, object]:
    """The three degradation cells of *stage* from the VCO's minutes."""
    total, critical, fair = (
        (None, None, None)
        if minutes is None
        else (
            value_or(minutes.total_minutes, None),
            value_or(minutes.critical_minutes, None),
            value_or(minutes.fair_minutes, None),
        )
    )
    return {
        f"degradation_min_{stage}_fair": fair,
        f"degradation_min_{stage}_critical": critical,
        f"degradation_min_{stage}_total": total,
    }


class InsightsResolution:
    """Integer IDs for the VCO's logical and internal IDs, noting those not found."""

    def __init__(self, ids: InsightsIds | None) -> None:
        """Resolve with *ids*; with ``None`` nothing resolves and nothing is noted."""
        self._ids: InsightsIds | None = ids
        self._edges: dict[str, None] = {}
        self._links: dict[str, None] = {}
        self._taken: dict[str, str] = {}
        self._left_null: set[str] = set()

    def edge(self, logical_id: str | None) -> EdgeIdentity | None:
        """The edge with *logical_id*; notes a real ID that is not found."""
        if self._ids is None or logical_id is None or logical_id == ZERO_UUID:
            return None
        found = self._ids.edge(logical_id)
        if found is None:
            self._edges[logical_id] = None
        return found

    def link(self, internal_id: str | None) -> LinkIdentity | None:
        """The link with *internal_id*; notes a real ID that is not found."""
        if self._ids is None or internal_id is None or internal_id == ZERO_UUID:
            return None
        found = self._ids.link(internal_id)
        if found is None:
            self._links[internal_id] = None
        return found

    def edge_id(
        self,
        logical_id: str | None,
        edge: EdgeIdentity | None,
        link: LinkIdentity | None,
        internal_id: str | None,
    ) -> int | None:
        """The edge's ID, else that of the resolved *link*'s edge; notes which."""
        if edge is not None:
            return edge.id
        if link is not None:
            if logical_id in self._edges and internal_id is not None:
                self._taken.setdefault(logical_id, internal_id)
            return link.edge_id
        if logical_id is not None:
            self._left_null.add(logical_id)
        return None

    def _edge_warning(self, logical_id: str) -> str:
        if logical_id in self._taken and logical_id not in self._left_null:
            return (
                f"edge logical ID {logical_id} not found; "
                f"edge_id taken from link {self._taken[logical_id]}"
            )
        return f"edge logical ID {logical_id} not found; edge_id left null"

    @property
    def warnings(self) -> list[str]:
        """One warning per distinct ID not found, edges first."""
        return [
            *(self._edge_warning(e) for e in self._edges),
            *(
                f"link internal ID {k} not found; link_id left null"
                for k in self._links
            ),
        ]


def link_identity_row(
    item: InsightsItem, enterprise_id: int | None, resolution: InsightsResolution
) -> dict[str, object]:
    """The cells of ``LINK_IDENTITY_COLUMNS`` for *item*."""
    edge_logical_id, internal_id = (
        value_or(item.edge_logical_id, None),
        value_or(item.link_logical_id, None),
    )
    edge = resolution.edge(edge_logical_id)
    link = resolution.link(internal_id)
    return {
        "enterprise_id": enterprise_id,
        "edge_id": resolution.edge_id(edge_logical_id, edge, link, internal_id),
        "edge_name": value_or(item.edge_name, None),
        "edge_logical_id": edge_logical_id,
        "link_id": None if link is None else link.id,
        "link_name": value_or(item.link_name, None),
        "link_logical_id": None if link is None else link.logical_id or None,
        "link_internal_id": internal_id,
        "interface": value_or(item.interface, None),
        "link_ip_address": value_or(item.link_ip_address, None),
        "isp": value_or(item.isp, None),
        "wan_link_type": value_or(item.wan_link_type, None),
        "wan_link_mode": value_or(item.wan_link_mode, None),
    }


def _view_identity_row(
    item: InsightsItem,
    view: DegradationViewBy,
    enterprise_id: int | None,
    resolution: InsightsResolution,
) -> dict[str, object]:
    match view:
        case DegradationViewBy.LINK:
            return link_identity_row(item, enterprise_id, resolution)
        case DegradationViewBy.EDGE:
            logical_id = value_or(item.edge_logical_id, None)
            edge = resolution.edge(logical_id)
            return {
                "enterprise_id": enterprise_id,
                "edge_id": None if edge is None else edge.id,
                "edge_name": value_or(item.edge_name, None),
                "edge_logical_id": logical_id,
            }
        case DegradationViewBy.ISP:
            return {"enterprise_id": enterprise_id, "isp": value_or(item.isp, None)}


def split_warnings(
    rows: Sequence[Mapping[str, object]],
    entity: Literal["link", "edge"],
    *,
    per_traffic_type: bool = False,
) -> list[str]:
    """One warning per link (by internal ID) or edge (by logical ID) on several rows."""
    key, changed = (
        ("link_internal_id", "name, address or ISP")
        if entity == "link"
        else ("edge_logical_id", "name")
    )
    keys = (key, "traffic_type") if per_traffic_type else (key,)
    counts = Counter(tuple(r[k] for k in keys) for r in rows if r.get(key) is not None)
    return [
        f"{entity} {value}{'' if len(rest) == 0 else f' for traffic type {rest[0]}'} "
        f"is on {n} rows: its recorded {changed} changed within the interval"
        for (value, *rest), n in counts.items()
        if n > 1
    ]


def _split_others[I: InsightsItem](
    items: Sequence[I],
    view: DegradationViewBy,
    is_other: Callable[[I], bool | None],
) -> tuple[Sequence[I], I | None]:
    if not items:
        return items, None
    last = items[-1]
    flag = is_other(last)
    if flag is None:
        flag = plain(getattr(last, _VIEW_NAME[view])) == OTHERS_NAME
    return (items[:-1], last) if flag else (items, None)


def _others(
    measured: Mapping[str, object],
    counts: Mapping[str, object],
    measures: Sequence[Col],
) -> dict[str, JsonValue]:
    kept = {k: v for k, v in counts.items() if isinstance(v, int | float)}
    values = {
        c.name: v if isinstance(v := measured.get(c.name), int | float) else None
        for c in measures
    }
    return {"label": OTHERS_NAME, "stat": "mean", **kept, **values}


@dataclass(frozen=True)
class _Summary[I: InsightsItem]:
    counts: tuple[Col, ...]
    measures: Sequence[Col]
    is_other: Callable[[I], bool | None]
    values: Callable[[I], tuple[dict[str, object], dict[str, object]]]


def _summary_frame[I: InsightsItem](
    items: Sequence[I],
    view: DegradationViewBy,
    ctx: InsightsContext,
    summary: _Summary[I],
) -> MetricFrame:
    kept, other = _split_others(items, view, summary.is_other)
    resolution = InsightsResolution(None if view is DegradationViewBy.ISP else ctx.ids)
    rows: list[dict[str, object]] = []
    for rank, item in enumerate(kept, start=1):
        counts, measured = summary.values(item)
        identity = _view_identity_row(item, view, ctx.enterprise_id, resolution)
        rows.append({**identity, "rank": rank, **counts, **measured})
    warnings = resolution.warnings
    if view is not DegradationViewBy.ISP:
        warnings += split_warnings(rows, view.value)
    others = None
    if other is not None:
        counts, measured = summary.values(other)
        others = _others(measured, counts, summary.measures)
    return insights_frame(
        rows,
        [*_VIEW_COLUMNS[view], RANK, *summary.counts, *summary.measures],
        ctx,
        entity=view.value,
        grain=list(_VIEW_GRAIN[view]),
        warnings=warnings,
        others=others,
    )


def insights_frame(
    rows: Sequence[Mapping[str, object]],
    columns: Sequence[Col],
    ctx: InsightsContext,
    *,
    warnings: Sequence[str] = (),
    **meta: Any,
) -> MetricFrame:
    """A totals frame over the requested interval, which the VCO never echoes."""
    return declared_frame(
        rows,
        columns,
        kind="totals",
        enterprise_id=ctx.enterprise_id,
        interval_start=ctx.interval_start,
        interval_end=ctx.interval_end,
        source=ctx.source,
        warnings=[INTERVAL_AS_REQUESTED, *warnings],
        **meta,
    )


def overview_frame(
    result: GetLinkInsightsOverviewResult, ctx: InsightsContext
) -> MetricFrame:
    """The enterprise's link insights totals, one row."""
    flapping = value_or(result.link_flapping, None)
    degraded = value_or(result.link_degradation, None)
    row: dict[str, object] = {
        "enterprise_id": ctx.enterprise_id,
        "total_links": value_or(result.total_links, None),
        "total_edges": value_or(result.total_edges, None),
        "total_isps": value_or(result.total_isps, None),
        "flapping_links": None
        if flapping is None
        else value_or(flapping.affected_links, None),
        "flapping_edges": None
        if flapping is None
        else value_or(flapping.affected_edges, None),
        "flapping_isps": None
        if flapping is None
        else value_or(flapping.affected_isps, None),
        "degraded_links": None
        if degraded is None
        else value_or(degraded.degraded_links, None),
        "degraded_edges": None
        if degraded is None
        else value_or(degraded.degraded_edges, None),
        "degraded_isps": None
        if degraded is None
        else value_or(degraded.degraded_isps, None),
        **degradation_values("before", value_or(result.degradation_before, None)),
        **degradation_values("after", value_or(result.degradation_after, None)),
    }
    return insights_frame(
        [row], OVERVIEW_COLUMNS, ctx, entity="enterprise", grain=["enterprise_id"]
    )


def _summary_degradation(
    degradation: DegradationSummaryDegradation | None, stages: tuple[Stage, ...]
) -> dict[str, object]:
    if degradation is None:
        return {}
    before, after = (
        value_or(degradation.before, None),
        value_or(degradation.after, None),
    )
    if before is None and after is None:
        return degradation_values(stages[0], degradation) if len(stages) == 1 else {}
    return {
        **degradation_values("before", before),
        **degradation_values("after", after),
    }


def _detail_counts(detail: Mapping[str, object] | None) -> dict[str, object]:
    if detail is None:
        return {}
    return {
        snake: detail[camel] for camel, snake in _DETAIL_KEYS.items() if camel in detail
    }


def degradation_summary_frame(
    result: GetLinkDegradationSummaryResult,
    view_by: DegradationViewBy,
    stages: Sequence[Stage],
    ctx: InsightsContext,
) -> MetricFrame:
    """One row per VCO item, in VCO order, with the degradation of *stages*."""
    ordered: tuple[Stage, ...] = tuple(s for s in STAGES if s in stages)

    def values(
        item: DegradationSummaryItem,
    ) -> tuple[dict[str, object], dict[str, object]]:
        counts = _detail_counts(value_or(item.detail, None))
        return counts, _summary_degradation(value_or(item.degradation, None), ordered)

    return _summary_frame(
        value_or(result.data, None) or [],
        view_by,
        ctx,
        _Summary(
            counts=_DEGRADATION_COUNTS[view_by],
            measures=[c for s in ordered for c in DEGRADATION_COLUMNS[s]],
            is_other=lambda _: None,
            values=values,
        ),
    )


def flap_summary_frame(
    result: GetLinkFlapSummaryResult,
    view_by: DegradationViewBy,
    ctx: InsightsContext,
) -> MetricFrame:
    """One row per VCO item, in VCO order, with its flap count."""

    def values(
        item: LinkFlapSummaryItem,
    ) -> tuple[dict[str, object], dict[str, object]]:
        detail = value_or(item.detail, None)
        counts: dict[str, object] = (
            {}
            if detail is None
            else {
                "num_links": value_or(detail.num_links, None),
                "num_edges": value_or(detail.num_edges, None),
                "num_flapping_links": value_or(detail.num_flapping_links, None),
                "num_flapping_edges": value_or(detail.num_flapping_edges, None),
            }
        )
        return counts, {"total_flaps": value_or(item.total_flaps, None)}

    return _summary_frame(
        value_or(result.data, None) or [],
        view_by,
        ctx,
        _Summary(
            counts=_FLAP_COUNTS[view_by],
            measures=[TOTAL_FLAPS],
            is_other=lambda item: value_or(item.is_other, None),
            values=values,
        ),
    )


_LINK_KEY: Final = ["enterprise_id", "edge_id", "link_id"]
_DETAILS_GRAIN: Final = [
    "enterprise_id",
    "edge_id",
    "link_id",
    "link_internal_id",
    "traffic_type",
]
_DIRECTIONS: Final[tuple[Direction, ...]] = ("rx", "tx")

TRAFFIC_TYPE: Final = Col(
    ColumnMeta(
        name="traffic_type",
        role="dimension",
        agg="none",
        description="The traffic class the row measures, such as VIDEO or VOICE.",
    ),
    pl.Utf8,
)


def _qoe(metric: str, unit: Literal["pct", "ms"], direction: Direction) -> Col:
    meta = ColumnMeta(
        name=f"{metric}_{direction}",
        role="measure",
        unit=unit,
        stat="p95",
        agg="none",
        metric=metric,
        facets=Facets(direction=direction),
        description=f"95th percentile of {metric}, {direction} at the edge.",
    )
    return Col(meta, pl.Float64)


def _link_level(
    name: str,
    dtype: type[pl.DataType] | pl.DataType,
    description: str,
    *,
    unit: Literal["pct", "s", "count"] | None = None,
) -> Col:
    additive = unit in ("s", "count")
    meta = ColumnMeta(
        name=name,
        role="measure" if unit is not None else "attribute",
        unit=unit,
        stat="sum" if additive else None,
        agg="sum" if additive else "none",
        defined_at=_LINK_KEY,
        description=description,
    )
    return Col(meta, dtype)


_QOE: Final[tuple[tuple[str, Literal["pct", "ms"], str], ...]] = (
    ("packet_loss_pct", "pct", "packet_loss"),
    ("jitter_ms", "ms", "jitter"),
    ("latency_ms", "ms", "latency"),
)
QOE_COLUMNS: Final[tuple[Col, ...]] = tuple(
    _qoe(metric, unit, direction)
    for metric, unit, _ in _QOE
    for direction in _DIRECTIONS
)
DETAILS_COLUMNS: Final[tuple[Col, ...]] = (
    *LINK_IDENTITY_COLUMNS,
    TRAFFIC_TYPE,
    *DEGRADATION_COLUMNS["before"],
    *DEGRADATION_COLUMNS["after"],
    *QOE_COLUMNS,
    _link_level(
        "uptime_pct", pl.Float64, "Share of the interval the link was up.", unit="pct"
    ),
    _link_level("seconds_up", pl.Int64, "Seconds the link was up.", unit="s"),
    _link_level("seconds_down", pl.Int64, "Seconds the link was down.", unit="s"),
    _link_level(
        "seconds_unknown", pl.Int64, "Seconds the link's state was unknown.", unit="s"
    ),
    _link_level(
        "total_flaps",
        pl.Int64,
        "Times the link went down and up again.",
        unit="count",
    ),
    _link_level("current_state", pl.Utf8, "The link's state when last updated."),
    _link_level(
        "current_state_since", UTC_TIMESTAMP, "When the link entered its current state."
    ),
    attr("last_updated", UTC_TIMESTAMP, "When the VCO last updated the row."),
)


def details_frame(
    items: Sequence[DegradationDetailItem],
    ctx: InsightsContext,
    *,
    warnings: Sequence[str] = (),
) -> MetricFrame:
    """One row per link and traffic type, with QoE p95 per direction."""
    resolution = InsightsResolution(ctx.ids)
    rows: list[dict[str, object]] = []
    for item in items:
        degradation = value_or(item.degradation, None)
        rows.append(
            {
                **link_identity_row(item, ctx.enterprise_id, resolution),
                "traffic_type": plain(item.traffic_type),
                **degradation_values(
                    "before",
                    None if degradation is None else value_or(degradation.before, None),
                ),
                **degradation_values(
                    "after",
                    None if degradation is None else value_or(degradation.after, None),
                ),
                **{
                    f"{metric}_{d}": value_or(getattr(item, f"{key}_{d}"), None)
                    for metric, _, key in _QOE
                    for d in _DIRECTIONS
                },
                **{
                    name: plain(getattr(item, name))
                    for name in (
                        "uptime_pct",
                        "seconds_up",
                        "seconds_down",
                        "seconds_unknown",
                        "total_flaps",
                        "current_state",
                        "current_state_since",
                        "last_updated",
                    )
                },
            }
        )
    return insights_frame(
        rows,
        DETAILS_COLUMNS,
        ctx,
        entity="link",
        grain=_DETAILS_GRAIN,
        vantage=Vantage(entity="edge", column="edge_id"),
        warnings=[
            *resolution.warnings,
            *split_warnings(rows, "link", per_traffic_type=True),
            *warnings,
        ],
    )
