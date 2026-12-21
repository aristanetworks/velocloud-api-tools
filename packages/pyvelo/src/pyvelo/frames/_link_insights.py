"""Link insights frames: the overview, the summaries and the degradation details."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Literal, Protocol, TypeIs

import polars as pl

from pyvelo.client.enums.monitoring import (
    DegradationViewBy,
    LinkInsightsWanLinkMode,
    LinkInsightsWanLinkType,
)
from pyvelo.core import value_or
from pyvelo.frames._edge import EDGE_IDENTITY
from pyvelo.frames._helpers import cells, field
from pyvelo.frames._inventory import attr, plain
from pyvelo.frames._names import (
    edge_by_logical_id,
    edge_missing,
    link_by_internal_id,
    link_missing,
)
from pyvelo.frames.columns import UTC_TIMESTAMP, Col, Output, declared_frame
from pyvelo.frames.id_columns import (
    ENTERPRISE_ID,
    INTERFACE,
    ISP,
    LINK_ID,
    LINK_INTERNAL_ID,
    LINK_LOGICAL_ID,
    LINK_NAME,
)
from pyvelo.frames.meta import (
    ENTITY_KEYS,
    INTERVAL_AS_REQUESTED,
    ColumnMeta,
    Facets,
    Vantage,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from datetime import datetime

    from pydantic import MISSING, JsonValue

    from pyvelo.client.schemas.monitoring import (
        DegradationDetailItem,
        DegradationSummaryDegradation,
        DegradationSummaryItem,
        GetLinkDegradationSummaryResult,
        GetLinkFlapSummaryResult,
        GetLinkInsightsOverviewResult,
        LinkFlapSummaryItem,
    )
    from pyvelo.core.identity import EdgeIdentity, LinkIdentity
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import (
        AppliedFilter,
        Direction,
        FrameEntity,
        Severity,
        Source,
        Stage,
    )
    from pyvelo.resolvers.base import ResolverRegistry

ZERO_UUID: Final = "00000000-0000-0000-0000-000000000000"
OTHERS_NAME: Final = "Others Avg"

STAGES: Final[tuple[Stage, ...]] = ("before", "after")
SEVERITIES: Final[tuple[Severity, ...]] = ("fair", "critical", "total")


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
    def wan_link_type(self) -> LinkInsightsWanLinkType | None | MISSING: ...
    @property
    def wan_link_mode(self) -> LinkInsightsWanLinkMode | None | MISSING: ...


@dataclass(frozen=True)
class InsightsContext:
    """The request a link insights frame answers, and the IDs it resolves with."""

    enterprise_id: int | None
    interval_start: datetime
    interval_end: datetime
    source: Source
    ids: ResolverRegistry | None
    filters: AppliedFilter | None = None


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
    *EDGE_IDENTITY,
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


@dataclass(frozen=True)
class InsightsView:
    """What one link insights view (by link, edge or ISP) is made of."""

    key_column: str
    """The column that identifies a row and filters it."""
    name_column: str
    """The column that names a row, which the VCO's trailing "Others" row carries."""
    label_columns: tuple[str, ...]
    """The columns that label a row in a series."""
    identity_columns: tuple[Col, ...]
    """The columns that identify an entity in a summary row."""
    grain: tuple[str, ...]
    """The columns that together make a row unique."""
    entity: FrameEntity
    """The kind of entity a row describes."""
    degradation_counts: tuple[Col, ...]
    """The link count columns a degradation summary row carries."""
    flap_counts: tuple[Col, ...]
    """The link count columns a flap summary row carries."""
    resolves_ids: bool
    """Whether rows name links or edges that pyvelo resolves to IDs."""


VIEWS: Final[Mapping[DegradationViewBy, InsightsView]] = {
    DegradationViewBy.LINK: InsightsView(
        key_column="link_internal_id",
        name_column="link_name",
        label_columns=("edge_name", "link_name"),
        identity_columns=LINK_IDENTITY_COLUMNS,
        grain=LINK_GRAIN,
        entity="link",
        degradation_counts=(),
        flap_counts=(),
        resolves_ids=True,
    ),
    DegradationViewBy.EDGE: InsightsView(
        key_column="edge_logical_id",
        name_column="edge_name",
        label_columns=("edge_name",),
        identity_columns=EDGE_IDENTITY,
        grain=("enterprise_id", "edge_id", "edge_logical_id", "edge_name"),
        entity="edge",
        degradation_counts=(NUM_LINKS, NUM_DEGRADED_LINKS),
        flap_counts=(NUM_LINKS, NUM_FLAPPING_LINKS),
        resolves_ids=True,
    ),
    DegradationViewBy.ISP: InsightsView(
        key_column="isp",
        name_column="isp",
        label_columns=("isp",),
        identity_columns=(ENTERPRISE_ID, ISP),
        grain=("enterprise_id", "isp"),
        entity="isp",
        degradation_counts=(
            NUM_LINKS,
            NUM_EDGES,
            NUM_DEGRADED_LINKS,
            NUM_DEGRADED_EDGES,
        ),
        flap_counts=(
            NUM_LINKS,
            NUM_EDGES,
            NUM_FLAPPING_LINKS,
            NUM_FLAPPING_EDGES,
        ),
        resolves_ids=False,
    ),
}
_FLAP_DETAIL: Final = (NUM_LINKS, NUM_EDGES, NUM_FLAPPING_LINKS, NUM_FLAPPING_EDGES)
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
COUNT_COLUMNS: Final = frozenset(
    c.meta.name
    for c in (
        NUM_LINKS,
        NUM_EDGES,
        NUM_DEGRADED_LINKS,
        NUM_DEGRADED_EDGES,
        NUM_FLAPPING_LINKS,
        NUM_FLAPPING_EDGES,
        *_OVERVIEW_COUNTS,
    )
)
OVERVIEW_COLUMNS: Final[tuple[Col, ...]] = (
    ENTERPRISE_ID,
    *_OVERVIEW_COUNTS,
    *DEGRADATION_COLUMNS["before"],
    *DEGRADATION_COLUMNS["after"],
)


def degradation_values(stage: Stage, minutes: object) -> dict[str, object]:
    """The three degradation cells of *stage* from the VCO's minutes."""
    return cells(
        minutes,
        {f"degradation_min_{stage}_{s}": f"{s}_minutes" for s in SEVERITIES},
    )


class InsightsResolution:
    """Integer IDs for the VCO's logical and internal IDs, noting those not found."""

    def __init__(self, ids: ResolverRegistry | None) -> None:
        """Resolve with *ids*; with ``None`` nothing resolves and nothing is noted."""
        self._ids: ResolverRegistry | None = ids
        self._edges: dict[str, None] = {}
        self._links: dict[str, None] = {}
        self._taken: dict[str, str] = {}
        self._left_null: set[str] = set()

    def edge(self, logical_id: str | None) -> EdgeIdentity | None:
        """The edge with *logical_id*; notes a real ID that is not found."""
        if self._ids is None or logical_id is None or logical_id == ZERO_UUID:
            return None
        found = edge_by_logical_id(self._ids, logical_id)
        if found is None:
            self._edges[logical_id] = None
        return found

    def link(self, internal_id: str | None) -> LinkIdentity | None:
        """The link with *internal_id*; notes a real ID that is not found."""
        if self._ids is None or internal_id is None or internal_id == ZERO_UUID:
            return None
        found = link_by_internal_id(self._ids, internal_id)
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
        return edge_missing(logical_id)

    @property
    def warnings(self) -> list[str]:
        """One warning per distinct ID not found, edges first."""
        return [
            *(self._edge_warning(e) for e in self._edges),
            *(link_missing(k) for k in self._links),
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
        "wan_link_type": plain(item.wan_link_type),
        "wan_link_mode": plain(item.wan_link_mode),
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
        flag = plain(getattr(last, VIEWS[view].name_column)) == OTHERS_NAME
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


@dataclass(frozen=True)
class SummaryRows:
    """A summary's rows and what a frame over them needs, before any frame is built."""

    rows: tuple[dict[str, object], ...]
    output: Output
    grain: tuple[str, ...]
    warnings: tuple[str, ...]
    others: dict[str, JsonValue] | None


type ResolvedView = Literal[DegradationViewBy.LINK, DegradationViewBy.EDGE]


def resolves_ids(view: DegradationViewBy) -> TypeIs[ResolvedView]:
    """Whether rows by *view* name links or edges that pyvelo resolves to IDs."""
    return VIEWS[view].resolves_ids


RESOLVED_VIEWS: Final[frozenset[ResolvedView]] = frozenset(
    view for view in VIEWS if resolves_ids(view)
)


DEGRADATION_MEASURES: Final = tuple(
    c for stage in STAGES for c in DEGRADATION_COLUMNS[stage]
)


def _summary_output(
    view: DegradationViewBy, counts: Sequence[Col], measures: Sequence[Col]
) -> Output:
    facts = VIEWS[view]
    return Output(facts.entity, (*facts.identity_columns, RANK, *counts, *measures))


def degradation_summary(view: DegradationViewBy) -> Output:
    """The output of a degradation summary by *view* with every stage."""
    return _summary_output(view, VIEWS[view].degradation_counts, DEGRADATION_MEASURES)


def flap_summary(view: DegradationViewBy) -> Output:
    """The output of a link flap summary by *view*."""
    return _summary_output(view, VIEWS[view].flap_counts, (TOTAL_FLAPS,))


def _summary_rows[I: InsightsItem](
    items: Sequence[I],
    view: DegradationViewBy,
    ctx: InsightsContext,
    summary: _Summary[I],
) -> SummaryRows:
    kept, other = _split_others(items, view, summary.is_other)
    resolution = InsightsResolution(ctx.ids if resolves_ids(view) else None)
    rows: list[dict[str, object]] = []
    for rank, item in enumerate(kept, start=1):
        counts, measured = summary.values(item)
        identity = _view_identity_row(item, view, ctx.enterprise_id, resolution)
        shown = {c.name: counts.get(c.name) for c in summary.counts}
        rows.append({**identity, RANK.name: rank, **shown, **measured})
    warnings = list(resolution.warnings)
    if resolves_ids(view):
        warnings += split_warnings(rows, view.value)
    others = None
    if other is not None:
        counts, measured = summary.values(other)
        others = _others(measured, counts, summary.measures)
    return SummaryRows(
        rows=tuple(rows),
        output=_summary_output(view, summary.counts, summary.measures),
        grain=VIEWS[view].grain,
        warnings=tuple(warnings),
        others=others,
    )


def summary_frame(summary: SummaryRows, ctx: InsightsContext) -> Frame:
    """The totals frame of a summary's rows."""
    return insights_frame(
        summary.rows,
        summary.output,
        ctx,
        grain=list(summary.grain),
        warnings=summary.warnings,
        others=summary.others,
    )


def insights_frame(
    rows: Sequence[Mapping[str, object]],
    output: Output,
    ctx: InsightsContext,
    *,
    warnings: Sequence[str] = (),
    **meta: Any,
) -> Frame:
    """A totals frame of *output* over the requested interval, never echoed."""
    return declared_frame(
        rows,
        output.columns,
        kind="totals",
        entity=output.entity,
        enterprise_id=ctx.enterprise_id,
        interval_start=ctx.interval_start,
        interval_end=ctx.interval_end,
        source=ctx.source,
        filters=ctx.filters,
        warnings=[INTERVAL_AS_REQUESTED, *warnings],
        **meta,
    )


_ENTITIES: Final = ("links", "edges", "isps")
OVERVIEW: Final = Output("enterprise", OVERVIEW_COLUMNS)


def overview_frame(
    result: GetLinkInsightsOverviewResult, ctx: InsightsContext
) -> Frame:
    """The enterprise's link insights totals, one row."""
    row: dict[str, object] = {
        "enterprise_id": ctx.enterprise_id,
        **cells(result, {f"total_{e}": f"total_{e}" for e in _ENTITIES}),
        **cells(
            result.link_flapping, {f"flapping_{e}": f"affected_{e}" for e in _ENTITIES}
        ),
        **cells(
            result.link_degradation,
            {f"degraded_{e}": f"degraded_{e}" for e in _ENTITIES},
        ),
        **degradation_values("before", result.degradation_before),
        **degradation_values("after", result.degradation_after),
    }
    return insights_frame(
        [row], OVERVIEW, ctx, grain=list(ENTITY_KEYS[OVERVIEW.entity])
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
    nested = {"before": before, "after": after}
    return {k: v for s in stages for k, v in degradation_values(s, nested[s]).items()}


def _detail_counts(detail: Mapping[str, object] | None) -> dict[str, object]:
    if detail is None:
        return {}
    return {
        snake: detail[camel] for camel, snake in _DETAIL_KEYS.items() if camel in detail
    }


def degradation_summary_rows(
    result: GetLinkDegradationSummaryResult,
    view_by: DegradationViewBy,
    stages: Sequence[Stage],
    ctx: InsightsContext,
) -> SummaryRows:
    """The rows of a degradation summary, in VCO order, with *stages* degradation."""
    ordered: tuple[Stage, ...] = tuple(s for s in STAGES if s in stages)

    def values(
        item: DegradationSummaryItem,
    ) -> tuple[dict[str, object], dict[str, object]]:
        counts = _detail_counts(value_or(item.detail, None))
        return counts, _summary_degradation(value_or(item.degradation, None), ordered)

    return _summary_rows(
        value_or(result.data, None) or [],
        view_by,
        ctx,
        _Summary(
            counts=VIEWS[view_by].degradation_counts,
            measures=[c for s in ordered for c in DEGRADATION_COLUMNS[s]],
            is_other=lambda _: None,
            values=values,
        ),
    )


def degradation_summary_frame(
    result: GetLinkDegradationSummaryResult,
    view_by: DegradationViewBy,
    stages: Sequence[Stage],
    ctx: InsightsContext,
) -> Frame:
    """One row per VCO item, in VCO order, with the degradation of *stages*."""
    rows = degradation_summary_rows(result, view_by, stages, ctx)
    return summary_frame(rows, ctx)


def flap_summary_rows(
    result: GetLinkFlapSummaryResult,
    view_by: DegradationViewBy,
    ctx: InsightsContext,
) -> SummaryRows:
    """The rows of a flap summary, in VCO order, with each item's flap count."""

    def values(
        item: LinkFlapSummaryItem,
    ) -> tuple[dict[str, object], dict[str, object]]:
        counts = cells(item.detail, {c.name: c.name for c in _FLAP_DETAIL})
        return counts, {"total_flaps": value_or(item.total_flaps, None)}

    return _summary_rows(
        value_or(result.data, None) or [],
        view_by,
        ctx,
        _Summary(
            counts=VIEWS[view_by].flap_counts,
            measures=[TOTAL_FLAPS],
            is_other=lambda item: value_or(item.is_other, None),
            values=values,
        ),
    )


def flap_summary_frame(
    result: GetLinkFlapSummaryResult,
    view_by: DegradationViewBy,
    ctx: InsightsContext,
) -> Frame:
    """One row per VCO item, in VCO order, with its flap count."""
    return summary_frame(flap_summary_rows(result, view_by, ctx), ctx)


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


DETAILS: Final = Output("link", DETAILS_COLUMNS)

_LINK_LEVEL_FIELDS: Final = (
    "uptime_pct",
    "seconds_up",
    "seconds_down",
    "seconds_unknown",
    "total_flaps",
    "current_state",
    "current_state_since",
    "last_updated",
)
_QOE_FIELDS: Final = {
    f"{metric}_{d}": f"{key}_{d}" for metric, _, key in _QOE for d in _DIRECTIONS
}


def _details_row(
    item: DegradationDetailItem,
    enterprise_id: int | None,
    resolution: InsightsResolution,
) -> dict[str, object]:
    traffic = value_or(item.traffic_type, None)
    return {
        **link_identity_row(item, enterprise_id, resolution),
        "traffic_type": None if traffic is None else traffic.name,
        **degradation_values("before", field(item.degradation, "before")),
        **degradation_values("after", field(item.degradation, "after")),
        **cells(item, _QOE_FIELDS),
        **{name: plain(getattr(item, name)) for name in _LINK_LEVEL_FIELDS},
    }


def details_frame(
    items: Sequence[DegradationDetailItem],
    ctx: InsightsContext,
    *,
    warnings: Sequence[str] = (),
) -> Frame:
    """One row per link and traffic type, with QoE p95 per direction."""
    resolution = InsightsResolution(ctx.ids)
    rows = [_details_row(item, ctx.enterprise_id, resolution) for item in items]
    return insights_frame(
        rows,
        DETAILS,
        ctx,
        grain=_DETAILS_GRAIN,
        vantage=Vantage(entity="edge", column="edge_id"),
        warnings=[
            *resolution.warnings,
            *split_warnings(rows, "link", per_traffic_type=True),
            *warnings,
        ],
    )
