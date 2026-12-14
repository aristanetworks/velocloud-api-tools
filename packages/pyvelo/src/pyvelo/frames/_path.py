"""SD-WAN path measure columns, and the path and peer frames built from them."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

import polars as pl

from pyvelo.client.enums.metrics import PathSeriesViewBy, SdwanPeerPathMetric
from pyvelo.frames._edge import edge_cells, edge_series_frame, edge_totals_frame
from pyvelo.frames._helpers import (
    VERB,
    camel_to_snake,
    cell_converter,
    metric_columns,
    split_direction,
)
from pyvelo.frames._inventory import attr, plain
from pyvelo.frames.columns import Col
from pyvelo.frames.id_columns import (
    DST_INTERFACE_NAME,
    DST_LINK_LOGICAL_ID,
    DST_LINK_NAME,
    EDGE_ID,
    EDGE_LOGICAL_ID,
    EDGE_NAME,
    ENTERPRISE_ID,
    PEER_LOGICAL_ID,
    PEER_NAME,
    SRC_INTERFACE_NAME,
    SRC_LINK_LOGICAL_ID,
    SRC_LINK_NAME,
)
from pyvelo.frames.meta import ColumnMeta, Facets

if TYPE_CHECKING:
    import uuid
    from collections.abc import Sequence

    from pyvelo.client.schemas.metrics import (
        SdwanEdgePeerPathLink,
        SdwanEdgePeerPathMetricsItem,
        SdwanEdgePeerPathPair,
        SdwanEdgePeerPathSeriesItem,
    )
    from pyvelo.frames._edge import EdgeReadContext
    from pyvelo.frames._names import Names
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import Stage, Unit

_PEER_IDENTITY: Final[tuple[Col, ...]] = (
    ENTERPRISE_ID,
    EDGE_ID,
    EDGE_NAME,
    EDGE_LOGICAL_ID,
    PEER_LOGICAL_ID,
    PEER_NAME,
)
_PATH_IDENTITY: Final[tuple[Col, ...]] = (
    *_PEER_IDENTITY,
    SRC_LINK_LOGICAL_ID,
    SRC_LINK_NAME,
    SRC_INTERFACE_NAME,
    DST_LINK_LOGICAL_ID,
    DST_LINK_NAME,
    DST_INTERFACE_NAME,
)
PATH_TYPE: Final = attr(
    "path_type", pl.Utf8, "The path's address family, such as IPv4."
)
IP_PREFERENCE: Final = attr(
    "ip_preference", pl.Utf8, "The address family preferred for the path."
)
PATH_STATUS: Final = Col(
    ColumnMeta(
        name="status",
        role="measure",
        agg="none",
        metric="path_state",
        description="The path's state, such as STABLE.",
    ),
    pl.Utf8,
)
_STAGES: Final[dict[str, Stage]] = {"before": "before", "after": "after"}
_SCORES: Final = {
    "voice": "voice_score",
    "video": "video_score",
    "trans": "transactional_score",
}
_MEANS: Final[dict[str, tuple[str, Unit, str]]] = {
    "bps": ("bps", "bps", "Mean rate"),
    "latency": ("latency_ms", "ms", "Mean latency"),
    "jitter": ("jitter_ms", "ms", "Mean jitter"),
    "packet_loss": ("packet_loss_pct", "pct", "Mean packet loss"),
}


def _score(name: str, *, peer: bool) -> Col:
    _, stage, kind = name.split("_")
    highest = peer and stage == "after"
    word = "Highest" if highest else "Mean"
    meta = ColumnMeta(
        name=name,
        role="measure",
        unit="score",
        stat="max" if highest else "mean",
        agg="none",
        metric=_SCORES[kind],
        facets=Facets(stage=_STAGES[stage]),
        description=f"{word} {_SCORES[kind].replace('_', ' ')} {stage} "
        "remediation, 0 to 10 (10 best).",
    )
    return Col(meta, pl.Float64)


def path_measure(name: str, *, peer: bool = False) -> Col:
    """The declared measure for path column *name*; ``KeyError`` when unknown."""
    if name.startswith("score_"):
        return _score(name, peer=peer)
    metric, direction = split_direction(name)
    side = "" if direction is None else f" the source link {VERB[direction]}"
    if metric.endswith(("bytes", "packets")):
        total = metric.startswith("total_")
        if total == (direction is not None):
            raise KeyError(name)
        unit: Unit = "bytes" if metric.endswith("bytes") else "packets"
        phrase = unit.capitalize() if total else metric.replace("_", " ").capitalize()
        meta = ColumnMeta(
            name=name,
            role="measure",
            unit=unit,
            stat="sum",
            agg="sum",
            metric=metric,
            facets=Facets(direction=direction),
            description=f"{phrase}{side or ' in both directions'} on the path.",
        )
        return Col(meta, pl.Int64)
    if direction is None:
        raise KeyError(name)
    measure, unit, phrase = _MEANS[metric]
    meta = ColumnMeta(
        name=name,
        role="measure",
        unit=unit,
        stat="mean",
        agg="mean",
        metric=measure,
        facets=Facets(direction=direction),
        description=f"{phrase} of traffic{side} on the path.",
    )
    return Col(meta, pl.Float64)


def path_measures(
    metrics: Sequence[SdwanPeerPathMetric] | None, *, peer: bool = False
) -> list[Col]:
    """The measures for *metrics*; with none, every path metric."""
    return [
        path_measure(n, peer=peer)
        for n in metric_columns(metrics or list(SdwanPeerPathMetric))
    ]


def _peer_cells(
    item: SdwanEdgePeerPathPair,
    peer_logical_id: uuid.UUID,
    ctx: EdgeReadContext,
    names: Names,
) -> dict[str, object]:
    device = plain(item.destination.device_logical_id) or str(peer_logical_id)
    return edge_cells(ctx.enterprise_id, ctx.edge_id, names) | {
        "peer_logical_id": device,
        "peer_name": plain(item.destination.device_name),
    }


def _end_cells(side: str, end: SdwanEdgePeerPathLink) -> dict[str, object]:
    return {
        f"{side}_link_logical_id": plain(end.link_logical_id),
        f"{side}_link_name": plain(end.link_name),
        f"{side}_interface_name": plain(end.interface_name),
    }


def _path_cells(
    item: SdwanEdgePeerPathPair,
    peer_logical_id: uuid.UUID,
    ctx: EdgeReadContext,
    names: Names,
) -> dict[str, object]:
    return (
        _peer_cells(item, peer_logical_id, ctx, names)
        | _end_cells("src", item.source)
        | _end_cells("dst", item.destination)
    )


def path_totals_frame(
    items: Sequence[SdwanEdgePeerPathMetricsItem],
    metrics: Sequence[SdwanPeerPathMetric] | None,
    *,
    peer_logical_id: uuid.UUID,
    ctx: EdgeReadContext,
    names: Names,
) -> Frame:
    """One row per path to the peer."""
    measures = path_measures(metrics)
    convert = {m.name: cell_converter(m) for m in measures}
    rows: list[dict[str, object]] = []
    for item in items:
        values = {camel_to_snake(str(k)): v for k, v in item.metrics.items()}
        rows.append(
            _path_cells(item, peer_logical_id, ctx, names)
            | {
                "path_type": plain(item.path_type),
                "ip_preference": plain(item.ip_preference),
                "status": plain(item.status),
            }
            | {n: f(values.get(n)) for n, f in convert.items()}
        )
    return edge_totals_frame(
        rows,
        [*_PATH_IDENTITY, PATH_TYPE, IP_PREFERENCE, PATH_STATUS, *measures],
        entity="path",
        ctx=ctx,
        names=names,
    )


def path_series_frame(  # noqa: PLR0913 (the parts of one frame)
    items: Sequence[SdwanEdgePeerPathSeriesItem],
    metrics: Sequence[SdwanPeerPathMetric] | None,
    view_by: PathSeriesViewBy,
    *,
    peer_logical_id: uuid.UUID,
    ctx: EdgeReadContext,
    names: Names,
) -> Frame:
    """One row per path, or for the whole peer, and sample time."""
    peer = view_by == PathSeriesViewBy.PEER
    cells = _peer_cells if peer else _path_cells
    entries = [
        (cells(item, peer_logical_id, ctx, names), item.time_series) for item in items
    ]
    return edge_series_frame(
        entries,
        _PEER_IDENTITY if peer else _PATH_IDENTITY,
        path_measures(metrics, peer=peer),
        entity="peer" if peer else "path",
        ctx=ctx,
        names=names,
    )
