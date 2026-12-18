"""SD-WAN path measure columns, and the path and peer frames built from them."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

import polars as pl

from pyvelo.client.enums.metrics import PathSeriesViewBy, SdwanPeerPathMetric
from pyvelo.frames._edge import (
    EDGE_IDENTITY,
    edge_cells,
    edge_series_frame,
    edge_totals_frame,
)
from pyvelo.frames._helpers import (
    VERB,
    CounterSpec,
    camel_to_snake,
    cell_converter,
    counter_measure,
    metric_columns,
    split_direction,
)
from pyvelo.frames._inventory import attr, plain
from pyvelo.frames._metric_series import series_output
from pyvelo.frames.columns import Col, Output
from pyvelo.frames.id_columns import (
    DST_INTERFACE_NAME,
    DST_LINK_LOGICAL_ID,
    DST_LINK_NAME,
    PEER_LOGICAL_ID,
    PEER_NAME,
    SRC_INTERFACE_NAME,
    SRC_LINK_LOGICAL_ID,
    SRC_LINK_NAME,
)
from pyvelo.frames.meta import ColumnMeta, Facets

if TYPE_CHECKING:
    import uuid
    from collections.abc import Mapping, Sequence

    from pyvelo.client.schemas.metrics import (
        SdwanEdgePeerPathLink,
        SdwanEdgePeerPathMetricsItem,
        SdwanEdgePeerPathPair,
        SdwanEdgePeerPathSeriesItem,
    )
    from pyvelo.frames._edge import EdgeReadContext
    from pyvelo.frames._names import Names
    from pyvelo.frames._time import SentGrid
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import Stage, Unit

PEER_IDENTITY: Final[tuple[Col, ...]] = (
    *EDGE_IDENTITY,
    PEER_LOGICAL_ID,
    PEER_NAME,
)
type _EndColumns = tuple[Col, Col, Col]
_SOURCE: Final[_EndColumns] = (SRC_LINK_LOGICAL_ID, SRC_LINK_NAME, SRC_INTERFACE_NAME)
_DESTINATION: Final[_EndColumns] = (
    DST_LINK_LOGICAL_ID,
    DST_LINK_NAME,
    DST_INTERFACE_NAME,
)
PATH_IDENTITY: Final[tuple[Col, ...]] = (*PEER_IDENTITY, *_SOURCE, *_DESTINATION)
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
_SCORE_COLUMNS: Final[Mapping[str, tuple[Stage, str]]] = {
    f"score_{stage}_{kind}": (stage, f"{metric}_score")
    for stage in ("before", "after")
    for kind, metric in (
        ("voice", "voice"),
        ("video", "video"),
        ("trans", "transactional"),
    )
}
_COUNTERS: Final = {
    f"{kind}{unit}": CounterSpec(
        unit, f"{kind.replace('_', ' ')}{unit}", totaled=not kind
    )
    for unit in ("bytes", "packets")
    for kind in ("", "encrypted_", "unencrypted_")
}
_MEANS: Final[dict[str, tuple[str, Unit, str]]] = {
    "bps": ("bps", "bps", "Mean rate"),
    "latency": ("latency_ms", "ms", "Mean latency"),
    "jitter": ("jitter_ms", "ms", "Mean jitter"),
    "packet_loss": ("packet_loss_pct", "pct", "Mean packet loss"),
}


_PATH_SERIES_MAX_SAMPLES: Final = 1024


def refuse_too_many_path_samples(max_samples: int | None) -> None:
    """Refuse a sample count over the most the VCO returns for path series."""
    if max_samples is not None and max_samples > _PATH_SERIES_MAX_SAMPLES:
        msg = (
            f"max_samples: path series return at most {_PATH_SERIES_MAX_SAMPLES}"
            f" samples; give {_PATH_SERIES_MAX_SAMPLES} or fewer"
        )
        raise ValueError(msg)


def _score(name: str, *, peer: bool) -> Col:
    stage, metric = _SCORE_COLUMNS[name]
    highest = peer and stage == "after"
    word = "Highest" if highest else "Mean"
    meta = ColumnMeta(
        name=name,
        role="measure",
        unit="score",
        stat="max" if highest else "mean",
        agg="none",
        metric=metric,
        facets=Facets(stage=stage),
        description=f"{word} {metric.replace('_', ' ')} {stage} "
        "remediation, 0 to 10 (10 best).",
    )
    return Col(meta, pl.Float64)


def path_measure(name: str, *, peer: bool = False) -> Col:
    """The declared measure for path column *name*; ``KeyError`` when unknown."""
    if name.startswith("score_"):
        return _score(name, peer=peer)
    metric, direction = split_direction(name)
    if metric.endswith(("bytes", "packets")):
        return counter_measure(
            name, _COUNTERS, actor="the source link", place=" on the path"
        )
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
        description=(
            f"{phrase} of traffic the source link {VERB[direction]} on the path."
        ),
    )
    return Col(meta, pl.Float64)


def path_measures(
    metrics: Sequence[SdwanPeerPathMetric], *, peer: bool = False
) -> list[Col]:
    """The measures for *metrics*."""
    return [path_measure(n, peer=peer) for n in metric_columns(metrics)]


def path_totals(measures: Sequence[Col]) -> Output:
    """The output of an edge's path totals with *measures*."""
    return Output(
        "path", (*PATH_IDENTITY, PATH_TYPE, IP_PREFERENCE, PATH_STATUS, *measures)
    )


def path_series(measures: Sequence[Col], view_by: PathSeriesViewBy) -> Output:
    """The output of an edge's path series by *view_by*, with *measures*."""
    if view_by == PathSeriesViewBy.PEER:
        return series_output("peer", PEER_IDENTITY, measures)
    return series_output("path", PATH_IDENTITY, measures)


def _peer_cells(
    item: SdwanEdgePeerPathPair,
    peer_logical_id: uuid.UUID,
    ctx: EdgeReadContext,
    names: Names,
) -> dict[str, object]:
    device = plain(item.destination.device_logical_id) or str(peer_logical_id)
    return edge_cells(ctx.enterprise_id, ctx.edge_id, names) | {
        PEER_LOGICAL_ID.name: device,
        PEER_NAME.name: plain(item.destination.device_name),
    }


def _end_cells(end: SdwanEdgePeerPathLink, columns: _EndColumns) -> dict[str, object]:
    logical_id, name, interface = columns
    return {
        logical_id.name: plain(end.link_logical_id),
        name.name: plain(end.link_name),
        interface.name: plain(end.interface_name),
    }


def _path_cells(
    item: SdwanEdgePeerPathPair,
    peer_logical_id: uuid.UUID,
    ctx: EdgeReadContext,
    names: Names,
) -> dict[str, object]:
    return (
        _peer_cells(item, peer_logical_id, ctx, names)
        | _end_cells(item.source, _SOURCE)
        | _end_cells(item.destination, _DESTINATION)
    )


def path_totals_frame(
    items: Sequence[SdwanEdgePeerPathMetricsItem],
    metrics: Sequence[SdwanPeerPathMetric],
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
                PATH_TYPE.name: plain(item.path_type),
                IP_PREFERENCE.name: plain(item.ip_preference),
                PATH_STATUS.name: plain(item.status),
            }
            | {n: f(values.get(n)) for n, f in convert.items()}
        )
    return edge_totals_frame(
        rows,
        path_totals(measures),
        ctx=ctx,
        names=names,
    )


def path_series_frame(  # noqa: PLR0913 (the parts of one frame)
    items: Sequence[SdwanEdgePeerPathSeriesItem],
    metrics: Sequence[SdwanPeerPathMetric],
    view_by: PathSeriesViewBy,
    *,
    peer_logical_id: uuid.UUID,
    ctx: EdgeReadContext,
    names: Names,
    grid: SentGrid,
) -> Frame:
    """One row per path, or for the whole peer, and sample time."""
    peer = view_by == PathSeriesViewBy.PEER
    cells = _peer_cells if peer else _path_cells
    entries = [
        (cells(item, peer_logical_id, ctx, names), item.time_series) for item in items
    ]
    measures = path_measures(metrics, peer=peer)
    output = path_series(measures, view_by)
    return edge_series_frame(entries, output, measures, ctx=ctx, names=names, grid=grid)
