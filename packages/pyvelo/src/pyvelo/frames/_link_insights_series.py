"""The link insights series frame: one row per bucket and chosen item."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, NamedTuple

from pyvelo.client.enums.monitoring import DegradationViewBy
from pyvelo.frames._buckets import INTERVAL_CUT, INTERVAL_WIDENED
from pyvelo.frames._inventory import attr
from pyvelo.frames._link_insights import (
    COUNT_COLUMNS,
    VIEW_KEY,
    ZERO_UUID,
)
from pyvelo.frames.columns import UTC_TIMESTAMP, Col, Output, declared_frame
from pyvelo.frames.meta import ColumnMeta

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pyvelo.frames._buckets import Bucket, BucketGrid
    from pyvelo.frames._link_insights import InsightsContext, SummaryRows
    from pyvelo.frames.frame import Frame

SERIES_IN_FLIGHT: Final = 2
BUCKET_ROW_LIMIT: Final = 100
MAX_LIMIT: Final = BUCKET_ROW_LIMIT - 1
FOLDED: Final = "a bucket's Others row may hold chosen items; their rows there are null"
NARROWED: Final = "each bucket read only the chosen items, by {key} in {count} values"
ZERO_FILLED: Final = "a zero means the VCO recorded none; it sends no row for that"

BUCKET_START: Final = Col(
    ColumnMeta(name="ts", role="time", agg="none", description="The bucket's start."),
    UTC_TIMESTAMP,
)
BUCKET_END: Final = attr(
    "bucket_end",
    UTC_TIMESTAMP,
    "The bucket's end; may differ from the bucket"
    " at the interval's edges and on DST days.",
)

_LABELS: Final[Mapping[DegradationViewBy, tuple[str, ...]]] = {
    DegradationViewBy.LINK: ("edge_name", "link_name"),
    DegradationViewBy.EDGE: ("edge_name",),
    DegradationViewBy.ISP: ("isp",),
}

__all__ = [
    "BUCKET_END",
    "BUCKET_ROW_LIMIT",
    "BUCKET_START",
    "FOLDED",
    "MAX_LIMIT",
    "NARROWED",
    "SERIES_IN_FLIGHT",
    "ZERO_FILLED",
    "ChosenItems",
    "bucket_series",
    "chosen_items",
    "series_frame",
]


def _labels(row: Mapping[str, object], view: DegradationViewBy) -> str:
    names = [str(row[c]) for c in _LABELS[view] if row.get(c) not in (None, "")]
    return "/".join(names) or "(unnamed)"


@dataclass(frozen=True)
class ChosenItems:
    """The ranking's usable items by filter key, and a warning per keyless item."""

    rows: Mapping[str, Mapping[str, object]]
    warnings: tuple[str, ...]
    order: Mapping[str, int]

    @property
    def keys(self) -> list[str]:
        return list(self.rows)


def chosen_items(ranking: SummaryRows, view: DegradationViewBy) -> ChosenItems:
    """The ranking's first row per distinct filter key, in order."""
    key = VIEW_KEY[view]
    rows: dict[str, Mapping[str, object]] = {}
    warnings: list[str] = []
    for row in ranking.rows:
        value = row.get(key)
        if not isinstance(value, str) or value in ("", ZERO_UUID):
            warnings.append(
                f"{view.value} {_labels(row, view)} left out:"
                " the VCO gave it no key to filter on"
            )
        else:
            rows.setdefault(value, row)
    return ChosenItems(rows, tuple(warnings), {k: n for n, k in enumerate(rows)})


def _series_column(col: Col) -> Col:
    if col.name not in COUNT_COLUMNS:
        return col
    return Col(col.meta.model_copy(update={"agg": "none"}), col.dtype)


def bucket_series(ranking: Output) -> Output:
    """The output of a bucketed series over the items the summary *ranking* ranks."""
    columns = (BUCKET_START, BUCKET_END, *(_series_column(c) for c in ranking.columns))
    return Output(ranking.entity, columns)


def _zero_row(
    first: Mapping[str, object], columns: Sequence[Col], zero_columns: frozenset[str]
) -> dict[str, object]:
    return {
        c.name: (0 if c.name in zero_columns else None)
        if c.meta.role == "measure"
        else first.get(c.name)
        for c in columns
    }


class _BucketRows(NamedTuple):
    rows: list[dict[str, object]]
    warnings: list[str]
    zero_filled: bool
    folded: bool


def _bucket_rows(
    bucket: Bucket,
    summary: SummaryRows,
    key: str,
    chosen: ChosenItems,
    zero_columns: frozenset[str],
) -> _BucketRows:
    order = chosen.order
    times = {"ts": bucket.start, "bucket_end": bucket.end}
    ranked: list[tuple[int, dict[str, object]]] = []
    seen: set[str] = set()
    dropped = 0
    for row in summary.rows:
        value = row.get(key)
        if not isinstance(value, str) or value not in order:
            dropped += 1
            continue
        seen.add(value)
        ranked.append(
            (order[value], {**row, **times, "rank": chosen.rows[value]["rank"]})
        )
    missing = [k for k in order if k not in seen]
    folded = summary.others is not None
    for k in missing:
        zero = _zero_row(
            chosen.rows[k],
            summary.output.columns,
            frozenset() if folded else zero_columns,
        )
        ranked.append((order[k], {**zero, **times}))
    ranked.sort(key=lambda pair: pair[0])
    when = f"bucket {bucket.start:%Y-%m-%dT%H:%MZ}"
    warnings = (
        [f"{when}: {dropped} rows outside the chosen items dropped"] if dropped else []
    )
    return _BucketRows(
        [row for _, row in ranked],
        warnings,
        bool(missing) and not folded,
        bool(missing) and folded,
    )


def series_frame(  # noqa: PLR0913 (the ranking, the buckets and the request)
    ranking: SummaryRows,
    buckets: Sequence[tuple[Bucket, SummaryRows]],
    view: DegradationViewBy,
    *,
    chosen: ChosenItems,
    zero_columns: frozenset[str],
    grid: BucketGrid,
    ctx: InsightsContext,
) -> Frame:
    """One row per bucket and chosen item, zero-filled where the VCO sent none."""
    key = VIEW_KEY[view]
    rows: list[dict[str, object]] = []
    bucket_warnings: list[str] = []
    limit_warnings: list[str] = []
    filled = folded = False
    for span, summary in buckets:
        found = _bucket_rows(span, summary, key, chosen, zero_columns)
        rows.extend(found.rows)
        bucket_warnings.extend(summary.warnings)
        limit_warnings.extend(found.warnings)
        filled = filled or found.zero_filled
        folded = folded or found.folded
    warnings = [
        *([INTERVAL_WIDENED] if grid.widened else []),
        *([INTERVAL_CUT] if grid.cut else []),
        *ranking.warnings,
        *chosen.warnings,
        *bucket_warnings,
        *([NARROWED.format(key=key, count=len(chosen.rows))] if buckets else []),
        *limit_warnings,
        *([FOLDED] if folded else []),
        *([ZERO_FILLED] if filled else []),
    ]
    output = bucket_series(ranking.output)
    return declared_frame(
        rows,
        output.columns,
        kind="series",
        entity=output.entity,
        grain=["ts", *ranking.grain],
        enterprise_id=ctx.enterprise_id,
        interval_start=grid.start,
        interval_end=grid.end,
        bucket_s=int(grid.bucket.total_seconds()),
        source=ctx.source,
        filters=ctx.filters,
        others=ranking.others,
        warnings=list(dict.fromkeys(warnings)),
    )
