"""The link insights series frame: one row per bucket and chosen item."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

from pyvelo.client.enums.monitoring import DegradationViewBy
from pyvelo.frames._buckets import INTERVAL_CUT, INTERVAL_WIDENED
from pyvelo.frames._inventory import UTC_TIMESTAMP, attr
from pyvelo.frames._link_insights import COUNT_COLUMNS, VIEW_KEY, ZERO_UUID
from pyvelo.frames.columns import Col, declared_frame
from pyvelo.frames.meta import ColumnMeta

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from datetime import timedelta

    from pyvelo.frames._buckets import Bucket, BucketGrid
    from pyvelo.frames._link_insights import InsightsContext, SummaryRows
    from pyvelo.frames.frame import Frame

SERIES_IN_FLIGHT: Final = 2
BUCKET_ROW_LIMIT: Final = 100
MAX_LIMIT: Final = BUCKET_ROW_LIMIT - 1
FOLDED: Final = "a bucket's Others row may hold chosen items; their rows there are null"
ZERO_FILLED: Final = "a zero means the VCO recorded none; it sends no row for that"

BUCKET_START: Final = Col(
    ColumnMeta(name="ts", role="time", agg="none", description="The bucket's start."),
    UTC_TIMESTAMP,
)
BUCKET_END: Final = attr(
    "bucket_end",
    UTC_TIMESTAMP,
    "The bucket's end; shorter than the bucket"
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
    "SERIES_IN_FLIGHT",
    "ZERO_FILLED",
    "chosen_keys",
    "series_frame",
]


def _labels(row: Mapping[str, object], view: DegradationViewBy) -> str:
    names = [str(row[c]) for c in _LABELS[view] if row.get(c) not in (None, "")]
    return "/".join(names) or "(unnamed)"


def chosen_keys(
    ranking: SummaryRows, view: DegradationViewBy
) -> tuple[list[str], list[str]]:
    """The ranking's distinct filter keys in order, and a warning per keyless item."""
    key = VIEW_KEY[view]
    keys: dict[str, None] = {}
    warnings: list[str] = []
    for row in ranking.rows:
        value = row.get(key)
        if not isinstance(value, str) or value in ("", ZERO_UUID):
            warnings.append(
                f"{view.value} {_labels(row, view)} left out:"
                " the VCO gave it no key to filter on"
            )
        else:
            keys.setdefault(value)
    return list(keys), warnings


def _series_column(col: Col) -> Col:
    if col.name not in COUNT_COLUMNS:
        return col
    return Col(col.meta.model_copy(update={"agg": "none"}), col.dtype)


def _zero_row(
    first: Mapping[str, object], columns: Sequence[Col], zero_columns: Sequence[str]
) -> dict[str, object]:
    return {
        c.name: (0 if c.name in zero_columns else None)
        if c.meta.role == "measure"
        else first.get(c.name)
        for c in columns
    }


def _bucket_rows(
    bucket: Bucket,
    summary: SummaryRows,
    key: str,
    first: Mapping[str, Mapping[str, object]],
    zero_columns: Sequence[str],
) -> tuple[list[dict[str, object]], list[str], bool]:
    when = f"bucket {bucket.start:%Y-%m-%dT%H:%MZ}"
    times = {"ts": bucket.start, "bucket_end": bucket.end}
    ranks = {k: n for n, k in enumerate(first)}
    ranked: list[tuple[int, dict[str, object]]] = []
    seen: set[str] = set()
    dropped = 0
    for row in summary.rows:
        value = row.get(key)
        if not isinstance(value, str) or value not in first:
            dropped += 1
            continue
        seen.add(value)
        ranked.append((ranks[value], {**row, **times, "rank": first[value]["rank"]}))
    missing = [k for k in first if k not in seen]
    folded = summary.others is not None
    for k in missing:
        zero = _zero_row(first[k], summary.columns, () if folded else zero_columns)
        ranked.append((ranks[k], {**zero, **times}))
    ranked.sort(key=lambda pair: pair[0])
    warnings: list[str] = []
    if dropped:
        warnings.append(f"{when}: {dropped} rows outside the chosen items dropped")
    if folded and missing:
        warnings.append(FOLDED)
    return [row for _, row in ranked], warnings, bool(missing) and not folded


def series_frame(  # noqa: PLR0913 (the ranking, the buckets and the request)
    ranking: SummaryRows,
    buckets: Sequence[tuple[Bucket, SummaryRows]],
    view: DegradationViewBy,
    *,
    zero_columns: Sequence[str],
    grid: BucketGrid,
    bucket: timedelta,
    ctx: InsightsContext,
) -> Frame:
    """One row per bucket and chosen item, zero-filled where the VCO sent none."""
    key = VIEW_KEY[view]
    keys, key_warnings = chosen_keys(ranking, view)
    first: dict[str, Mapping[str, object]] = {}
    for row in ranking.rows:
        value = row.get(key)
        if isinstance(value, str) and value in keys:
            first.setdefault(value, row)
    rows: list[dict[str, object]] = []
    bucket_warnings: list[str] = []
    limit_warnings: list[str] = []
    filled = False
    for span, summary in sorted(buckets, key=lambda pair: pair[0].start):
        found, warnings, zeroed = _bucket_rows(span, summary, key, first, zero_columns)
        rows.extend(found)
        bucket_warnings.extend(summary.warnings)
        limit_warnings.extend(warnings)
        filled = filled or zeroed
    warnings = [
        *([INTERVAL_WIDENED] if grid.widened else []),
        *([INTERVAL_CUT] if grid.cut else []),
        *ranking.warnings,
        *key_warnings,
        *bucket_warnings,
        *(w for w in limit_warnings if w != FOLDED),
        *([FOLDED] if FOLDED in limit_warnings else []),
        *([ZERO_FILLED] if filled else []),
    ]
    return declared_frame(
        rows,
        [BUCKET_START, BUCKET_END, *(_series_column(c) for c in ranking.columns)],
        kind="series",
        entity=view.value,
        grain=["ts", *ranking.grain],
        enterprise_id=ctx.enterprise_id,
        interval_start=grid.start,
        interval_end=grid.end,
        bucket_s=int(bucket.total_seconds()),
        source=ctx.source,
        filters=ctx.filters,
        others=ranking.others,
        warnings=list(dict.fromkeys(warnings)),
    )
