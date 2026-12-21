"""The link insights series frame: one row per bucket and chosen item."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, NamedTuple

from pyvelo.frames._buckets import bucket_cells, bucket_series, bucket_series_frame
from pyvelo.frames._link_insights import (
    COUNT_COLUMNS,
    VIEWS,
    ZERO_UUID,
)
from pyvelo.frames.columns import Col, Output

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pyvelo.client.enums.monitoring import DegradationViewBy
    from pyvelo.frames._buckets import Bucket, BucketGrid
    from pyvelo.frames._link_insights import InsightsContext, SummaryRows
    from pyvelo.frames.frame import Frame

BUCKET_ROW_LIMIT: Final = 100
MAX_LIMIT: Final = BUCKET_ROW_LIMIT - 1
FOLDED: Final = "a bucket's Others row may hold chosen items; their rows there are null"
NARROWED: Final = "each bucket read only the chosen items, by {key} in {count} values"
ZERO_FILLED: Final = "a zero means the VCO recorded none; it sends no row for that"

__all__ = [
    "BUCKET_ROW_LIMIT",
    "FOLDED",
    "MAX_LIMIT",
    "NARROWED",
    "ZERO_FILLED",
    "ChosenItems",
    "chosen_items",
    "insights_series",
    "series_frame",
]


def _labels(row: Mapping[str, object], view: DegradationViewBy) -> str:
    names = [
        str(row[c]) for c in VIEWS[view].label_columns if row.get(c) not in (None, "")
    ]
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
    key = VIEWS[view].key_column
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


def insights_series(summary: Output) -> Output:
    """The output of a link insights *summary* per bucket; its counts do not sum."""
    return bucket_series(
        Output(summary.entity, tuple(map(_series_column, summary.columns)))
    )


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
    times = bucket_cells(bucket)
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
    key = VIEWS[view].key_column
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
        *ranking.warnings,
        *chosen.warnings,
        *bucket_warnings,
        *([NARROWED.format(key=key, count=len(chosen.rows))] if buckets else []),
        *limit_warnings,
        *([FOLDED] if folded else []),
        *([ZERO_FILLED] if filled else []),
    ]
    return bucket_series_frame(
        rows,
        insights_series(ranking.output),
        grid=grid,
        keys=ranking.grain,
        enterprise_id=ctx.enterprise_id,
        source=ctx.source,
        filters=ctx.filters,
        others=ranking.others,
        warnings=warnings,
    )
