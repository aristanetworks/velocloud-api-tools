import importlib
import pkgutil
from datetime import UTC, datetime
from types import MappingProxyType
from typing import get_args

import polars as pl
import pytest
import pyvelo.frames
from pyvelo.frames import (
    ColumnMeta,
    Display,
    Facets,
    Frame,
    FrameMeta,
    Source,
    display_names,
)
from pyvelo.frames.columns import Col, declared_frame
from pyvelo.frames.display_names import (
    FACET_NAMES,
    METRIC_NAMES,
    display_for,
    uses_fallback,
    with_stat_display,
)
from pyvelo.frames.id_columns import EDGE_ID, EDGE_NAME
from pyvelo.frames.meta import Direction, Severity, Stage

T0 = datetime(2026, 1, 1, tzinfo=UTC)
T1 = datetime(2026, 1, 2, tzinfo=UTC)
BYTES_RX = Col(
    ColumnMeta(
        name="bytes_rx",
        role="measure",
        unit="bytes",
        agg="sum",
        metric="bytes",
        facets=Facets(direction="rx"),
    ),
    pl.Int64,
)


@pytest.mark.parametrize(
    ("facets", "suffix"),
    [
        (Facets(), ""),
        (Facets(direction="rx"), " · received"),
        (Facets(direction="tx"), " · sent"),
        (Facets(stage="before"), " · before"),
        (Facets(stage="after", severity="critical"), " · after · critical"),
        (Facets(severity="total"), " · total"),
        (
            Facets(stage="before", severity="fair", direction="tx"),
            " · before · fair · sent",
        ),
    ],
)
def test_measure_name_is_metric_then_facets_in_fixed_order(
    facets: Facets, suffix: str
) -> None:
    meta = ColumnMeta(
        name="x", role="measure", unit="count", metric="degradation_min", facets=facets
    )
    assert display_for(meta).name == METRIC_NAMES["degradation_min"] + suffix


def test_anchor_names() -> None:
    assert METRIC_NAMES["degradation_min"] == "Degradation"
    assert METRIC_NAMES["bytes"] == "Bytes"
    meta = ColumnMeta(name="num_degraded_links", role="measure", unit="count")
    assert display_for(meta).name == "Degraded links"


def test_plain_columns_use_the_column_table() -> None:
    assert display_for(ColumnMeta(name="edge_id", role="id")).name == "Edge ID"
    assert display_for(ColumnMeta(name="edge_name", role="label")).name == "Edge"
    assert display_for(ColumnMeta(name="ts", role="time")).name == "Time"


def test_unknown_key_is_humanised() -> None:
    meta = ColumnMeta(name="made_up_thing", role="attribute")
    assert uses_fallback(meta)
    assert display_for(meta).name == "Made up thing"


def _edge_frame(rows: list[dict[str, object]], columns: list[Col]) -> Frame:
    return declared_frame(
        rows,
        columns,
        kind="totals",
        entity="edge",
        grain=[],
        interval_start=T0,
        interval_end=T1,
        source=Source(method="m", params={}),
        vantage={"entity": "edge", "column": "edge_id"},
    )


def test_declared_frame_names_every_column_even_with_no_rows() -> None:
    frame = _edge_frame([], [EDGE_ID, EDGE_NAME, BYTES_RX])
    assert frame.meta is not None
    assert [c.display for c in frame.meta.columns] == [
        Display(name="Edge ID"),
        Display(name="Edge"),
        Display(name="Bytes · received"),
    ]


def test_declared_frame_keeps_a_given_display() -> None:
    custom = Col(
        ColumnMeta(name="edge_name", role="label", display=Display(name="Custom")),
        pl.Utf8,
    )
    frame = _edge_frame([], [EDGE_ID, custom])
    assert frame.meta is not None
    assert frame.meta.column("edge_name").display == Display(name="Custom")


def test_group_by_names_function_columns_after_their_source() -> None:
    frame = _edge_frame(
        [{"edge_id": 1, "edge_name": "a", "bytes_rx": 5}],
        [EDGE_ID, EDGE_NAME, BYTES_RX],
    )
    grouped = frame.group_by("edge_name").agg(sum_="bytes_rx", count="n")
    assert grouped.meta is not None
    assert grouped.meta.column("bytes_rx_sum").display == Display(
        name="Bytes · received · sum"
    )
    assert grouped.meta.column("n").display is None
    assert grouped.meta.column("edge_name").display == Display(name="Edge")


def test_stat_display_extends_the_display_the_column_carries() -> None:
    meta = ColumnMeta(
        name="x_min", role="measure", stat="min", display=Display(name="Custom")
    )
    assert with_stat_display(meta).display == Display(name="Custom · min")


def test_group_by_on_columns_without_display_gives_none() -> None:
    meta = FrameMeta(
        kind="totals",
        entity="edge",
        grain=[],
        interval_start=T0,
        interval_end=T1,
        source=Source(method="m", params={}),
        columns=[
            ColumnMeta(name="edge_name", role="label"),
            ColumnMeta(name="n_events", role="measure", unit="count", agg="sum"),
        ],
    )
    frame = Frame.from_polars(pl.DataFrame({"edge_name": ["a"], "n_events": [3]}), meta)
    grouped = frame.group_by("edge_name").agg(sum_="n_events")
    assert grouped.meta is not None
    assert grouped.meta.column("n_events_sum").display is None


def _walk(value: object, depth: int, found: dict[str, ColumnMeta]) -> None:
    if isinstance(value, Col):
        found[value.meta.model_dump_json()] = value.meta
    elif isinstance(value, ColumnMeta):
        found[value.model_dump_json()] = value
    elif depth > 0 and isinstance(value, dict):
        for v in value.values():  # pyright: ignore[reportUnknownVariableType]
            _walk(v, depth - 1, found)
    elif depth > 0 and isinstance(value, list | tuple):
        for v in value:  # pyright: ignore[reportUnknownVariableType]
            _walk(v, depth - 1, found)


def _declared_columns() -> list[ColumnMeta]:
    found: dict[str, ColumnMeta] = {}
    for info in pkgutil.iter_modules(pyvelo.frames.__path__, "pyvelo.frames."):
        module = importlib.import_module(info.name)
        for value in vars(module).values():
            _walk(value, 3, found)
    return list(found.values())


def test_every_declared_column_has_a_short_name() -> None:
    columns = _declared_columns()
    assert len(columns) >= 100
    long = {
        c.name: display_for(c).name for c in columns if len(display_for(c).name) > 40
    }
    assert long == {}
    assert all(display_for(c).name for c in columns)


FALLBACKS: list[str] = []


def test_declared_columns_that_fall_back_are_pinned() -> None:
    assert (
        sorted({c.name for c in _declared_columns() if uses_fallback(c)}) == FALLBACKS
    )


def test_every_facet_value_has_a_name() -> None:
    values = {v for t in (Stage, Severity, Direction) for v in get_args(t.__value__)}
    assert values == FACET_NAMES.keys()


def test_a_facet_without_a_name_shows_its_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(display_names, "FACET_NAMES", MappingProxyType({}))
    assert display_for(BYTES_RX.meta).name == "Bytes · rx"
