from datetime import UTC, datetime, timedelta
from typing import Any

import polars as pl
import pytest
from firewall_search import HIT_REPLY_PAGE, ROW_REPLY_PAGE
from pyvelo.client.filters.report import FilterReport
from pyvelo.client.filters.spec import FilterError
from pyvelo.client.schemas.firewall_log import FirewallLogEntry
from pyvelo.client.schemas.search import SearchRow
from pyvelo.core import ApiInterval
from pyvelo.core.filters import F
from pyvelo.frames._firewall_log import FIREWALL_LOG_COLUMNS, firewall_log_frame
from pyvelo.frames.meta import FrameMeta, Source

START = datetime(2026, 1, 1, tzinfo=UTC)
INTERVAL = ApiInterval(start=START, end=START + timedelta(hours=1))
SOURCE = Source(method="get_firewall_logs", params={})
HIT_NOTES = ("served by hit replies", "rows arrive newest first", "kept a while")
ROW_NOTES = ("served by row replies", "rows arrive oldest first", "kept a while")


def _hit_entries() -> list[FirewallLogEntry]:
    return [
        FirewallLogEntry.of(SearchRow.model_validate(row), "hit")
        for row in HIT_REPLY_PAGE["data"]
    ]


def _row_entries() -> list[FirewallLogEntry]:
    return [
        FirewallLogEntry.of(SearchRow.model_validate(row), "row")
        for row in ROW_REPLY_PAGE["data"]
    ]


def _frame(
    entries: list[FirewallLogEntry],
    *,
    notes: tuple[str, ...] = HIT_NOTES,
    filters: Any = None,
    truncated: bool = False,
) -> Any:
    report = FilterReport(sent=(), local=(), notes=notes)
    return firewall_log_frame(
        entries,
        interval=INTERVAL,
        filters=filters,
        report=report,
        truncated=truncated,
        source=SOURCE,
    )


def _meta(frame: Any) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


def _schema(frame: Any) -> dict[str, pl.DataType]:
    return dict(frame.to_polars().schema)


def test_both_reply_forms_give_the_same_columns_and_dtypes() -> None:
    from_hits = _frame(_hit_entries())
    from_rows = _frame(_row_entries(), notes=ROW_NOTES)

    assert list(_schema(from_hits)) == [c.name for c in FIREWALL_LOG_COLUMNS]
    assert _schema(from_hits) == _schema(from_rows)
    assert next(iter(_schema(from_hits))) == "timestamp"
    assert "search_id" not in _schema(from_hits)


def test_rows_are_newest_first_whatever_order_the_entries_arrive_in() -> None:
    oldest_first = list(reversed(_hit_entries()))

    frame = _frame(oldest_first, notes=ROW_NOTES)

    stamps = frame.to_polars()["timestamp"].to_list()
    assert stamps == sorted(stamps, reverse=True)
    assert len(stamps) == 3


def test_the_frame_is_a_firewall_log_with_the_interval_and_source() -> None:
    frame = _frame(_hit_entries())

    assert _meta(frame).kind == "firewall_log"
    assert _meta(frame).entity == "firewall log entry"
    assert _meta(frame).grain == []
    assert _meta(frame).interval_start == START
    assert _meta(frame).interval_end == START + timedelta(hours=1)
    assert _meta(frame).filters is None
    assert _meta(frame).warnings == []


@pytest.mark.parametrize(
    ("notes", "form"),
    [(HIT_NOTES, "hit"), (ROW_NOTES, "row"), ((), None)],
)
def test_the_meta_records_the_reply_form_from_the_report_notes(
    notes: tuple[str, ...], form: str | None
) -> None:
    assert _frame(_hit_entries(), notes=notes).meta.reply_form == form


def test_no_report_records_no_reply_form() -> None:
    frame = firewall_log_frame(
        _hit_entries(),
        interval=INTERVAL,
        filters=None,
        report=None,
        truncated=False,
        source=SOURCE,
    )

    assert _meta(frame).reply_form is None


def test_an_empty_read_is_an_empty_frame_with_every_column() -> None:
    frame = _frame([])

    assert frame.to_polars().height == 0
    assert list(_schema(frame)) == [c.name for c in FIREWALL_LOG_COLUMNS]
    assert _schema(frame) == _schema(_frame(_hit_entries()))
    assert [c.name for c in _meta(frame).columns] == [
        c.name for c in FIREWALL_LOG_COLUMNS
    ]


def test_a_truncated_read_carries_the_truncation_warning() -> None:
    assert _frame(_hit_entries(), truncated=True).meta.warnings == [
        "truncated at max_items"
    ]


def test_a_filter_is_recorded_as_the_report_applied_it() -> None:
    report = FilterReport(sent=(F.session_id == 1,), local=(), notes=HIT_NOTES)

    frame = firewall_log_frame(
        _hit_entries(),
        interval=INTERVAL,
        filters=F.session_id == 1,
        report=report,
        truncated=False,
        source=SOURCE,
    )

    applied = _meta(frame).filters
    assert applied is not None
    assert applied.sent == [F.session_id == 1]


def test_labels_are_text_lists_are_lists_and_units_are_declared() -> None:
    frame = _frame(_hit_entries())
    schema = _schema(frame)

    assert schema["action_taken"] == pl.Utf8
    assert schema["engine_types"] == pl.List(pl.Utf8)
    assert schema["url_categories"] == pl.List(pl.Int64)
    assert schema["ip_categories"] == pl.List(pl.Int64)
    assert _meta(frame).column("bytes_sent").unit == "bytes"
    assert _meta(frame).column("session_duration_secs").unit == "s"
    assert _meta(frame).column("destination_port").role == "dimension"
    assert _meta(frame).column("edge_name").role == "attribute"
    row = frame.to_polars().row(0, named=True)
    assert row["engine_types"] == ["URL_REPUTATION", "URL_CATEGORY"]
    assert row["url_categories"] == [11]


def test_a_filter_on_a_list_column_is_refused_not_a_crash() -> None:
    frame = _frame(_hit_entries())

    with pytest.raises(FilterError, match="engine_types"):
        frame.filter(F.engine_types.in_(["IDPS"]))


def test_a_filter_on_a_text_column_keeps_the_matching_rows() -> None:
    frame = _frame(_hit_entries())

    kept = frame.filter(F.edge_name == "edge-a")

    assert kept.to_polars().height == frame.to_polars().height


def test_grouping_a_firewall_log_makes_totals() -> None:
    grouped = _frame(_hit_entries()).group_by("edge_name").agg(sum_="bytes_sent")

    assert _meta(grouped).kind == "totals"
