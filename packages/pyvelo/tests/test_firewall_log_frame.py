from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Any, cast, final

import polars as pl
import pytest
from firewall_search import HIT_REPLY_PAGE, ROW_REPLY_PAGE
from pyvelo.client.filters.report import FilterReport
from pyvelo.client.filters.spec import FilterError
from pyvelo.client.paged import Collected, Paged, ReadRecord
from pyvelo.client.schemas.firewall_log import FirewallLogEntry, GetFirewallLogs
from pyvelo.client.schemas.search import SearchRow
from pyvelo.core import ApiInterval
from pyvelo.core.envelopes import PaginatedResult, PaginationMetadata
from pyvelo.core.filters import F
from pyvelo.frames._collect import collected_filter, cut_warnings, scan_budget_warning
from pyvelo.frames._firewall_log import (
    FIREWALL_LOG_COLUMNS,
    OLDEST_KEPT,
    firewall_log_frame,
)
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import IRREGULAR, AppliedFilter, FrameMeta, Source
from pyvelo.frames.reader import FrameReader

START = datetime(2026, 1, 1, tzinfo=UTC)
INTERVAL = ApiInterval(start=START, end=START + timedelta(hours=1))
SOURCE = Source(method="collect_firewall_logs", params={})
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


def _oldest_first_row_entries(count: int) -> list[FirewallLogEntry]:
    source = ROW_REPLY_PAGE["data"][0]["_source"]
    return [
        FirewallLogEntry.of(
            SearchRow.model_validate(
                {"_source": source | {"timestamp": f"2026-01-01T00:00:0{s}Z"}}
            ),
            "row",
        )
        for s in range(count)
    ]


def _frame(
    entries: list[FirewallLogEntry],
    *,
    notes: tuple[str, ...] = HIT_NOTES,
    filters: AppliedFilter | None = None,
    warnings: tuple[str, ...] = (),
) -> Frame:
    report = FilterReport(sent=(), local=(), notes=notes)
    return firewall_log_frame(
        entries,
        interval=INTERVAL,
        filters=filters,
        report=report,
        warnings=warnings,
        source=SOURCE,
    )


def _meta(frame: Frame) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


def _schema(frame: Frame) -> dict[str, pl.DataType]:
    return dict(frame.to_polars().schema)


def test_both_reply_forms_give_the_same_columns_and_dtypes() -> None:
    from_hits = _frame(_hit_entries())
    from_rows = _frame(_row_entries(), notes=ROW_NOTES)

    assert list(_schema(from_hits)) == [c.name for c in FIREWALL_LOG_COLUMNS]
    assert _schema(from_hits) == _schema(from_rows)
    assert next(iter(_schema(from_hits))) == "ts"
    assert "search_id" not in _schema(from_hits)


def test_rows_are_newest_first_whatever_order_the_entries_arrive_in() -> None:
    oldest_first = list(reversed(_hit_entries()))

    frame = _frame(oldest_first, notes=ROW_NOTES)

    stamps = frame.to_polars()["ts"].to_list()
    assert stamps == sorted(stamps, reverse=True)
    assert len(stamps) == 3


def test_the_frame_is_a_firewall_log_with_the_interval_and_source() -> None:
    frame = _frame(_hit_entries())

    assert _meta(frame).kind == "firewall_log"
    assert _meta(frame).entity == "firewall_log_entry"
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
    assert _meta(_frame(_hit_entries(), notes=notes)).reply_form == form


def test_no_report_records_no_reply_form() -> None:
    frame = firewall_log_frame(
        _hit_entries(),
        interval=INTERVAL,
        filters=None,
        report=None,
        warnings=[],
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


def test_a_read_cut_by_max_items_is_marked_as_other_frame_reads_are() -> None:
    report = FilterReport(sent=(F.session_id == 1,), local=(), notes=HIT_NOTES)
    entries = _hit_entries()
    collected = Collected(
        entries, truncated=True, reason="max_items", scanned=7, matched=3
    )

    frame = _frame(
        entries,
        filters=collected_filter(report, collected),
        warnings=tuple(cut_warnings(collected, 3)),
    )

    meta = _meta(frame)
    assert meta.warnings == ["truncated at max_items=3"]
    assert meta.filters is not None
    assert meta.filters.sent == [F.session_id == 1]
    assert (meta.filters.scanned, meta.filters.matched) == (7, 3)
    assert meta.filters.truncated_reason == "max_items"


def test_a_scan_budget_stop_is_marked_with_its_warning() -> None:
    collected = Collected(
        _hit_entries(), truncated=True, reason="scan_budget", scanned=500, matched=3
    )

    frame = _frame(
        collected.items,
        filters=collected_filter(
            FilterReport(sent=(), local=(F.session_id == 1,), notes=HIT_NOTES),
            collected,
        ),
        warnings=tuple(cut_warnings(collected, 10)),
    )

    meta = _meta(frame)
    assert meta.warnings == [scan_budget_warning(500)]
    assert meta.filters is not None
    assert meta.filters.truncated_reason == "scan_budget"


def test_a_reply_form_on_another_kind_of_frame_is_refused() -> None:
    meta = _meta(_frame(_hit_entries()))

    with pytest.raises(ValueError, match="reply form"):
        FrameMeta.model_validate(meta.model_dump() | {"kind": "totals"})


def test_a_firewall_log_without_a_time_column_or_with_a_grain_is_refused() -> None:
    meta = _meta(_frame(_hit_entries())).model_dump()

    with pytest.raises(ValueError, match="kind"):
        FrameMeta.model_validate(meta | {"grain": ["session_id"]})
    with pytest.raises(ValueError, match="kind"):
        FrameMeta.model_validate(
            meta | {"columns": [c for c in meta["columns"] if c["name"] != "ts"]}
        )


def test_labels_are_text_lists_are_lists_and_units_are_declared() -> None:
    frame = _frame(_hit_entries())
    schema = _schema(frame)

    assert schema["action_taken"] == pl.Utf8
    assert schema["engine_types"] == pl.List(pl.Utf8)
    assert schema["url_categories"] == pl.List(pl.Int64)
    assert schema["ip_categories"] == pl.List(pl.Int64)
    assert _meta(frame).column("bytes_sent").unit == "bytes"
    assert _meta(frame).column("session_duration_secs").unit == "s"
    assert _meta(frame).column("dest_port").role == "dimension"
    assert _meta(frame).column("edge_name").role == "label"
    assert "destination_ip" not in schema
    row = frame.to_polars().row(0, named=True)
    assert row["engine_types"] == ["URL_REPUTATION", "URL_CATEGORY"]
    assert row["url_categories"] == [11]


def test_a_filter_on_a_list_column_is_refused_not_a_crash() -> None:
    frame = _frame(_hit_entries())

    with pytest.raises(FilterError, match="engine_types"):
        frame.filter(F.engine_types.in_(["IDPS"]))


def test_a_filter_on_a_text_column_keeps_the_matching_rows() -> None:
    frame = _frame(_hit_entries())
    first = frame.to_polars()["dest_ip"][0]

    kept = frame.filter(F.dest_ip == first)

    assert kept.to_polars()["dest_ip"].to_list() == [first] * kept.to_polars().height
    assert 0 < kept.to_polars().height < frame.to_polars().height


def test_grouping_a_firewall_log_makes_totals() -> None:
    grouped = _frame(_hit_entries()).group_by("edge_name").agg(sum_="bytes_sent")

    assert _meta(grouped).kind == "totals"


def test_grouping_a_firewall_log_drops_its_reply_form() -> None:
    grouped = _frame(_hit_entries()).group_by("edge_name").agg(sum_="bytes_sent")

    assert _meta(grouped).reply_form is None


def test_grouping_a_firewall_log_by_time_gives_an_irregular_series() -> None:
    grouped = _frame(_hit_entries()).group_by("ts").agg(sum_="bytes_sent")

    assert _meta(grouped).kind == "series"
    assert IRREGULAR in _meta(grouped).warnings


def test_a_read_short_of_its_count_warns_how_many_rows_could_not_be_read() -> None:
    report = FilterReport(sent=(F.session_id == 1,), local=(), notes=HIT_NOTES)
    collected = Collected(
        _hit_entries(),
        truncated=True,
        reason="short_of_count",
        scanned=3,
        matched=3,
        missing=4,
    )

    frame = _frame(
        collected.items,
        filters=collected_filter(report, collected),
        warnings=tuple(cut_warnings(collected, 10)),
    )

    meta = _meta(frame)
    assert meta.warnings == ["4 rows the VCO counted could not be read"]
    assert meta.filters is not None
    assert meta.filters.truncated_reason == "short_of_count"


def test_other_reasons_keep_their_warnings_whatever_is_missing() -> None:
    cut = Collected([], truncated=True, reason="max_items", missing=2)
    assert cut_warnings(cut, 5) == ["truncated at max_items=5"]
    assert cut_warnings(Collected([], truncated=False), 5) == []


@final
class _FakeClient:
    own_enterprise: int | None = None

    @property
    def firewall(self) -> "_FakeClient":
        return self

    def __init__(
        self,
        entries: list[FirewallLogEntry],
        notes: tuple[str, ...] = HIT_NOTES,
        missing: int = 0,
    ) -> None:
        self.entries = entries
        self.missing = missing
        self.notes = notes
        self.requests: list[GetFirewallLogs] = []
        self.filters: list[Any] = []

    def get_firewall_logs(
        self, request: GetFirewallLogs, *, filters: Any = None
    ) -> Paged[FirewallLogEntry]:
        self.requests.append(request)
        self.filters.append(filters)
        record = ReadRecord()

        async def fetch(_: Any) -> AsyncGenerator[PaginatedResult[FirewallLogEntry]]:
            record.filter_report = FilterReport(sent=(), local=(), notes=self.notes)
            record.missing = self.missing
            meta = PaginationMetadata(more=False)
            yield PaginatedResult.model_construct(metadata=meta, data=self.entries)

        return Paged(fetch, request).recorded(record)


def _reader(client: _FakeClient) -> FrameReader:
    return FrameReader(cast("Any", client), enterprise_id=7)


async def test_the_reader_passes_the_interval_and_filters_to_the_client() -> None:
    client = _FakeClient(_hit_entries())
    wanted = F.session_id == 1002

    frame = await _reader(client).collect_firewall_logs(INTERVAL, filters=wanted)

    assert client.requests[0].interval == INTERVAL
    assert client.requests[0].enterprise_id == 7
    assert client.filters == [wanted]
    assert _meta(frame).kind == "firewall_log"
    assert _meta(frame).interval_start == START
    assert _meta(frame).interval_end == START + timedelta(hours=1)
    assert _meta(frame).reply_form == "hit"
    assert _meta(frame).source.method == "collect_firewall_logs"
    assert _meta(frame).enterprise_id == 7


async def test_the_reader_marks_a_read_cut_by_max_items() -> None:
    client = _FakeClient(_hit_entries())

    frame = await _reader(client).collect_firewall_logs(INTERVAL, max_items=2)

    assert frame.to_polars().height == 2
    assert _meta(frame).warnings == ["truncated at max_items=2"]
    assert _meta(frame).filters is None


async def test_a_cut_read_of_row_replies_warns_that_it_kept_the_oldest() -> None:
    client = _FakeClient(_oldest_first_row_entries(3), notes=ROW_NOTES)

    frame = await _reader(client).collect_firewall_logs(INTERVAL, max_items=2)

    assert _meta(frame).warnings == ["truncated at max_items=2", OLDEST_KEPT]
    assert frame.to_polars()["ts"].to_list() == [
        START + timedelta(seconds=1),
        START,
    ]


async def test_an_uncut_read_of_row_replies_has_no_warning() -> None:
    client = _FakeClient(_oldest_first_row_entries(3), notes=ROW_NOTES)

    frame = await _reader(client).collect_firewall_logs(INTERVAL, max_items=3)

    assert _meta(frame).warnings == []
    assert _meta(frame).reply_form == "row"


async def test_the_reader_warns_of_a_read_short_of_its_count() -> None:
    client = _FakeClient(_hit_entries(), missing=2)

    frame = await _reader(client).collect_firewall_logs(
        INTERVAL, filters=F.session_id == 1002
    )

    assert _meta(frame).warnings == ["2 rows the VCO counted could not be read"]


async def test_a_short_read_of_row_replies_does_not_claim_the_oldest_were_kept() -> (
    None
):
    client = _FakeClient(_oldest_first_row_entries(3), notes=ROW_NOTES, missing=1)

    frame = await _reader(client).collect_firewall_logs(INTERVAL)

    assert _meta(frame).warnings == ["1 rows the VCO counted could not be read"]
