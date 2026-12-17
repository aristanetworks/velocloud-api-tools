from __future__ import annotations

from typing import TYPE_CHECKING, Final

import polars as pl

from pyvelo.client.schemas.firewall_log import REPLY_FORM_NOTES
from pyvelo.frames._inventory import attr, plain
from pyvelo.frames._time import interval_end
from pyvelo.frames.columns import UTC_TIMESTAMP, Col, Output, declared_frame
from pyvelo.frames.id_columns import (
    DEST_IP,
    DEST_PORT,
    EDGE_LOGICAL_ID,
    EDGE_NAME,
    SEGMENT_LOGICAL_ID,
    SEGMENT_NAME,
    SOURCE_IP,
)
from pyvelo.frames.meta import ColumnMeta

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pyvelo.client.filters.report import FilterReport
    from pyvelo.client.schemas.firewall_log import FirewallLogEntry
    from pyvelo.client.schemas.search import ReplyForm
    from pyvelo.core import ApiInterval
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import Agg, AppliedFilter, Source, Unit

OLDEST_KEPT: Final = "row replies arrive oldest first, so the oldest entries were kept"


def _dimension(name: str, text: str) -> Col:
    return Col(
        ColumnMeta(name=name, role="dimension", agg="none", description=text), pl.Int64
    )


def _measure(name: str, unit: Unit, agg: Agg, text: str) -> Col:
    meta = ColumnMeta(name=name, role="measure", unit=unit, agg=agg, description=text)
    return Col(meta, pl.Int64)


FIREWALL_LOG_COLUMNS: Final = (
    Col(
        ColumnMeta(
            name="ts",
            role="time",
            agg="none",
            description="When the entry was logged.",
        ),
        UTC_TIMESTAMP,
    ),
    attr("session_id", pl.Int64, "The session the entry belongs to."),
    attr("action_taken", pl.Utf8, "What the firewall did with the session."),
    attr("severity", pl.Utf8, "How severe the entry is."),
    attr("engine_types", pl.List(pl.Utf8), "Security engines that acted."),
    attr("url_category_action", pl.Utf8, "The URL category filter's action."),
    attr("url_reputation_action", pl.Utf8, "The URL reputation filter's action."),
    attr("malicious_ip_action", pl.Utf8, "The malicious IP filter's action."),
    attr("url_reputation", pl.Utf8, "The URL's reputation band."),
    Col(
        ColumnMeta(
            name="url_reputation_score",
            role="measure",
            unit="score",
            agg="none",
            description="The raw URL reputation score.",
        ),
        pl.Int64,
    ),
    attr("url_categories", pl.List(pl.Int64), "The URL's category IDs."),
    attr("ip_categories", pl.List(pl.Int64), "The IP's category IDs."),
    attr("rule_id", pl.Utf8, "The rule that matched."),
    attr("rule_version", pl.Int64, "The rule's version."),
    attr("firewall_log_version", pl.Int64, "The log entry's format version."),
    attr("firewall_policy_name", pl.Utf8, "The firewall policy applied."),
    SEGMENT_LOGICAL_ID,
    SEGMENT_NAME,
    EDGE_LOGICAL_ID,
    EDGE_NAME,
    attr("input_interface", pl.Utf8, "The interface the traffic came in on."),
    SOURCE_IP,
    _dimension("source_port", "The source port."),
    DEST_IP,
    DEST_PORT,
    attr("destination", pl.Utf8, "The destination as logged."),
    attr("domain_name", pl.Utf8, "The destination domain name."),
    attr("url", pl.Utf8, "The URL requested."),
    attr("extension_header", pl.Utf8, "The extension header."),
    attr("application", pl.Utf8, "The application."),
    _dimension("protocol", "The IP protocol number."),
    attr("close_reason", pl.Utf8, "Why the session closed."),
    attr("verdict", pl.Utf8, "The verdict."),
    _measure("session_duration_secs", "s", "none", "How long the session lasted."),
    _measure("bytes_sent", "bytes", "sum", "Bytes sent in the session."),
    _measure("bytes_received", "bytes", "sum", "Bytes received in the session."),
    attr("signature", pl.Utf8, "The IDPS signature's name."),
    attr("signature_id", pl.Int64, "The IDPS signature's ID."),
    attr("category", pl.Utf8, "The signature's category."),
    attr("attack_source", pl.Utf8, "The attack's source."),
    attr("attack_target", pl.Utf8, "The attack's target."),
    attr("ids_alert", pl.Int64, "Whether the IDS alerted."),
    attr("ips_alert", pl.Int64, "Whether the IPS alerted."),
)

FIREWALL_LOG: Final = Output("firewall_log_entry", FIREWALL_LOG_COLUMNS)

_FORM_OF_NOTE: Final[Mapping[str, ReplyForm]] = {
    note: form for form, note in REPLY_FORM_NOTES.items()
}
_FIELD_OF: Final = {
    "ts": "timestamp",
    "dest_ip": "destination_ip",
    "dest_port": "destination_port",
}


def reply_form(report: FilterReport | None) -> ReplyForm | None:
    """The reply form *report*'s notes name, if any."""
    notes = () if report is None else report.notes
    return next((_FORM_OF_NOTE[n] for n in notes if n in _FORM_OF_NOTE), None)


def _cell(value: object) -> object:
    return [plain(v) for v in value] if isinstance(value, tuple) else plain(value)  # pyright: ignore[reportUnknownVariableType] (tuple of labels or ints)


def _row(entry: FirewallLogEntry) -> dict[str, object]:
    return {
        c.name: _cell(getattr(entry, _FIELD_OF.get(c.name, c.name)))
        for c in FIREWALL_LOG_COLUMNS
    }


def firewall_log_frame(  # noqa: PLR0913 (one keyword per frame field)
    entries: Sequence[FirewallLogEntry],
    *,
    interval: ApiInterval,
    filters: AppliedFilter | None,
    report: FilterReport | None,
    warnings: Sequence[str],
    source: Source,
    enterprise_id: int | None = None,
) -> Frame:
    """One row per firewall log entry, newest first, from either reply form."""
    ordered = sorted(entries, key=lambda e: e.timestamp, reverse=True)
    return declared_frame(
        [_row(e) for e in ordered],
        FIREWALL_LOG.columns,
        kind="firewall_log",
        entity=FIREWALL_LOG.entity,
        grain=[],
        enterprise_id=enterprise_id,
        interval_start=interval.start,
        interval_end=interval_end(interval),
        source=source,
        warnings=list(warnings),
        reply_form=reply_form(report),
        filters=filters,
    )
