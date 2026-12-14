from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING, Final

import polars as pl

from pyvelo.client.schemas.firewall_log import REPLY_FORM_NOTES
from pyvelo.frames._collect import applied_filter
from pyvelo.frames._time import interval_end
from pyvelo.frames.columns import UTC_TIMESTAMP, Col, declared_frame
from pyvelo.frames.meta import ColumnMeta

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.client.filters.report import FilterReport
    from pyvelo.client.schemas.firewall_log import FirewallLogEntry
    from pyvelo.core import ApiInterval
    from pyvelo.core.filters import Filter
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import Agg, Source, Unit


def _attribute(name: str, dtype: pl.DataType | type[pl.DataType], text: str) -> Col:
    return Col(
        ColumnMeta(name=name, role="attribute", agg="none", description=text), dtype
    )


def _facet(name: str, text: str) -> Col:
    return Col(
        ColumnMeta(name=name, role="dimension", agg="none", description=text), pl.Int64
    )


def _measure(name: str, unit: Unit, agg: Agg, text: str) -> Col:
    meta = ColumnMeta(name=name, role="measure", unit=unit, agg=agg, description=text)
    return Col(meta, pl.Int64)


FIREWALL_LOG_COLUMNS: Final = (
    Col(
        ColumnMeta(
            name="timestamp",
            role="time",
            agg="none",
            description="When the entry was logged.",
        ),
        UTC_TIMESTAMP,
    ),
    _attribute("session_id", pl.Int64, "The session the entry belongs to."),
    _attribute("action_taken", pl.Utf8, "What the firewall did with the session."),
    _attribute("severity", pl.Utf8, "How severe the entry is."),
    _attribute("engine_types", pl.List(pl.Utf8), "Security engines that acted."),
    _attribute("url_category_action", pl.Utf8, "The URL category filter's action."),
    _attribute("url_reputation_action", pl.Utf8, "The URL reputation filter's action."),
    _attribute("malicious_ip_action", pl.Utf8, "The malicious IP filter's action."),
    _attribute("url_reputation", pl.Utf8, "The URL's reputation band."),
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
    _attribute("url_categories", pl.List(pl.Int64), "The URL's category IDs."),
    _attribute("ip_categories", pl.List(pl.Int64), "The IP's category IDs."),
    _attribute("rule_id", pl.Utf8, "The rule that matched."),
    _attribute("rule_version", pl.Int64, "The rule's version."),
    _attribute("firewall_log_version", pl.Int64, "The log entry's format version."),
    _attribute("firewall_policy_name", pl.Utf8, "The firewall policy applied."),
    _attribute("segment_logical_id", pl.Utf8, "The segment's logical ID."),
    _attribute("segment_name", pl.Utf8, "The segment's name."),
    _attribute("edge_logical_id", pl.Utf8, "The edge's logical ID."),
    _attribute("edge_name", pl.Utf8, "The edge's name."),
    _attribute("input_interface", pl.Utf8, "The interface the traffic came in on."),
    _attribute("source_ip", pl.Utf8, "The source IP address."),
    _facet("source_port", "The source port."),
    _attribute("destination_ip", pl.Utf8, "The destination IP address."),
    _facet("destination_port", "The destination port."),
    _attribute("destination", pl.Utf8, "The destination as logged."),
    _attribute("domain_name", pl.Utf8, "The destination domain name."),
    _attribute("url", pl.Utf8, "The URL requested."),
    _attribute("extension_header", pl.Utf8, "The extension header."),
    _attribute("application", pl.Utf8, "The application."),
    _facet("protocol", "The IP protocol number."),
    _attribute("close_reason", pl.Utf8, "Why the session closed."),
    _attribute("verdict", pl.Utf8, "The verdict."),
    _measure("session_duration_secs", "s", "none", "How long the session lasted."),
    _measure("bytes_sent", "bytes", "sum", "Bytes sent in the session."),
    _measure("bytes_received", "bytes", "sum", "Bytes received in the session."),
    _attribute("signature", pl.Utf8, "The IDPS signature's name."),
    _attribute("signature_id", pl.Int64, "The IDPS signature's ID."),
    _attribute("category", pl.Utf8, "The signature's category."),
    _attribute("attack_source", pl.Utf8, "The attack's source."),
    _attribute("attack_target", pl.Utf8, "The attack's target."),
    _attribute("ids_alert", pl.Int64, "Whether the IDS alerted."),
    _attribute("ips_alert", pl.Int64, "Whether the IPS alerted."),
)

_TRUNCATED: Final = "truncated at max_items"
_FORM_OF_NOTE: Final = {note: form for form, note in REPLY_FORM_NOTES.items()}


def _cell(value: object) -> object:
    if isinstance(value, tuple):
        return [_cell(v) for v in value]  # pyright: ignore[reportUnknownVariableType] (tuple of labels or ints)
    return value.value if isinstance(value, StrEnum) else value


def _row(entry: FirewallLogEntry) -> dict[str, object]:
    return {c.name: _cell(getattr(entry, c.name)) for c in FIREWALL_LOG_COLUMNS}


def firewall_log_frame(  # noqa: PLR0913 (one keyword per frame field)
    entries: Sequence[FirewallLogEntry],
    *,
    interval: ApiInterval,
    filters: Filter | None,
    report: FilterReport | None,
    truncated: bool,
    source: Source,
    enterprise_id: int | None = None,
) -> Frame:
    """One row per firewall log entry, newest first, from either reply form."""
    notes = () if report is None else report.notes
    forms = [_FORM_OF_NOTE[n] for n in notes if n in _FORM_OF_NOTE]
    ordered = sorted(entries, key=lambda e: e.timestamp, reverse=True)
    applied = applied_filter(report) if filters is not None else None
    return declared_frame(
        [_row(e) for e in ordered],
        FIREWALL_LOG_COLUMNS,
        kind="firewall_log",
        entity="firewall log entry",
        grain=[],
        enterprise_id=enterprise_id,
        interval_start=interval.start,
        interval_end=interval_end(interval),
        source=source,
        warnings=[_TRUNCATED] if truncated else [],
        reply_form=forms[0] if forms else None,
        filters=applied,
    )
