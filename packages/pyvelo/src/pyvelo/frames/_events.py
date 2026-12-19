"""Event frames: one row per VCO event over a query window."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

import polars as pl

from pyvelo.frames._collect import applied_filter, truncated_warning
from pyvelo.frames._inventory import attr, plain
from pyvelo.frames._time import interval_end
from pyvelo.frames.columns import UTC_TIMESTAMP, Col, Output, declared_frame
from pyvelo.frames.id_columns import (
    EDGE_ID,
    EDGE_NAME,
    ENTERPRISE_ID,
    ENTERPRISE_NAME,
    EVENT_ID,
    EVENT_LOGICAL_ID,
    SEGMENT_NAME,
)
from pyvelo.frames.meta import ENTITY_KEYS, ColumnMeta

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.client._event_slices import EnterpriseEvents
    from pyvelo.client.paged import TruncationReason
    from pyvelo.client.schemas.event import GetEnterpriseEventsItem
    from pyvelo.core import ApiInterval
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import AppliedFilter, Source


def _dimension(name: str, description: str) -> Col:
    meta = ColumnMeta(name=name, role="dimension", agg="none", description=description)
    return Col(meta, pl.Utf8)


EVENT_COLUMNS: Final[tuple[Col, ...]] = (
    EVENT_LOGICAL_ID,
    Col(
        ColumnMeta(
            name="ts",
            role="time",
            agg="none",
            description="When the event occurred on the edge.",
        ),
        UTC_TIMESTAMP,
    ),
    EVENT_ID,
    ENTERPRISE_ID,
    ENTERPRISE_NAME,
    EDGE_ID,
    EDGE_NAME,
    SEGMENT_NAME,
    _dimension("event", "The event type, such as EDGE_DOWN."),
    _dimension("category", "The event category, such as SYSTEM."),
    _dimension("severity", "The event severity, such as WARNING."),
    attr("message", pl.Utf8, "The event's human-readable summary."),
    attr("detail", pl.Utf8, "The event's details, as JSON text."),
    attr("enterprise_username", pl.Utf8, "The user the event is attributed to."),
    attr("created", UTC_TIMESTAMP, "When the VCO recorded the event."),
)


EVENTS: Final = Output("event", EVENT_COLUMNS)


def _text(value: object) -> object:
    return None if value == "" else plain(value)


def _event_row(
    item: GetEnterpriseEventsItem, enterprise_id: int | None
) -> dict[str, object]:
    return {
        "event_logical_id": plain(item.logical_id),
        "ts": item.event_time,
        "event_id": plain(item.id_),
        "enterprise_id": enterprise_id,
        "enterprise_name": _text(item.enterprise_name),
        "edge_id": plain(item.edge_id),
        "edge_name": plain(item.edge_name),
        "segment_name": plain(item.segment_name),
        "event": plain(item.event),
        "category": plain(item.category),
        "severity": plain(item.severity),
        "message": item.message,
        "detail": item.detail,
        "enterprise_username": plain(item.enterprise_username),
        "created": item.created,
    }


def events_frame(  # noqa: PLR0913 (one keyword per frame field)
    items: Sequence[GetEnterpriseEventsItem],
    *,
    enterprise_id: int | None,
    interval: ApiInterval,
    source: Source,
    warnings: Sequence[str],
    filters: AppliedFilter | None,
) -> Frame:
    """One row per event in VCO order; *interval* is the window asked for."""
    end = interval_end(interval)
    return declared_frame(
        [_event_row(item, enterprise_id) for item in items],
        EVENTS.columns,
        kind="events",
        entity=EVENTS.entity,
        grain=list(ENTITY_KEYS[EVENTS.entity]),
        enterprise_id=enterprise_id,
        interval_start=interval.start,
        interval_end=end,
        source=source,
        warnings=list(warnings),
        filters=filters,
    )


def event_read_warnings(result: EnterpriseEvents, max_items: int | None) -> list[str]:
    """Where *max_items* cut *result*, then each time range not checked complete."""
    cut = (
        []
        if result.stopped_at is None or max_items is None
        else [
            (
                f"{truncated_warning(max_items)}; the last event kept is from "
                f"{result.stopped_at.isoformat()}"
            )
        ]
    )
    return [*cut, *dict.fromkeys(part.text for part in result.unresolved)]


def _event_read_cut(result: EnterpriseEvents) -> TruncationReason | None:
    if result.stopped_at is not None:
        return "max_items"
    return "unverified" if result.unresolved else None


def event_read_filter(result: EnterpriseEvents) -> AppliedFilter:
    """The frame's record of where *result*'s filter went and how far it read."""
    return applied_filter(
        result.filter_report,
        scanned=result.scanned,
        matched=len(result.rows),
        reason=_event_read_cut(result),
    )
