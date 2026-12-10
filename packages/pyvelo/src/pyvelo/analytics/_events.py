"""Event frames: one row per VCO event over a query window."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

import polars as pl
from pydantic import MISSING

from pyvelo.analytics._collect import truncated_warning
from pyvelo.analytics._inventory import UTC_TIMESTAMP, attr, plain
from pyvelo.analytics._time import utc_now
from pyvelo.analytics.columns import Col, declared_frame
from pyvelo.analytics.id_columns import (
    EDGE_ID,
    EDGE_NAME,
    ENTERPRISE_ID,
    ENTERPRISE_NAME,
    ENTITY_KEYS,
    EVENT_ID,
    SEGMENT_NAME,
)
from pyvelo.analytics.meta import ColumnMeta

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.analytics.frame import MetricFrame
    from pyvelo.analytics.meta import Source
    from pyvelo.client.schemas.event import GetEnterpriseEventsItem
    from pyvelo.core import ApiInterval


def _dimension(name: str, description: str) -> Col:
    meta = ColumnMeta(name=name, role="dimension", agg="none", description=description)
    return Col(meta, pl.Utf8)


EVENT_COLUMNS: Final[tuple[Col, ...]] = (
    EVENT_ID,
    Col(
        ColumnMeta(
            name="ts",
            role="time",
            agg="none",
            description="When the event occurred on the edge.",
        ),
        UTC_TIMESTAMP,
    ),
    Col(
        ColumnMeta(
            name="event_logical_id",
            role="label",
            agg="none",
            description="The event's logical ID.",
        ),
        pl.Utf8,
    ),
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


def _text(value: object) -> object:
    return None if value == "" else plain(value)


def _event_row(
    item: GetEnterpriseEventsItem, enterprise_id: int | None
) -> dict[str, object]:
    return {
        "event_id": plain(item.id_),
        "ts": item.event_time,
        "event_logical_id": plain(item.logical_id),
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


def events_frame(
    items: Sequence[GetEnterpriseEventsItem],
    *,
    enterprise_id: int | None,
    interval: ApiInterval,
    source: Source,
    truncated_at: int | None,
) -> MetricFrame:
    """One row per event in VCO order; *interval* is the window asked for."""
    end = utc_now() if interval.end is MISSING else interval.end
    return declared_frame(
        [_event_row(item, enterprise_id) for item in items],
        EVENT_COLUMNS,
        kind="events",
        entity="event",
        grain=list(ENTITY_KEYS["event"]),
        enterprise_id=enterprise_id,
        interval_start=interval.start,
        interval_end=end,
        source=source,
        warnings=[] if truncated_at is None else [truncated_warning(truncated_at)],
    )
