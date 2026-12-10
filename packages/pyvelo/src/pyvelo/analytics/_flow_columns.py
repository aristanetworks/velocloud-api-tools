"""The columns of flow frames: measures, and the group columns of each grouping."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final

import polars as pl
from pydantic import MISSING

from pyvelo.analytics._inventory import UTC_TIMESTAMP, attr, plain
from pyvelo.analytics._link_insights import LINK_IDENTITY_COLUMNS
from pyvelo.analytics.columns import Col
from pyvelo.analytics.enums import FlowGroupBy
from pyvelo.analytics.id_columns import (
    APP_CATEGORY,
    APP_CATEGORY_ID,
    APP_ID,
    APP_NAME,
    DEST_DOMAIN,
    DEST_FQDN,
    DEST_IP,
    DEST_PORT,
    EDGE_ID,
    EDGE_LOGICAL_ID,
    EDGE_NAME,
    SEGMENT_ID,
    SEGMENT_NAME,
    SOURCE_IP,
    SOURCE_MAC,
)
from pyvelo.analytics.meta import ColumnMeta, Facets
from pyvelo.client.enums.metrics import BasicMetricViewBy

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from pyvelo.analytics._names import Names
    from pyvelo.analytics.meta import Direction, Unit
    from pyvelo.core.identity import EdgeIdentity, LinkIdentity


def _measure(
    name: str,
    metric: str,
    unit: Unit,
    description: str,
    direction: Direction | None = None,
) -> Col:
    meta = ColumnMeta(
        name=name,
        role="measure",
        unit=unit,
        stat="sum",
        agg="sum",
        metric=metric,
        facets=Facets(direction=direction),
        description=description,
    )
    return Col(meta, pl.Int64)


MEASURES: Final[Mapping[str, Col]] = {
    "packets_rx": _measure(
        "packets_rx", "packets", "packets", "Packets the edge received.", "rx"
    ),
    "packets_tx": _measure(
        "packets_tx", "packets", "packets", "Packets the edge sent.", "tx"
    ),
    "total_packets": _measure(
        "total_packets", "total_packets", "packets", "Packets in both directions."
    ),
    "bytes_rx": _measure(
        "bytes_rx", "bytes", "bytes", "Bytes the edge received.", "rx"
    ),
    "bytes_tx": _measure("bytes_tx", "bytes", "bytes", "Bytes the edge sent.", "tx"),
    "total_bytes": _measure(
        "total_bytes", "total_bytes", "bytes", "Bytes in both directions."
    ),
    "flow_count": _measure("flow_count", "flow_count", "count", "Flows counted."),
}

TS: Final = Col(
    ColumnMeta(
        name="ts", role="time", agg="none", description="The start of the sample."
    ),
    UTC_TIMESTAMP,
)
SERVICE_GROUPS: Final = attr(
    "service_groups",
    pl.List(pl.Utf8),
    "The link's service groups, as the VCO names them.",
)
DEVICE_INFO_COLUMNS: Final[tuple[Col, ...]] = (
    attr("host_name", pl.Utf8, "The device's host name."),
    attr("os_name", pl.Utf8, "The device's operating system."),
    attr("device_type", pl.Utf8, "The device's type."),
    attr("device_model", pl.Utf8, "The device's model."),
    SEGMENT_ID,
)
LINK_GROUP_COLUMNS: Final[tuple[Col, ...]] = (
    *(c for c in LINK_IDENTITY_COLUMNS if c.name not in {"enterprise_id", "edge_id"}),
    SERVICE_GROUPS,
)

_MAC: Final = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")

type RowCells = Callable[[Any, Names], dict[str, object]]


@dataclass(frozen=True)
class FlowGroup:
    """One flow grouping: what a row describes, its columns, keys and cells."""

    entity: str
    columns: tuple[Col, ...]
    keys: tuple[str, ...]
    row: RowCells


def _value(item: Any, field: str) -> Any:
    value = getattr(item, field, MISSING)
    return None if value is MISSING else value


def _int(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _first_int(item: Any, field: str) -> int | None:
    found = _value(item, field)
    return _int(_value(item, "name") if found is None else found)


def _app_cells(
    app_id: int | None, category_id: int | None, names: Names
) -> dict[str, object]:
    app = None if app_id is None else names.app(app_id)
    category = None if app is None else app.category
    if category is None and category_id is not None:
        category = names.category(category_id)
    return {
        "app_id": app_id,
        "app_name": None if app is None else app.name,
        "app_category": category,
    }


def _category_cells(category_id: int | None, names: Names) -> dict[str, object]:
    return {
        "app_category_id": category_id,
        "app_category": None if category_id is None else names.category(category_id),
    }


def _segment_cells(segment_id: int | None, names: Names) -> dict[str, object]:
    segment = None if segment_id is None else names.segment(segment_id)
    return {
        "segment_id": segment_id,
        "segment_name": None if segment is None else segment.name,
    }


def _device_cells(key: object) -> dict[str, object]:
    text = None if key is None else str(key)
    is_mac = text is not None and _MAC.match(text) is not None
    return {
        "source_ip": None if is_mac else text,
        "source_mac": text if is_mac else None,
    }


def _device_keys(item: Any, _names: Names) -> dict[str, object]:
    source_ip, source_mac = _value(item, "source_ip"), _value(item, "source_mac")
    if source_ip is None and source_mac is None:
        return _device_cells(_value(item, "name"))
    return {"source_ip": source_ip, "source_mac": source_mac}


def _device_totals(item: Any, names: Names) -> dict[str, object]:
    info = _value(item, "info")
    return _device_keys(item, names) | {
        c.name: None if info is None else plain(getattr(info, c.name, MISSING))
        for c in DEVICE_INFO_COLUMNS
    }


def link_identity_cells(
    link: LinkIdentity | None, edge: EdgeIdentity | None
) -> dict[str, object]:
    """The edge and link identity cells of a resolved *link* on *edge*."""
    return {
        "edge_id": None if link is None else link.edge_id,
        "edge_name": None if edge is None else edge.name,
        "edge_logical_id": None if edge is None else str(edge.logical_id),
        "link_id": None if link is None else link.id,
        "link_name": None if link is None else link.name,
        "link_logical_id": None if link is None else link.logical_id or None,
        "link_internal_id": None if link is None else str(link.internal_id),
    }


def _link_cells(item: Any, names: Names) -> dict[str, object]:
    link_id = _first_int(item, "link_id")
    link = None if link_id is None else names.link_by_id(link_id)
    edge = None if link is None else names.edge_by_id(link.edge_id)
    cells: dict[str, object] = {c.name: None for c in LINK_GROUP_COLUMNS}
    return (
        cells
        | link_identity_cells(link, edge)
        | {"link_id": link_id, "service_groups": _value(item, "service_groups")}
    )


def _edge_cells(item: Any, names: Names) -> dict[str, object]:
    found = _value(item, "edge_logical_id")
    logical_id = None if found is None else str(found)
    edge = None if logical_id is None else names.edge(logical_id)
    return {
        "edge_id": None if edge is None else edge.id,
        "edge_name": None if edge is None else edge.name,
        "edge_logical_id": logical_id,
    }


def _dest(column: Col, field: str) -> FlowGroup:
    def cells(item: Any, _names: Names) -> dict[str, object]:
        found = _value(item, field)
        return {column.name: _value(item, "name") if found is None else found}

    return FlowGroup(column.name, (column,), (column.name,), cells)


_DEVICE_KEYS: Final = ("source_ip", "source_mac")

EDGE_GROUPS: Final[Mapping[FlowGroupBy, FlowGroup]] = {
    FlowGroupBy.APP: FlowGroup(
        "app",
        (APP_ID, APP_NAME, APP_CATEGORY),
        ("app_id",),
        lambda item, names: _app_cells(
            _first_int(item, "application"), _int(_value(item, "category")), names
        ),
    ),
    FlowGroupBy.CATEGORY: FlowGroup(
        "app_category",
        (APP_CATEGORY_ID, APP_CATEGORY),
        ("app_category_id",),
        lambda item, names: _category_cells(_first_int(item, "category"), names),
    ),
    FlowGroupBy.SOURCE: FlowGroup(
        "source_ip",
        (SOURCE_IP, SOURCE_MAC, *DEVICE_INFO_COLUMNS),
        _DEVICE_KEYS,
        _device_totals,
    ),
    FlowGroupBy.DEST_IP: _dest(DEST_IP, "dest_ip"),
    FlowGroupBy.DEST_FQDN: _dest(DEST_FQDN, "dest_fqdn"),
    FlowGroupBy.DEST_DOMAIN: _dest(DEST_DOMAIN, "dest_domain"),
    FlowGroupBy.SEGMENT: FlowGroup(
        "segment",
        (SEGMENT_ID, SEGMENT_NAME),
        ("segment_id",),
        lambda item, names: _segment_cells(_first_int(item, "segment"), names),
    ),
    FlowGroupBy.APP_LINK: FlowGroup(
        "link", LINK_GROUP_COLUMNS, ("link_id",), _link_cells
    ),
}

EDGE_SERIES_GROUPS: Final[Mapping[FlowGroupBy, FlowGroup]] = {
    **EDGE_GROUPS,
    FlowGroupBy.SOURCE: FlowGroup(
        "source_ip",
        (SOURCE_IP, SOURCE_MAC),
        _DEVICE_KEYS,
        lambda item, _names: _device_cells(_value(item, "name")),
    ),
}

_ENTERPRISE_DEVICE: Final = FlowGroup(
    "source_ip", (SOURCE_IP, SOURCE_MAC), _DEVICE_KEYS, _device_keys
)

ENTERPRISE_GROUPS: Final[Mapping[BasicMetricViewBy, FlowGroup]] = {
    BasicMetricViewBy.APPLICATION: EDGE_GROUPS[FlowGroupBy.APP],
    BasicMetricViewBy.CATEGORY: EDGE_GROUPS[FlowGroupBy.CATEGORY],
    BasicMetricViewBy.SOURCE_IP: _ENTERPRISE_DEVICE,
    BasicMetricViewBy.SOURCE_MAC: _ENTERPRISE_DEVICE,
    BasicMetricViewBy.DEST_IP: EDGE_GROUPS[FlowGroupBy.DEST_IP],
    BasicMetricViewBy.DEST_FQDN: EDGE_GROUPS[FlowGroupBy.DEST_FQDN],
    BasicMetricViewBy.DEST_DOMAIN: EDGE_GROUPS[FlowGroupBy.DEST_DOMAIN],
    BasicMetricViewBy.DEST_PORT: FlowGroup(
        "dest_port",
        (DEST_PORT,),
        ("dest_port",),
        lambda item, _names: {"dest_port": _first_int(item, "dest_port")},
    ),
    BasicMetricViewBy.SEGMENT_ID: FlowGroup(
        "segment",
        (SEGMENT_ID, SEGMENT_NAME),
        ("segment_id",),
        lambda item, names: _segment_cells(_first_int(item, "segment_id"), names),
    ),
    BasicMetricViewBy.EDGE_LOGICAL_ID: FlowGroup(
        "edge",
        (EDGE_ID, EDGE_NAME, EDGE_LOGICAL_ID),
        ("edge_id", "edge_logical_id"),
        _edge_cells,
    ),
    BasicMetricViewBy.LINK_ID: FlowGroup(
        "link", (EDGE_ID, *LINK_GROUP_COLUMNS), ("edge_id", "link_id"), _link_cells
    ),
}
