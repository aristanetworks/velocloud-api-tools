"""Inventory snapshots: one row per entity as the VCO reports it now."""

from __future__ import annotations

import uuid
from contextlib import aclosing
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Final

import polars as pl
from pydantic import MISSING

from pyvelo.analytics.columns import Col, declared_frame
from pyvelo.analytics.id_columns import (
    EDGE_ID,
    EDGE_LOGICAL_ID,
    EDGE_NAME,
    ENTERPRISE_ID,
    ENTITY_KEYS,
    INTERFACE,
    ISP,
    LINK_ID,
    LINK_LOGICAL_ID,
    LINK_NAME,
)
from pyvelo.analytics.meta import ColumnMeta
from pyvelo.client.enums.edge import EdgeField
from pyvelo.client.schemas.edge_filters import (
    EdgeActivationStateFilter,
    EdgeFilter,
    EdgeFiltersAnd,
    EdgeHaStateFilter,
    EdgeStateFilter,
    EdgeStringValueFilter,
)
from pyvelo.core.identity import link_name

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Callable, Iterable, Sequence

    from pyvelo.analytics.frame import MetricFrame
    from pyvelo.analytics.meta import Source
    from pyvelo.client.enums.edge import (
        ActivationState,
        EdgeServiceState,
        EdgeState,
        HaState,
    )
    from pyvelo.client.schemas.edge import EdgeLink, Site
    from pyvelo.client.schemas.enterprise import GetEnterpriseEdgesItem
    from pyvelo.core import PaginatedVcoModel

PAGE_LIMIT: Final = 2000
"""The largest page the VCO serves for most paginated reads."""


def page_limit(max_items: int) -> int:
    """The page size for a read of at most *max_items* items."""
    return max(1, min(max_items, PAGE_LIMIT))


EDGE_FIELDS: Final = [
    EdgeField.ID,
    EdgeField.NAME,
    EdgeField.LOGICAL_ID,
    EdgeField.ENTERPRISE_ID,
    EdgeField.EDGE_STATE,
    EdgeField.ACTIVATION_STATE,
    EdgeField.SERVICE_STATE,
    EdgeField.HA_STATE,
    EdgeField.MODEL_NUMBER,
    EdgeField.DEVICE_FAMILY,
    EdgeField.SOFTWARE_VERSION,
    EdgeField.SERIAL_NUMBER,
    EdgeField.DESCRIPTION,
    EdgeField.LAST_CONTACT,
    EdgeField.CREATED,
    EdgeField.SITE_ID,
]
"""The edge fields the edge snapshot reads; ``site`` comes through ``with``."""

LINK_EDGE_FIELDS: Final = [
    EdgeField.ID,
    EdgeField.NAME,
    EdgeField.LOGICAL_ID,
    EdgeField.ENTERPRISE_ID,
    EdgeField.SERVICE_STATE,
]
"""The edge fields the link snapshot reads; ``links`` comes through ``with``."""


def edge_filters(
    *,
    edge_state: Sequence[EdgeState] | None = None,
    activation_state: Sequence[ActivationState] | None = None,
    ha_state: Sequence[HaState] | None = None,
    model_number: Sequence[str] | None = None,
    name: str | None = None,
) -> EdgeFiltersAnd | MISSING:
    """The VCO filter for the given edge fields; ``MISSING`` when none is given."""
    filters: list[EdgeFilter] = []
    if edge_state:
        filters.append(
            EdgeStateFilter(field="edgeState", operator="in", value=list(edge_state))
        )
    if activation_state:
        filters.append(
            EdgeActivationStateFilter(
                field="activationState", operator="in", value=list(activation_state)
            )
        )
    if ha_state:
        filters.append(
            EdgeHaStateFilter(field="haState", operator="in", value=list(ha_state))
        )
    if model_number:
        filters.append(
            EdgeStringValueFilter(
                field="modelNumber", operator="in", value=list(model_number)
            )
        )
    if name:
        filters.append(EdgeStringValueFilter(field="name", operator="is", value=name))
    return EdgeFiltersAnd(and_=filters) if filters else MISSING


def service_state_in(
    states: Sequence[EdgeServiceState] | None,
) -> Callable[[GetEnterpriseEdgesItem], bool] | None:
    """A test that an edge's service state is one of *states*; ``None`` for any."""
    if not states:
        return None
    wanted = set(states)
    return lambda item: item.service_state in wanted


def truncated_warning(max_items: int) -> str:
    """The warning a snapshot carries when *max_items* cut it short."""
    return f"truncated at max_items={max_items}"


def snapshot_time() -> datetime:
    """The ``as_of`` of a snapshot: UTC now, taken before the first request."""
    return datetime.now(UTC)


def row_enterprise_id(value: object, analytics_id: int | None) -> int | None:
    """A row's enterprise: the VCO's value, else the ``Analytics`` one."""
    return value if isinstance(value, int) else analytics_id


def frame_enterprise_id(
    analytics_id: int | None, row_ids: Iterable[int | None]
) -> int | None:
    """The ``Analytics`` enterprise, else the rows' one value, else ``None``."""
    if analytics_id is not None:
        return analytics_id
    ids = {i for i in row_ids if i is not None}
    return ids.pop() if len(ids) == 1 else None


def plain(value: object) -> object:
    """*value* as a cell: ``MISSING`` to null, enums to values, UUIDs to text."""
    if value is MISSING:
        return None
    if isinstance(value, StrEnum):
        return value.value
    if isinstance(value, uuid.UUID):
        return str(value)
    return value


def _attr(name: str, dtype: type[pl.DataType] | pl.DataType, description: str) -> Col:
    meta = ColumnMeta(name=name, role="attribute", agg="none", description=description)
    return Col(meta, dtype)


_UTC: Final = pl.Datetime("us", "UTC")
SITE_ID: Final = Col(
    ColumnMeta(name="site_id", role="id", agg="none", description="The site's VCO ID."),
    pl.Int64,
)
SITE_LATITUDE: Final = _attr("site_latitude", pl.Float64, "The site's latitude.")
SITE_LONGITUDE: Final = _attr("site_longitude", pl.Float64, "The site's longitude.")
TIME_ZONE: Final = _attr("time_zone", pl.Utf8, "The site's IANA time zone.")

EDGE_COLUMNS: Final[Sequence[Col]] = (
    ENTERPRISE_ID,
    EDGE_ID,
    EDGE_NAME,
    EDGE_LOGICAL_ID,
    _attr("edge_state", pl.Utf8, "The edge's connection state."),
    _attr("activation_state", pl.Utf8, "The edge's activation state."),
    _attr("service_state", pl.Utf8, "The edge's service state."),
    _attr("ha_state", pl.Utf8, "The edge's high-availability state."),
    _attr("model_number", pl.Utf8, "The edge's hardware model."),
    _attr("device_family", pl.Utf8, "The edge's device family."),
    _attr("software_version", pl.Utf8, "The edge's software version."),
    _attr("serial_number", pl.Utf8, "The edge's serial number."),
    _attr("description", pl.Utf8, "The edge's description."),
    _attr("last_contact", _UTC, "When the edge last contacted the VCO."),
    _attr("created", _UTC, "When the edge was created."),
    SITE_ID,
    SITE_LATITUDE,
    SITE_LONGITUDE,
    TIME_ZONE,
)

_EDGE_FIELDS: Final = {
    "edge_id": "id_",
    "edge_name": "name",
    "edge_logical_id": "logical_id",
    "edge_state": "edge_state",
    "activation_state": "activation_state",
    "service_state": "service_state",
    "ha_state": "ha_state",
    "model_number": "model_number",
    "device_family": "device_family",
    "software_version": "software_version",
    "serial_number": "serial_number",
    "description": "description",
    "last_contact": "last_contact",
    "created": "created",
    "site_id": "site_id",
}


def site_coordinates(site: Site | None) -> tuple[float | None, float | None]:
    """The site's latitude and longitude; both ``None`` when unset or at (0, 0)."""
    if site is None:
        return None, None
    lat, lon = plain(site.lat), plain(site.lon)
    if not isinstance(lat, float | int) or not isinstance(lon, float | int):
        return None, None
    if lat == 0 and lon == 0:
        return None, None
    return float(lat), float(lon)


def _edge_row(
    item: GetEnterpriseEdgesItem, analytics_id: int | None
) -> dict[str, object]:
    row = {col: plain(getattr(item, attr)) for col, attr in _EDGE_FIELDS.items()}
    row["enterprise_id"] = row_enterprise_id(plain(item.enterprise_id), analytics_id)
    site = None if item.site is MISSING else item.site
    row["site_latitude"], row["site_longitude"] = site_coordinates(site)
    row["time_zone"] = None if site is None else _text(plain(site.timezone))
    return row


def edges_frame(
    items: Sequence[GetEnterpriseEdgesItem],
    *,
    analytics_id: int | None,
    as_of: datetime,
    source: Source,
    warnings: Sequence[str] = (),
) -> MetricFrame:
    """The edge snapshot of *items*."""
    rows = [_edge_row(item, analytics_id) for item in items]
    enterprise_ids = [r["enterprise_id"] for r in rows]
    return declared_frame(
        rows,
        EDGE_COLUMNS,
        kind="snapshot",
        entity="edge",
        grain=list(ENTITY_KEYS["edge"]),
        enterprise_id=frame_enterprise_id(
            analytics_id, [i for i in enterprise_ids if isinstance(i, int)]
        ),
        as_of=as_of,
        source=source,
        warnings=list(warnings),
    )


LINK_COLUMNS: Final[Sequence[Col]] = (
    ENTERPRISE_ID,
    EDGE_ID,
    EDGE_NAME,
    EDGE_LOGICAL_ID,
    LINK_ID,
    LINK_NAME,
    LINK_LOGICAL_ID,
    INTERFACE,
    ISP,
    _attr("link_state", pl.Utf8, "The link's connection state."),
    _attr("link_mode", pl.Utf8, "The link's mode: active, backup or hot standby."),
    _attr(
        "link_type", pl.Utf8, "The link's network type: Ethernet, wireless or Wi-Fi."
    ),
    _attr("last_active", _UTC, "When the link was last active."),
)


def _link_row(
    item: GetEnterpriseEdgesItem, link: EdgeLink, analytics_id: int | None
) -> dict[str, object]:
    link_id, isp = plain(link.id_), plain(link.isp)
    return {
        "enterprise_id": row_enterprise_id(plain(item.enterprise_id), analytics_id),
        "edge_id": plain(item.id_),
        "edge_name": plain(item.name),
        "edge_logical_id": plain(item.logical_id),
        "link_id": link_id,
        "link_name": link_name(
            _text(plain(link.display_name)), _text(plain(link.name))
        ),
        "link_logical_id": plain(link.logical_id),
        "interface": plain(link.interface),
        "isp": isp,
        "link_state": plain(link.state),
        "link_mode": plain(link.link_mode),
        "link_type": plain(link.network_type),
        "last_active": plain(link.last_active),
    }


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def link_rows(
    item: GetEnterpriseEdgesItem, analytics_id: int | None, *, limit: int
) -> tuple[list[dict[str, object]], list[str], bool]:
    """Up to *limit* link rows of an edge, warnings before the cut, and whether cut."""
    links = item.links
    if links is MISSING or links is None:
        return [], [], False
    rows: list[dict[str, object]] = []
    warnings: list[str] = []
    for index, link in enumerate(links):
        if len(rows) >= limit:
            return rows, warnings, any(plain(k.id_) is not None for k in links[index:])
        if plain(link.id_) is None:
            warnings.append(f"link without id on edge {plain(item.id_)} dropped")
        else:
            rows.append(_link_row(item, link, analytics_id))
    return rows, warnings, False


async def read_link_rows(
    pages: AsyncGenerator[list[GetEnterpriseEdgesItem]],
    request: PaginatedVcoModel,
    analytics_id: int | None,
    *,
    max_items: int,
    keep: Callable[[GetEnterpriseEdgesItem], bool] | None = None,
) -> tuple[list[dict[str, object]], list[str]]:
    """The first *max_items* link rows of the edges of *pages* that *keep* accepts."""
    rows: list[dict[str, object]] = []
    warnings: list[str] = []
    async with aclosing(pages):
        async for page in pages:
            for item in page:
                if keep is not None and not keep(item):
                    continue
                if len(rows) >= max_items:
                    if link_rows(item, analytics_id, limit=0)[2]:
                        return rows, [*warnings, truncated_warning(max_items)]
                    continue
                item_rows, item_warnings, cut = link_rows(
                    item, analytics_id, limit=max_items - len(rows)
                )
                rows.extend(item_rows)
                warnings.extend(item_warnings)
                if cut:
                    return rows, [*warnings, truncated_warning(max_items)]
            if len(rows) >= max_items and request.page_has_more:
                return rows, [*warnings, truncated_warning(max_items)]
    return rows, warnings


def links_frame(
    rows: Sequence[dict[str, object]],
    *,
    analytics_id: int | None,
    as_of: datetime,
    source: Source,
    warnings: Sequence[str] = (),
) -> MetricFrame:
    """The link snapshot of *rows*."""
    return declared_frame(
        rows,
        LINK_COLUMNS,
        kind="snapshot",
        entity="link",
        grain=list(ENTITY_KEYS["link"]),
        enterprise_id=frame_enterprise_id(
            analytics_id,
            [i for r in rows if isinstance(i := r["enterprise_id"], int)],
        ),
        as_of=as_of,
        source=source,
        warnings=list(warnings),
    )
