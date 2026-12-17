"""Inventory snapshots: one row per entity as the VCO reports it now."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Final, NamedTuple

import polars as pl

from pyvelo.client.enums.edge import EdgeField, GetEnterpriseEdgeListWith
from pyvelo.client.schemas.enterprise import GetEnterpriseEdgeList
from pyvelo.core import value_or
from pyvelo.core.base import missing_if_none
from pyvelo.core.identity import ProfileIdentity, link_name
from pyvelo.frames._collect import cut_warnings
from pyvelo.frames.columns import UTC_TIMESTAMP, Col, Output, declared_frame
from pyvelo.frames.id_columns import (
    EDGE_ID,
    EDGE_LOGICAL_ID,
    EDGE_NAME,
    ENTERPRISE_ID,
    INTERFACE,
    ISP,
    LINK_ID,
    LINK_LOGICAL_ID,
    LINK_NAME,
    PROFILE_ID,
    PROFILE_NAME,
)
from pyvelo.frames.meta import ENTITY_KEYS, ColumnMeta

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

    from pyvelo.client.paged import Collected, Paged
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.client.schemas.edge import EdgeLink, Site
    from pyvelo.client.schemas.enterprise import (
        EnterpriseEdgeLink,
        GetEnterpriseEdgeListItem,
        GetEnterpriseEdgesItem,
    )
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import AppliedFilter, Source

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


def snapshot_time() -> datetime:
    """The ``as_of`` of a snapshot: UTC now, taken before the first request."""
    return datetime.now(UTC)


def row_enterprise_id(value: object, reader_enterprise_id: int | None) -> int | None:
    """A row's enterprise: the VCO's value, else the ``FrameReader`` one."""
    return value if isinstance(value, int) else reader_enterprise_id


def frame_enterprise_id(
    reader_enterprise_id: int | None, row_ids: Iterable[int | None]
) -> int | None:
    """The ``FrameReader`` enterprise, else the rows' one value, else ``None``."""
    if reader_enterprise_id is not None:
        return reader_enterprise_id
    ids = {i for i in row_ids if i is not None}
    return ids.pop() if len(ids) == 1 else None


def plain(value: object) -> object:
    """*value* as a cell: ``MISSING`` to null, enums to values, UUIDs to text."""
    value = value_or(value, None)
    if isinstance(value, StrEnum):
        return value.value
    if isinstance(value, uuid.UUID):
        return str(value)
    return value


def attr(name: str, dtype: type[pl.DataType] | pl.DataType, description: str) -> Col:
    meta = ColumnMeta(name=name, role="attribute", agg="none", description=description)
    return Col(meta, dtype)


SITE_ID: Final = Col(
    ColumnMeta(
        name="site_id",
        role="id",
        agg="none",
        refers_to="site",
        description="The site's VCO ID.",
    ),
    pl.Int64,
)
SITE_LATITUDE: Final = attr("site_latitude", pl.Float64, "The site's latitude.")
SITE_LONGITUDE: Final = attr("site_longitude", pl.Float64, "The site's longitude.")
TIME_ZONE: Final = attr("time_zone", pl.Utf8, "The site's IANA time zone.")

EDGE_COLUMNS: Final[Sequence[Col]] = (
    ENTERPRISE_ID,
    EDGE_ID,
    EDGE_NAME,
    EDGE_LOGICAL_ID,
    attr("edge_state", pl.Utf8, "The edge's connection state."),
    attr("activation_state", pl.Utf8, "The edge's activation state."),
    attr("service_state", pl.Utf8, "The edge's service state."),
    attr("ha_state", pl.Utf8, "The edge's high-availability state."),
    attr("model_number", pl.Utf8, "The edge's hardware model."),
    attr("device_family", pl.Utf8, "The edge's device family."),
    attr("software_version", pl.Utf8, "The edge's software version."),
    attr("serial_number", pl.Utf8, "The edge's serial number."),
    attr("description", pl.Utf8, "The edge's description."),
    attr("last_contact", UTC_TIMESTAMP, "When the edge last contacted the VCO."),
    attr("created", UTC_TIMESTAMP, "When the edge was created."),
    SITE_ID,
    SITE_LATITUDE,
    SITE_LONGITUDE,
    TIME_ZONE,
)

PROFILE_COLUMNS: Final = (PROFILE_ID, PROFILE_NAME)
"""The columns ``with_profile`` adds to the edge snapshot."""

EDGES: Final = Output("edge", (*EDGE_COLUMNS, *PROFILE_COLUMNS))

_PROFILE_PAGE: Final = 200
"""Edges named in one request of the profile read, and its page size."""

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


async def read_edge_profiles(
    client: VcoClientProtocol, enterprise_id: int | None, edge_ids: Sequence[int]
) -> dict[int, ProfileIdentity]:
    """The profile of each of *edge_ids* the VCO reports, read 200 edges a request."""
    profiles: dict[int, ProfileIdentity] = {}
    for start in range(0, len(edge_ids), _PROFILE_PAGE):
        request = GetEnterpriseEdgeList(
            enterprise_id=missing_if_none(enterprise_id),
            with_=[GetEnterpriseEdgeListWith.CONFIGURATION],
            edge_ids=list(edge_ids[start : start + _PROFILE_PAGE]),
            limit=_PROFILE_PAGE,
        )
        for item in await client.get_enterprise_edge_list(request):
            edge_id, profile = edge_id_of(item), _profile(item)
            if edge_id is not None and profile is not None:
                profiles[edge_id] = profile
    return profiles


def edge_id_of(item: GetEnterpriseEdgesItem) -> int | None:
    """The edge's VCO ID, or None when the reply has none."""
    return value_or(item.id_, None)


def _profile(item: GetEnterpriseEdgeListItem) -> ProfileIdentity | None:
    configuration = value_or(item.configuration, None)
    assigned = (
        None if configuration is None else value_or(configuration.enterprise, None)
    )
    if assigned is None:
        return None
    profile_id, name = value_or(assigned.id_, None), value_or(assigned.name, None)
    if profile_id is None or name is None:
        return None
    return ProfileIdentity(name=name, id=profile_id)


def _edge_row(
    item: GetEnterpriseEdgesItem, reader_enterprise_id: int | None
) -> dict[str, object]:
    row = {col: plain(getattr(item, attr)) for col, attr in _EDGE_FIELDS.items()}
    row["enterprise_id"] = row_enterprise_id(
        plain(item.enterprise_id), reader_enterprise_id
    )
    site = value_or(item.site, None)
    row["site_latitude"], row["site_longitude"] = site_coordinates(site)
    row["time_zone"] = None if site is None else _text(plain(site.timezone))
    return row


def edges_frame(  # noqa: PLR0913 (one keyword per frame field)
    items: Sequence[GetEnterpriseEdgesItem],
    *,
    reader_enterprise_id: int | None,
    as_of: datetime,
    source: Source,
    warnings: Sequence[str] = (),
    filters: AppliedFilter | None = None,
    with_profile: bool,
    profiles: Mapping[int, ProfileIdentity],
) -> Frame:
    """The edge snapshot of *items*; *with_profile* adds each edge's profile."""
    rows = [_edge_row(item, reader_enterprise_id) for item in items]
    enterprise_ids = [r["enterprise_id"] for r in rows]
    columns = list(EDGE_COLUMNS)
    warnings = list(warnings)
    if with_profile:
        columns.extend(PROFILE_COLUMNS)
        warnings.extend(_add_profiles(items, rows, profiles))
    return declared_frame(
        rows,
        columns,
        kind="snapshot",
        entity=EDGES.entity,
        grain=list(ENTITY_KEYS[EDGES.entity]),
        enterprise_id=frame_enterprise_id(
            reader_enterprise_id, [i for i in enterprise_ids if isinstance(i, int)]
        ),
        as_of=as_of,
        source=source,
        warnings=warnings,
        filters=filters,
    )


def _add_profiles(
    items: Sequence[GetEnterpriseEdgesItem],
    rows: Sequence[dict[str, object]],
    profiles: Mapping[int, ProfileIdentity],
) -> list[str]:
    missing = 0
    for item, row in zip(items, rows, strict=True):
        edge_id = edge_id_of(item)
        profile = None if edge_id is None else profiles.get(edge_id)
        if profile is None:
            missing += 1
        row["profile_id"] = None if profile is None else profile.id
        row["profile_name"] = None if profile is None else profile.name
    if not missing:
        return []
    return [profile_warning(missing)]


def profile_warning(missing: int) -> str:
    """The warning for *missing* edges the profile read gave no profile."""
    edges = "edge" if missing == 1 else "edges"
    return f"{missing} {edges} got no profile from the VCO; profile columns are null"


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
    attr("link_state", pl.Utf8, "The link's connection state."),
    attr("link_mode", pl.Utf8, "The link's mode: active, backup or hot standby."),
    attr("link_type", pl.Utf8, "The link's network type: Ethernet, wireless or Wi-Fi."),
    attr("last_active", UTC_TIMESTAMP, "When the link was last active."),
)


LINKS: Final = Output("link", tuple(LINK_COLUMNS))


def _link_row(
    item: GetEnterpriseEdgesItem, link: EdgeLink, reader_enterprise_id: int | None
) -> dict[str, object]:
    link_id, isp = plain(link.id_), plain(link.isp)
    return {
        "enterprise_id": row_enterprise_id(
            plain(item.enterprise_id), reader_enterprise_id
        ),
        "edge_id": plain(item.id_),
        "edge_name": plain(item.name),
        "edge_logical_id": plain(item.logical_id),
        "link_id": link_id,
        "link_name": link_name(
            _text(plain(link.display_name)),
            _text(plain(link.name)),
            _text(plain(link.logical_id)),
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


class LinkRows(NamedTuple):
    """Link rows of a read, their warnings and the read they came from."""

    rows: list[dict[str, object]]
    warnings: list[str]
    collected: Collected[EnterpriseEdgeLink]


async def collect_link_rows(
    links: Paged[EnterpriseEdgeLink],
    reader_enterprise_id: int | None,
    *,
    max_items: int,
) -> LinkRows:
    """The first *max_items* link rows of *links*, their warnings and the read."""
    dropped: list[tuple[int, str]] = []
    kept = 0

    def has_id(item: EnterpriseEdgeLink) -> bool:
        nonlocal kept
        if plain(item.link.id_) is None:
            edge_id = plain(item.edge.id_)
            dropped.append((kept, f"link without id on edge {edge_id} dropped"))
            return False
        kept += 1
        return True

    collected = await links.filter(has_id, budgeted=False).collect(max_items)
    report = links.filter_report
    every_row_read = report is not None and bool(report.sort_local)
    warnings = [
        warning for before, warning in dropped if every_row_read or before < max_items
    ]
    warnings.extend(cut_warnings(collected, max_items))
    rows = [_link_row(i.edge, i.link, reader_enterprise_id) for i in collected.items]
    return LinkRows(rows, warnings, collected)


def links_frame(  # noqa: PLR0913 (one keyword per frame field)
    rows: Sequence[dict[str, object]],
    *,
    reader_enterprise_id: int | None,
    as_of: datetime,
    source: Source,
    warnings: Sequence[str] = (),
    filters: AppliedFilter | None = None,
) -> Frame:
    """The link snapshot of *rows*."""
    return declared_frame(
        rows,
        LINKS.columns,
        kind="snapshot",
        entity=LINKS.entity,
        grain=list(ENTITY_KEYS[LINKS.entity]),
        enterprise_id=frame_enterprise_id(
            reader_enterprise_id,
            [i for r in rows if isinstance(i := r["enterprise_id"], int)],
        ),
        as_of=as_of,
        source=source,
        warnings=list(warnings),
        filters=filters,
    )
