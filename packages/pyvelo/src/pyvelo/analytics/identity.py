"""Canonical identity columns shared by every entity frame."""

from collections.abc import Mapping
from typing import Final

import polars as pl

from pyvelo.analytics.columns import Col
from pyvelo.analytics.meta import ColumnMeta


def _id(name: str, description: str) -> Col:
    meta = ColumnMeta(name=name, role="id", agg="none", description=description)
    return Col(meta, pl.Int64)


def _label(name: str, description: str) -> Col:
    meta = ColumnMeta(name=name, role="label", agg="none", description=description)
    return Col(meta, pl.Utf8)


ENTERPRISE_ID: Final = _id("enterprise_id", "The enterprise's VCO ID.")
EDGE_ID: Final = _id("edge_id", "The edge's VCO ID.")
LINK_ID: Final = _id("link_id", "The WAN link's VCO ID.")
SEGMENT_ID: Final = _id("segment_id", "The segment's VCO ID.")
APP_ID: Final = _id("app_id", "The application's VCO ID.")
EVENT_ID: Final = _id("event_id", "The event's VCO ID.")
PEER_ID: Final = _id("peer_id", "The path peer's VCO ID (an edge or a gateway).")

ENTERPRISE_NAME: Final = _label("enterprise_name", "The enterprise's name.")
EDGE_NAME: Final = _label("edge_name", "The edge's name.")
EDGE_LOGICAL_ID: Final = _label("edge_logical_id", "The edge's logical ID.")
LINK_NAME: Final = _label("link_name", "The link's display name, else ISP, else ID.")
LINK_LOGICAL_ID: Final = _label("link_logical_id", "The link's logical ID.")
INTERFACE: Final = _label("interface", "The interface the link runs on.")
ISP: Final = _label("isp", "The link's internet service provider.")
SEGMENT_NAME: Final = _label("segment_name", "The segment's name.")
APP_NAME: Final = _label("app_name", "The application's name.")
APP_CATEGORY: Final = _label("app_category", "The application's category.")
PEER_TYPE: Final = _label("peer_type", "The path peer's kind: edge or gateway.")
PEER_NAME: Final = _label("peer_name", "The path peer's name.")
PEER_LOGICAL_ID: Final = _label("peer_logical_id", "The path peer's logical ID.")

ENTITY_KEYS: Final[Mapping[str, tuple[str, ...]]] = {
    "enterprise": ("enterprise_id",),
    "edge": ("enterprise_id", "edge_id"),
    "link": ("enterprise_id", "edge_id", "link_id"),
    "path": ("enterprise_id", "edge_id", "peer_type", "peer_id"),
    "segment": ("enterprise_id", "segment_id"),
    "app": ("enterprise_id", "edge_id", "app_id"),
    "isp": ("enterprise_id", "isp"),
    "event": ("event_id",),
}


def link_name(
    display_name: str | None, isp: str | None, link_id: int | None
) -> str | None:
    """A link's display name, else its ISP, else its ID as text, else None."""
    if display_name:
        return display_name
    if isp:
        return isp
    return None if link_id is None else str(link_id)
