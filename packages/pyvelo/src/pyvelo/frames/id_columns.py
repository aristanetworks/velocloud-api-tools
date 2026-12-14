"""Frame columns that hold entity IDs and labels."""

from collections.abc import Mapping
from typing import Final

import polars as pl

from pyvelo.frames.columns import Col
from pyvelo.frames.meta import ColumnMeta


def _id(name: str, description: str) -> Col:
    meta = ColumnMeta(name=name, role="id", agg="none", description=description)
    return Col(meta, pl.Int64)


def _label(name: str, description: str) -> Col:
    meta = ColumnMeta(name=name, role="label", agg="none", description=description)
    return Col(meta, pl.Utf8)


ENTERPRISE_ID: Final = _id("enterprise_id", "The enterprise's VCO ID.")
EDGE_ID: Final = _id("edge_id", "The edge's VCO ID.")
GATEWAY_ID: Final = _id("gateway_id", "The gateway's VCO ID.")
LINK_ID: Final = _id("link_id", "The link's VCO ID.")
SEGMENT_ID: Final = _id("segment_id", "The segment's VCO ID.")
APP_ID: Final = _id("app_id", "The application's VCO ID.")
EVENT_ID: Final = _id(
    "event_id", "The event's VCO ID, when the VCO is set to return one."
)
VNI_ID: Final = Col(
    ColumnMeta(
        name="vni_id",
        role="dimension",
        agg="none",
        description=(
            "The VXLAN network ID the counts were reported under; 0 by default."
        ),
    ),
    pl.Int64,
)
APP_CATEGORY_ID: Final = _id("app_category_id", "The application category's VCO ID.")

ENTERPRISE_NAME: Final = _label("enterprise_name", "The enterprise's name.")
EDGE_NAME: Final = _label("edge_name", "The edge's name.")
EDGE_LOGICAL_ID: Final = _label("edge_logical_id", "The edge's logical ID.")
EVENT_LOGICAL_ID: Final = _label("event_logical_id", "The event's logical ID.")
LINK_NAME: Final = _label(
    "link_name", "The link's display name, else its name, else its logical ID."
)
LINK_LOGICAL_ID: Final = _label("link_logical_id", "The link's logical ID.")
LINK_INTERNAL_ID: Final = _label(
    "link_internal_id", "The link's internal ID (link insights call it linkLogicalId)."
)
INTERFACE: Final = _label("interface", "The interface the link runs on.")
INTERFACE_NAME: Final = _label("interface_name", "The interface's name on the edge.")
ISP: Final = _label("isp", "The link's internet service provider.")
GATEWAY_LOGICAL_ID: Final = _label("gateway_logical_id", "The gateway's logical ID.")
SEGMENT_LOGICAL_ID: Final = _label("segment_logical_id", "The segment's logical ID.")
SEGMENT_NAME: Final = _label("segment_name", "The segment's name.")
APP_NAME: Final = _label("app_name", "The application's name.")
APP_CATEGORY: Final = _label("app_category", "The application's category.")
PEER_NAME: Final = _label("peer_name", "The path peer's name.")
PEER_LOGICAL_ID: Final = _label("peer_logical_id", "The path peer's logical ID.")
SRC_LINK_LOGICAL_ID: Final = _label(
    "src_link_logical_id", "The logical ID of the path's link on the requested edge."
)
SRC_LINK_NAME: Final = _label(
    "src_link_name", "The name of the path's link on the requested edge."
)
SRC_INTERFACE_NAME: Final = _label(
    "src_interface_name", "The interface the path's source link runs on."
)
DST_LINK_LOGICAL_ID: Final = _label(
    "dst_link_logical_id",
    "The logical ID of the path's link on the peer; null on a gateway.",
)
DST_LINK_NAME: Final = _label(
    "dst_link_name", "The name of the path's link on the peer; null on a gateway."
)
DST_INTERFACE_NAME: Final = _label(
    "dst_interface_name", "The interface the path's destination link runs on."
)
NSD_LOGICAL_ID: Final = _label(
    "nsd_logical_id", "The logical ID of the NSD destination requested."
)
NSD_PUBLIC_IP: Final = _label(
    "nsd_public_ip", "The NSD destination's public IP address; empty when unknown."
)
GATEWAY_IP: Final = _label(
    "gateway_ip", "The IP address of the gateway reporting the tunnel."
)
EDGE_IP: Final = _label("edge_ip", "The IP address of the edge reporting the tunnel.")
SOURCE_IP: Final = _label("source_ip", "The source device's IP address.")
SOURCE_MAC: Final = _label("source_mac", "The source device's MAC address.")
DEST_IP: Final = _label("dest_ip", "The destination's IP address.")
DEST_FQDN: Final = _label("dest_fqdn", "The destination's FQDN, else its IP address.")
DEST_DOMAIN: Final = _label(
    "dest_domain", "The destination's domain, else its IP address."
)
DEST_PORT: Final = Col(
    ColumnMeta(
        name="dest_port",
        role="dimension",
        agg="none",
        description="The destination port.",
    ),
    pl.Int64,
)

ENTITY_KEYS: Final[Mapping[str, tuple[str, ...]]] = {
    "enterprise": ("enterprise_id",),
    "edge": ("enterprise_id", "edge_id"),
    "gateway": ("gateway_id",),
    "link": ("enterprise_id", "edge_id", "link_id"),
    "interface": ("enterprise_id", "edge_id", "interface_name"),
    "path": (
        "enterprise_id",
        "edge_id",
        "peer_logical_id",
        "src_link_logical_id",
        "dst_link_logical_id",
    ),
    "peer": ("enterprise_id", "edge_id", "peer_logical_id"),
    "nsd_tunnel": ("enterprise_id", "nsd_logical_id", "nsd_public_ip"),
    "segment": ("enterprise_id", "segment_id"),
    "nni": ("enterprise_id", "gateway_logical_id", "segment_logical_id"),
    "app": ("enterprise_id", "edge_id", "app_id"),
    "isp": ("enterprise_id", "isp"),
    "app_category": ("enterprise_id", "app_category_id"),
    "source_ip": ("enterprise_id", "source_ip"),
    "dest_ip": ("enterprise_id", "dest_ip"),
    "dest_fqdn": ("enterprise_id", "dest_fqdn"),
    "dest_domain": ("enterprise_id", "dest_domain"),
    "dest_port": ("enterprise_id", "dest_port"),
    "event": ("event_logical_id",),
}
