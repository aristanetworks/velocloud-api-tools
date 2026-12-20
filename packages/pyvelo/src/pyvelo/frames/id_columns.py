"""Frame columns that hold entity IDs and labels."""

from typing import Final

import polars as pl

from pyvelo.core.entities import FrameEntity
from pyvelo.frames.columns import Col
from pyvelo.frames.meta import ColumnMeta


def _id(name: str, description: str, *, refers_to: FrameEntity) -> Col:
    meta = ColumnMeta(
        name=name,
        role="id",
        agg="none",
        refers_to=refers_to,
        description=description,
    )
    return Col(meta, pl.Int64)


def _label(name: str, description: str, *, refers_to: FrameEntity | None) -> Col:
    meta = ColumnMeta(
        name=name,
        role="label",
        agg="none",
        refers_to=refers_to,
        description=description,
    )
    return Col(meta, pl.Utf8)


ENTERPRISE_ID: Final = _id(
    "enterprise_id", "The enterprise's VCO ID.", refers_to="enterprise"
)
EDGE_ID: Final = _id("edge_id", "The edge's VCO ID.", refers_to="edge")
GATEWAY_ID: Final = _id("gateway_id", "The gateway's VCO ID.", refers_to="gateway")
LINK_ID: Final = _id("link_id", "The link's VCO ID.", refers_to="link")
SEGMENT_ID: Final = _id("segment_id", "The segment's VCO ID.", refers_to="segment")
APP_ID: Final = _id("app_id", "The application's VCO ID.", refers_to="app")
EVENT_ID: Final = _id(
    "event_id",
    "The event's VCO ID, when the VCO is set to return one.",
    refers_to="event",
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
PROFILE_ID: Final = _id(
    "profile_id", "The VCO ID of the edge's configuration profile.", refers_to="profile"
)
APP_CATEGORY_ID: Final = _id(
    "app_category_id", "The application category's VCO ID.", refers_to="app_category"
)

ENTERPRISE_NAME: Final = _label(
    "enterprise_name", "The enterprise's name.", refers_to="enterprise"
)
EDGE_NAME: Final = _label("edge_name", "The edge's name.", refers_to="edge")
EDGE_LOGICAL_ID: Final = _label(
    "edge_logical_id", "The edge's logical ID.", refers_to="edge"
)
EVENT_LOGICAL_ID: Final = _label(
    "event_logical_id", "The event's logical ID.", refers_to="event"
)
LINK_NAME: Final = _label(
    "link_name",
    "The link's display name, else its name, else its logical ID.",
    refers_to="link",
)
LINK_LOGICAL_ID: Final = _label(
    "link_logical_id", "The link's logical ID.", refers_to="link"
)
LINK_INTERNAL_ID: Final = _label(
    "link_internal_id",
    "The link's internal ID (link insights call it linkLogicalId).",
    refers_to="link",
)
INTERFACE: Final = _label(
    "interface", "The interface the link runs on.", refers_to="interface"
)
INTERFACE_NAME: Final = _label(
    "interface_name", "The interface's name on the edge.", refers_to="interface"
)
ISP: Final = _label("isp", "The link's internet service provider.", refers_to="isp")
GATEWAY_LOGICAL_ID: Final = _label(
    "gateway_logical_id", "The gateway's logical ID.", refers_to="gateway"
)
SEGMENT_LOGICAL_ID: Final = _label(
    "segment_logical_id", "The segment's logical ID.", refers_to="segment"
)
SEGMENT_NAME: Final = _label("segment_name", "The segment's name.", refers_to="segment")
PROFILE_NAME: Final = _label(
    "profile_name",
    "The name of the edge's configuration profile.",
    refers_to="profile",
)
APP_NAME: Final = _label("app_name", "The application's name.", refers_to="app")
APP_CATEGORY: Final = _label(
    "app_category", "The application's category.", refers_to="app_category"
)
PEER_NAME: Final = _label("peer_name", "The path peer's name.", refers_to="peer")
PEER_LOGICAL_ID: Final = _label(
    "peer_logical_id", "The path peer's logical ID.", refers_to="peer"
)
SRC_LINK_LOGICAL_ID: Final = _label(
    "src_link_logical_id",
    "The logical ID of the path's link on the requested edge.",
    refers_to="link",
)
SRC_LINK_NAME: Final = _label(
    "src_link_name",
    "The name of the path's link on the requested edge.",
    refers_to="link",
)
SRC_INTERFACE_NAME: Final = _label(
    "src_interface_name",
    "The interface the path's source link runs on.",
    refers_to="interface",
)
DST_LINK_LOGICAL_ID: Final = _label(
    "dst_link_logical_id",
    "The logical ID of the path's link on the peer; null on a gateway.",
    refers_to="link",
)
DST_LINK_NAME: Final = _label(
    "dst_link_name",
    "The name of the path's link on the peer; null on a gateway.",
    refers_to="link",
)
DST_INTERFACE_NAME: Final = _label(
    "dst_interface_name",
    "The interface the path's destination link runs on.",
    refers_to="interface",
)
NSD_LOGICAL_ID: Final = _label(
    "nsd_logical_id",
    "The logical ID of the NSD destination requested.",
    refers_to="nsd",
)
NSD_PUBLIC_IP: Final = _label(
    "nsd_public_ip",
    "The NSD destination's public IP address; empty when unknown.",
    refers_to="nsd",
)
GATEWAY_IP: Final = _label(
    "gateway_ip",
    "The IP address of the gateway reporting the tunnel.",
    refers_to="gateway",
)
EDGE_IP: Final = _label(
    "edge_ip", "The IP address of the edge reporting the tunnel.", refers_to="edge"
)
SOURCE_IP: Final = _label(
    "source_ip", "The source device's IP address.", refers_to="source_ip"
)
SOURCE_MAC: Final = _label(
    "source_mac", "The source device's MAC address.", refers_to=None
)
DEST_IP: Final = _label("dest_ip", "The destination's IP address.", refers_to="dest_ip")
DEST_FQDN: Final = _label(
    "dest_fqdn", "The destination's FQDN, else its IP address.", refers_to="dest_fqdn"
)
DEST_DOMAIN: Final = _label(
    "dest_domain",
    "The destination's domain, else its IP address.",
    refers_to="dest_domain",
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

SHARED_COLUMNS: Final[tuple[Col, ...]] = (
    ENTERPRISE_ID,
    EDGE_ID,
    GATEWAY_ID,
    LINK_ID,
    SEGMENT_ID,
    APP_ID,
    EVENT_ID,
    VNI_ID,
    PROFILE_ID,
    APP_CATEGORY_ID,
    ENTERPRISE_NAME,
    EDGE_NAME,
    EDGE_LOGICAL_ID,
    EVENT_LOGICAL_ID,
    LINK_NAME,
    LINK_LOGICAL_ID,
    LINK_INTERNAL_ID,
    INTERFACE,
    INTERFACE_NAME,
    ISP,
    GATEWAY_LOGICAL_ID,
    SEGMENT_LOGICAL_ID,
    SEGMENT_NAME,
    PROFILE_NAME,
    APP_NAME,
    APP_CATEGORY,
    PEER_NAME,
    PEER_LOGICAL_ID,
    SRC_LINK_LOGICAL_ID,
    SRC_LINK_NAME,
    SRC_INTERFACE_NAME,
    DST_LINK_LOGICAL_ID,
    DST_LINK_NAME,
    DST_INTERFACE_NAME,
    NSD_LOGICAL_ID,
    NSD_PUBLIC_IP,
    GATEWAY_IP,
    EDGE_IP,
    SOURCE_IP,
    SOURCE_MAC,
    DEST_IP,
    DEST_FQDN,
    DEST_DOMAIN,
    DEST_PORT,
)
