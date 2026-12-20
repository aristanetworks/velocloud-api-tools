"""Entity names shared by client operations and their consumers."""

from dataclasses import dataclass
from typing import Literal

type FrameEntity = Literal[
    "enterprise",
    "edge",
    "gateway",
    "link",
    "interface",
    "path",
    "peer",
    "nsd_tunnel",
    "segment",
    "nni",
    "app",
    "isp",
    "app_category",
    "source_ip",
    "dest_ip",
    "dest_fqdn",
    "dest_domain",
    "dest_port",
    "event",
    "profile",
    "site",
    "nsd",
    "firewall_idps",
    "firewall_url_category",
    "firewall_malicious_ip",
    "firewall_url_reputation",
    "firewall_log_entry",
    "group",
]

type Entity = (
    FrameEntity
    | Literal[
        "partner",
        "network_service",
        "object_group",
        "user",
        "role",
        "api_token",
        "certificate",
        "license",
        "alert",
        "route",
        "bgp_peer",
        "bfd_peer",
        "tunnel",
        "software_image",
        "property",
        "diagnostic_bundle",
        "css_site",
        "cloud_security_service",
        "module",
        "configuration",
        "device",
        "flow",
        "destination",
        "firewall_rule",
        "gateway_pool",
        "branding_asset",
        "migration",
        "system",
        "cluster",
        "websocket",
        "dynamic",
    ]
)


@dataclass(frozen=True, slots=True)
class Relationship:
    """Known containment and creation behavior. None means unverified."""

    parents: tuple[Entity, ...] | None = None
    origin: Literal["user", "derived", "system"] | None = None


def relationship(entity: Entity) -> Relationship:
    """Return only verified facts for the specific entity."""
    if entity == "css_site":
        return Relationship(("cloud_security_service", "edge"), "derived")
    return Relationship()
