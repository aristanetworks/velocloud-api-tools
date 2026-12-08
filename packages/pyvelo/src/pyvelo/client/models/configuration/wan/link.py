"""A WAN link of the ``WAN`` module, with its static SLA and CoS settings."""

import uuid
from typing import Annotated, Any, Literal

from pydantic import MISSING, Field, field_validator

from pyvelo.client.models.configuration.common import AddressType
from pyvelo.core import Alias, NewItemId, ServerOwned, VcoModel
from pyvelo.core.fields import KeyField
from pyvelo.engine import annotations as rules
from pyvelo.engine.annotations import AddedHolds

from .common import (
    BandwidthMeasurement,
    DiscoveryMode,
    LinkType,
    WanMode,
)


class WanLinkStaticSla(VcoModel):
    latency_ms: int | float | str = 0
    jitter_ms: int | float | str = 0
    loss_pct: int | float | str = 0


class WanLinkCosEntry(VcoModel):
    bandwidth_guaranteed: bool = False
    bandwidth_percent: Annotated[int | float, Alias("bandwidthPct")] = 100
    default_class_of_service: bool = False
    dscp_tags: list[str]
    id: Annotated[uuid.UUID | MISSING, NewItemId()] = MISSING
    name: str
    policing: bool = False
    static_sla: Annotated[WanLinkStaticSla, Alias("staticSLA")] = Field(
        default_factory=WanLinkStaticSla
    )


class WanLinkCos(VcoModel):
    class_id: str | None = None
    classes_of_service: Annotated[
        list[WanLinkCosEntry],
        KeyField("name", alt="id", renames=True),
        rules.Provides("link_class", key="id"),
        rules.Provides("link_class", key="id", under="internalId"),
    ] = Field(default_factory=list)


class WanLink(VcoModel):
    logical_id: str | None = None
    internal_id: Annotated[uuid.UUID | MISSING, ServerOwned()] = MISSING
    addressing_version: AddressType = "IPv4"
    discovery: Annotated[DiscoveryMode, AddedHolds("USER_DEFINED")] = "USER_DEFINED"
    mode: WanMode = "PUBLIC"
    type_: Annotated[LinkType, Alias("type")]
    name: str
    isp: str | None = None

    # IPv4 addresses
    source_ip_address: str | None = None
    next_hop_ip_address: str | None = None
    public_ip_address: str | None | MISSING = MISSING
    virtual_ip_address: Literal[""] | None = None

    # IPv6 addresses
    source_ip_address_v6: str | None = None
    next_hop_ip_address_v6: str | None = None
    public_ip_address_v6: str | None = None
    preferred_family: str | None = "IPv4"

    # VLAN settings
    vlan_id: int = 0
    custom_vlan_id: bool = False
    enable8021_p: bool = False
    priority8021_p: int = 0

    # Bandwidth settings
    bw_measurement: BandwidthMeasurement = "SLOW_START"
    upstream_mbps: str | None = None
    downstream_mbps: str | None = None
    dynamic_bw_adjustment_enabled: bool = False

    # Interface configuration
    interfaces: list[str] = Field(default_factory=list)
    mtu: Annotated[int, Alias("MTU")] = 1500
    pmtud_disabled: bool = False
    overhead_bytes: int = 0
    dscp_tag: str = ""

    # SLA and QoS settings (complex nested objects - keep flexible for now)
    static_sla: Annotated[WanLinkStaticSla, Alias("staticSLA")] = Field(
        default_factory=WanLinkStaticSla
    )
    classes_of_service: WanLinkCos = Field(default_factory=WanLinkCos)
    static_sla_enabled: bool = False
    class_of_service_enabled: Annotated[bool, Alias("classesofServiceEnabled")] = False
    strict_ip_precedence: bool = False

    # Link behavior flags
    backup_only: bool = False
    hot_standby: bool = False
    min_active_links: int = 1
    udp_hole_punching: bool = False
    encrypt_overlay: bool = True

    # Status and reachability
    last_active: int | str | None | MISSING = MISSING
    orchestrator_service_reachable: bool | MISSING = (
        MISSING  # only present for PRIVATE-mode links
    )
    orchestrator_service_reachable_backup: bool | MISSING = (
        MISSING  # only present for PRIVATE-mode links
    )

    # Description
    description: str = ""

    # MPLS network
    mpls_network: str | MISSING = ""
    private_network: dict[str, Any] | None = None
    enhanced_dba: Annotated[bool, Alias("enhancedDBA")] = False
    severely_rate_limited: bool = False
    wireless_access_type: str = "TERRESTRIAL"

    @field_validator("last_active", mode="before")
    @classmethod
    def handle_empty_last_active(cls, v: object) -> object:
        if v == "":
            return None
        return v
