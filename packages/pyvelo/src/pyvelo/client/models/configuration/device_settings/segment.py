"""A segment of ``deviceSettings``: its routing, VPN and service settings.

``DeviceSegment`` holds a segment's BGP, OSPF, BFD, multicast, VPN hubs and
Edge-to-Edge, handoff Gateways, Edge Direct, ECMP, NetFlow, syslog, DNS and cloud
security settings.
"""

import uuid
from typing import Annotated, Any, ClassVar, Literal, Self

from pydantic import (
    MISSING,
    BeforeValidator,
    ConfigDict,
    Discriminator,
    Field,
    RootModel,
    SerializeAsAny,
    Tag,
    field_validator,
    model_validator,
)

from pyvelo.client.models.configuration.common import SegmentMetadata
from pyvelo.core import (
    Alias,
    ConfigContext,
    GatewayLogicalId,
    NameOf,
    NewItemId,
    NoneIsFalse,
    OwnsRef,
    Positional,
    RefOnly,
    Secret,
    ServerOwned,
    VcoModel,
)
from pyvelo.core.fields import (
    DefaultingModel,
    DefaultingScalar,
    HubRole,
    KeyField,
    Lenient,
    NoneIsTrue,
    Provides,
    Resolvable,
    WireOmit,
)
from pyvelo.core.identity import (
    BgpFilterIdentity,
    HubIdentity,
    NetworkServiceIdentity,
    SegmentIdentity,
)
from pyvelo.engine import annotations as rules
from pyvelo.engine.annotations import Default, LayerFlag, Layering, Readded
from pyvelo.engine.checks import invalid_bgp_neighbor_ip

from .common import (
    ON_EDGE,
    ON_EVERY,
    ON_PROFILE,
    AdvertiseDefaultRoutes,
    AdvertiseDefaultRoutesMethod,
    DeviceSettingsRef,
    LanSideNatRuleType,
    OspfAreaId,
    OspfAreaType,
    OspfExternalRouteType,
    ProviderRef,
    null_is_default,
)

MARKER = LayerFlag(shown=False)
SELECTOR = LayerFlag(shown=True)
_INHERITS = Layering("inheritable", rules.Presence())
_INHERITS_WHEN_OMITTED = Layering(
    "inheritable", rules.Presence(inherit_on_owned_omission=True)
)
_DNS_INHERITS = Layering(
    "inheritable",
    rules.Presence(inherit_on_owned_omission=True, profile_base=True),
)


class BfdRuleBase(VcoModel):
    detect_multiplier: int = 3
    receive_interval: int = 300
    transmit_interval: int = 300
    local_address: Annotated[
        str, rules.Related("differ", ("localAddress", "peerAddress"))
    ]
    peer_address: str
    multi_hop: bool = False


class BfdRuleNsd(BfdRuleBase):
    data_center_public_ip: str


class SegmentBfd(VcoModel):
    enabled: bool = False
    override: Annotated[bool, MARKER] = True
    rules: Annotated[list[BfdRuleBase], KeyField("peer_address")] = Field(
        default_factory=list
    )
    rules_v6: Annotated[list[BfdRuleBase], KeyField("peer_address")] = Field(
        default_factory=list
    )


class SegmentEdgeDirectProviderConfig(VcoModel):
    enabled: bool = False
    use_all_public_wan_links: bool = True


class EdgeDirectKeepalive(VcoModel):
    destination_ip: str = ""
    interval_seconds: int = 5
    payload_size: int = 0
    source_ip: str = ""


class EdgeDirectIkeAuth(VcoModel):
    authentication_method: str | MISSING = MISSING
    ike_id: str = ""
    ike_id_type: str = "IPv4"
    peer_ike_id: str | MISSING = MISSING
    peer_ike_id_type: str | MISSING = MISSING
    psk: Annotated[str | MISSING, Secret()] = MISSING
    psk_type: Literal["alpha"] = "alpha"
    comment: Annotated[str | MISSING, Alias("__comment__")] = MISSING


_FILTER_NAMES = Resolvable(BgpFilterIdentity, lambda i: i.id)
_SAME_AS_OUTBOUND_OR_FILTER = rules.RefersTo(
    "bgp_filter", none=("sameAsOutbound",), scope="segment"
)


class BgpFilterIds(VcoModel):
    ids: Annotated[
        list[uuid.UUID],
        _FILTER_NAMES,
        rules.RefersTo("bgp_filter", scope="segment"),
    ] = Field(default_factory=list)


class EdgeDirectBgpNeighbor(VcoModel):
    neighbor_ip: str | MISSING = MISSING
    local_ip: Annotated[str | MISSING, Alias("localIP")] = MISSING
    id_: Annotated[str | MISSING, Alias("id")] = MISSING
    neighbor_as: Annotated[int | str | None | MISSING, Alias("neighborAS")] = MISSING
    max_hop: str | None | MISSING = MISSING
    uplink: bool | MISSING = MISSING
    allow_as: Annotated[bool | MISSING, Alias("allowAS")] = MISSING
    default_route: bool | MISSING = MISSING
    enable_bfd: bool | MISSING = MISSING
    enable_md5: bool | MISSING = MISSING
    md5_password: Annotated[str | None | MISSING, Secret()] = MISSING
    neighbor_tag: str | None | MISSING = MISSING
    keepalive: str | None | MISSING = MISSING
    holdtime: str | None | MISSING = MISSING
    connect: str | None | MISSING = MISSING
    inbound_filter: BgpFilterIds | MISSING = MISSING
    outbound_filter: BgpFilterIds | MISSING = MISSING
    default_route_filter_ids: Annotated[
        str | list[uuid.UUID | Literal["sameAsOutbound"]] | MISSING,
        _FILTER_NAMES,
        rules.MostItems(1),
        _SAME_AS_OUTBOUND_OR_FILTER,
    ] = MISSING


class EdgeDirectTunnel(VcoModel):
    nvs_public_ip: str = ""
    local_link_ip: str = ""
    peer_link_ip: str = ""
    keepalive: EdgeDirectKeepalive = Field(default_factory=EdgeDirectKeepalive)
    ike_auth: EdgeDirectIkeAuth = Field(default_factory=EdgeDirectIkeAuth)
    inner_src_ip: str | MISSING = MISSING
    inner_src_ip_mask: str | MISSING = MISSING
    inner_dest_ip: str | MISSING = MISSING
    inner_dest_ip_mask: str | MISSING = MISSING
    connect_peer_name: str | MISSING = MISSING
    comment: Annotated[str | MISSING, Alias("__comment__")] = MISSING
    bgp_neighbor: Annotated[
        EdgeDirectBgpNeighbor | list[EdgeDirectBgpNeighbor] | MISSING, Positional()
    ] = MISSING


_NO_SITE_RESET = rules.ResetOnRemove(
    replacement="state a replacement or delete the site"
)


class EdgeDirectSiteData(VcoModel):
    enabled: Annotated[bool, rules.ResetOnRemove(json=True)] = True
    link_internal_logical_id: Annotated[uuid.UUID, _NO_SITE_RESET]
    interface_logical_name: Annotated[str | MISSING, _NO_SITE_RESET] = MISSING
    use_custom_source_ip: Annotated[bool | MISSING, rules.ResetOnRemove(json=False)] = (
        MISSING
    )
    custom_source_ip: Annotated[str | MISSING, rules.ResetOnRemove("")] = MISSING
    inner_cidr_ip: Annotated[str | MISSING, _NO_SITE_RESET] = MISSING
    inner_cidr_prefix: Annotated[int | MISSING, _NO_SITE_RESET] = MISSING
    primary_tunnel: Annotated[EdgeDirectTunnel, _NO_SITE_RESET] = Field(
        default_factory=EdgeDirectTunnel
    )
    backup_tunnel: Annotated[EdgeDirectTunnel | MISSING, _NO_SITE_RESET] = MISSING
    max_tunnels_per_ike_identity: Annotated[int | MISSING, rules.ResetOnRemove(1)] = (
        MISSING
    )


class EdgeDirectSite(VcoModel):
    logical_id: uuid.UUID | MISSING = MISSING
    data: EdgeDirectSiteData


class SegmentEdgeDirectProvider(VcoModel):
    config: SegmentEdgeDirectProviderConfig
    logical_id: uuid.UUID
    sites: Annotated[list[EdgeDirectSite], KeyField("logical_id")] = Field(
        default_factory=list
    )


class SegmentEdgeDirect(VcoModel):
    enabled: bool = False
    # VCO: an edge write deletes every stored site it does not submit
    override: Annotated[
        bool,
        LayerFlag(shown=True, keep=("providers[].sites",), drop_without="providers"),
    ] = False
    provider: ProviderRef = Field(
        default_factory=lambda: ProviderRef(ref="deviceSettings:edgeDirectNvs:provider")
    )
    providers: Annotated[list[SegmentEdgeDirectProvider], KeyField("logical_id")] = (
        Field(default_factory=list)
    )
    route_maps: Annotated[list[Any] | MISSING, ServerOwned()] = MISSING
    route_maps_version: Annotated[str | MISSING, ServerOwned()] = MISSING


class SegmentHubInterconnect(VcoModel):
    enabled: bool


class GatewayListItem(VcoModel):
    logical_id: GatewayLogicalId
    ipsec_detail: dict[str, Any] | MISSING = MISSING


class HandoffGatewayRow(VcoModel):
    """An item of a handoff section's ``gateways`` list: a row the VCO writes itself.

    Its ID is kept as stored, as text. A VCO stores a plain UUID in most rows and
    another text form in some, where ``gatewayList`` stores the ``gateway`` prefix.
    """

    logical_id: str


class SegmentHandoffGateways(VcoModel):
    auto_select: bool = False
    gateway_list: Annotated[list[GatewayListItem], KeyField("logical_id")] = Field(
        default_factory=list
    )
    override: Annotated[bool, MARKER] = True
    gateways: Annotated[list[HandoffGatewayRow], KeyField("logical_id")] = Field(
        default_factory=list
    )


SegmentVrrp = RootModel[dict[str, Any] | None]


class VpnHub(VcoModel):
    name: Annotated[str, NameOf(HubIdentity)]
    type_: Annotated[
        Literal["edgeHub", "edgeHubCluster"],
        Alias("type"),
        Resolvable(HubIdentity, lambda i: i.type_),
    ]
    logical_id: Annotated[uuid.UUID, Resolvable(HubIdentity, lambda i: i.logical_id)]


class IsolationConfig(VcoModel):
    enabled: bool = False


class DynamicVpnConfig(VcoModel):
    enabled: bool = True
    type_: Annotated[Literal["DIRECT", "RELAY"], Alias("type")] = "DIRECT"
    timeout: int = 180
    isolation: IsolationConfig = Field(default_factory=IsolationConfig)


class VpnProfileIsolation(VcoModel):
    enabled: bool = False
    profile_logical_id: str | None = None
    isolate_dynamic: bool = True


class EdgeToEdgeDetail(VcoModel):
    isolation: IsolationConfig = Field(default_factory=IsolationConfig)
    use_cloud_gateway: bool = True
    encryption_protocol: Literal["GROUP_IPSEC", "AES_128_GCM", "AES_256_GCM"] = (
        "GROUP_IPSEC"
    )
    dynamic: DynamicVpnConfig = Field(default_factory=DynamicVpnConfig)
    vpn_hubs: Annotated[
        list[VpnHub],
        KeyField("logical_id", label="name"),
        HubRole("bridge"),
        rules.UsedOnlyWhen("edgeToEdge", (True,), above=1, section=True),
    ] = Field(default_factory=list)
    auto_select_vpn_hubs: bool = False
    isolation_group_id: None = None
    isolation_groups: Annotated[list[Any], rules.MostItems(0)] = Field(
        default_factory=list
    )
    profile_isolation: VpnProfileIsolation | MISSING = MISSING


class EdgeToEdgeHub(VcoModel):
    enabled: bool = False
    ref: DeviceSettingsRef = "deviceSettings:vpn:edgeHub"
    vpn_hubs: Annotated[
        list[VpnHub],
        KeyField("logical_id", label="name"),
        HubRole("hub"),
        rules.UsedOnlyWhen("enabled", (True,), section=True),
    ] = Field(default_factory=list)


class SegmentVpn(VcoModel):
    enabled: bool = False
    edge_to_data_center: bool = False
    conditional_backhaul: bool = False
    ref: DeviceSettingsRef = "deviceSettings:vpn:dataCenter"
    hub_edges: Annotated[EdgeToEdgeHub, Alias("edgeToEdgeHub")] = Field(
        default_factory=EdgeToEdgeHub
    )
    edge_to_edge: bool = False
    edge_to_edge_detail: EdgeToEdgeDetail = Field(default_factory=EdgeToEdgeDetail)
    backhaul_edges: Annotated[
        list[VpnHub],
        Alias("backHaulEdges"),
        KeyField("logical_id", label="name"),
        HubRole("backhaul"),
        Provides("backhaul_hub", key="logical_id", per_segment=True),
    ] = Field(default_factory=list)


class SegmentStaticGroup(VcoModel):
    multicast_groups: list[str] = Field(default_factory=list)
    rp_address: str


class MulticastRp(VcoModel):
    type_: Annotated[Literal["STATIC"], Alias("type")] = "STATIC"
    static_groups: Annotated[
        list[SegmentStaticGroup], KeyField("rp_address"), rules.MostItems(least=1)
    ] = Field(default_factory=list)


class PimOnWanOverlay(VcoModel):
    enabled: bool = False
    type_: Annotated[Literal["SOURCE_IP"], Alias("type")] = "SOURCE_IP"
    source_cidr_ip: Annotated[
        str | None, rules.UsedOnlyWhen("type", ("SOURCE_IP",))
    ] = None
    source_interface: str | None = None


class SegmentMulticast(VcoModel):
    enabled: bool = False
    rp: Annotated[MulticastRp, rules.UsedOnlyWhen("enabled", (True,))] = Field(
        default_factory=MulticastRp
    )
    pim_on_wan_overlay: PimOnWanOverlay = Field(default_factory=PimOnWanOverlay)
    pim_keep_alive_timer_seconds: Annotated[int | None, null_is_default(210)] = None
    pim_prune_interval_seconds: Annotated[int | None, null_is_default(60)] = None
    igmp_host_query_interval_seconds: Annotated[int | None, rules.Dead()] = None
    igmp_max_query_response: Annotated[int | None, rules.Dead()] = None
    override: Annotated[bool, MARKER] = True


class OspfAggregation(VcoModel):
    prefix: str
    prefix_length: int
    tag: int | None = None
    no_advertise: bool = False
    metric: int | None = None
    metric_type: OspfExternalRouteType = "E1"


class OspfBgpConfig(VcoModel):
    enabled: bool = False
    metric: int = 20
    metric_type: OspfExternalRouteType = "E2"


class SegmentOspfArea(VcoModel):
    id_: Annotated[OspfAreaId, Alias("id")]
    name: Annotated[str, DefaultingScalar(str, default="")] = ""
    type_: Annotated[OspfAreaType, Alias("type")] = "normal"


class SegmentOspfBase(VcoModel):
    aggregation: Annotated[
        list[OspfAggregation], KeyField("prefix", "prefix_length")
    ] = Field(default_factory=list)
    enabled: bool = False
    areas: Annotated[
        list[SegmentOspfArea],
        KeyField("id_", label="name"),
        rules.Provides("ospf6_area", key="id_", scope="segment"),
    ] = Field(default_factory=list)
    default_routes: AdvertiseDefaultRoutes = "NONE"
    default_prefixes: bool = False
    bgp: OspfBgpConfig = Field(default_factory=OspfBgpConfig)
    default_route_advertise: AdvertiseDefaultRoutesMethod = "NONE"


class SegmentOspf(SegmentOspfBase):
    areas: Annotated[
        list[SegmentOspfArea],
        KeyField("id_", label="name"),
        rules.Provides("ospf_area", key="id_", scope="segment"),
    ] = Field(default_factory=list)
    v6_detail: Annotated[SegmentOspfBase, Readded()] = Field(
        default_factory=SegmentOspfBase
    )


class BgpNetwork(VcoModel):
    cidr_ip: str
    prefix_length: Annotated[int, Alias("cidrPrefix")]


class BgpAggregation(VcoModel):
    prefix: str
    prefix_length: int
    as_set: bool = False
    summary_only: bool = False


BgpFilterMatchType = Literal["PREFIX", "COMMUNITY", "PREFIXV6"]
BgpFilterActionType = Literal["PERMIT", "DENY"]
BgpFilterActionValueType = Literal[
    "NONE", "COMMUNITY", "AS_PATH_PREPEND", "LOCAL_PREFERENCE", "METRIC"
]


class BgpFilterMatch(VcoModel):
    type_: Annotated[BgpFilterMatchType, Alias("type")] = "PREFIX"
    value: str
    exact_match: bool = True


class BgpFilterActionValue(VcoModel):
    type_: Annotated[BgpFilterActionValueType, Alias("type")] = "NONE"
    value: str = ""
    community_additive: bool = False


class BgpFilterAction(VcoModel):
    type_: Annotated[BgpFilterActionType, Alias("type")] = "DENY"
    values: Annotated[list[BgpFilterActionValue], Positional()] = Field(
        default_factory=list
    )


class BgpFilterRule(VcoModel):
    match: BgpFilterMatch
    action: BgpFilterAction


class BgpFilter(VcoModel):
    id_: Annotated[uuid.UUID | MISSING, Alias("id"), NewItemId()] = MISSING
    name: str
    is_locked_by_profile: Annotated[
        bool,
        WireOmit.OTHER_LAYER,
        Layering("profile_only"),
        Default(json=False, layers=ON_PROFILE),
    ] = False
    rules: Annotated[list[BgpFilterRule], Positional()] = Field(default_factory=list)
    version: str | MISSING = MISSING


def _same_as_outbound() -> list[uuid.UUID | Literal["sameAsOutbound"]]:
    return ["sameAsOutbound"]


type DefaultRouteFilterIds = list[uuid.UUID | Literal["sameAsOutbound"]] | Literal[""]
_SOURCE_INTERFACE = rules.RefersTo("source_interface", none=("",))


class BgpNeighbor(VcoModel):
    neighbor_ip: Annotated[
        str, rules.Check("invalid_bgp_neighbor_ip", invalid_bgp_neighbor_ip)
    ]
    neighbor_as: Annotated[str, Alias("neighborAS")]
    inbound_filter: BgpFilterIds = Field(default_factory=BgpFilterIds)
    outbound_filter: BgpFilterIds = Field(default_factory=BgpFilterIds)
    max_hop: str = "1"
    local_ip: Annotated[
        str | MISSING,
        Alias("localIP"),
        rules.UsedOnlyWhen("sourceInterface", ("",)),
    ] = MISSING
    source_interface: Annotated[
        str, rules.RefersTo("loopback", none=("",), scope="segment")
    ] = ""
    uplink: bool = False
    allow_as: Annotated[bool, Alias("allowAS")] = False
    default_route: bool = False
    default_route_filter_ids: Annotated[
        DefaultRouteFilterIds,
        _FILTER_NAMES,
        rules.MostItems(1),
        _SAME_AS_OUTBOUND_OR_FILTER,
    ] = Field(default_factory=_same_as_outbound)
    enable_bfd: bool = False
    keepalive: str = "60"
    holdtime: Annotated[
        str, rules.Related("at_least_times", ("holdtime", "keepalive"))
    ] = "180"
    connect: str = "120"
    enable_md5: bool = False
    md5_password: Annotated[str, Secret()] = ""
    id_: Annotated[
        uuid.UUID | MISSING, Alias("id"), rules.NewItemId(identity=False)
    ] = MISSING


class BgpDefaultRoute(VcoModel):
    enabled: bool = False
    advertise: Literal["CONDITIONAL"] = "CONDITIONAL"
    default_route_filter_ids: Annotated[
        DefaultRouteFilterIds,
        _FILTER_NAMES,
        rules.MostItems(1),
        _SAME_AS_OUTBOUND_OR_FILTER,
    ] = Field(default_factory=_same_as_outbound)


class BgpOspfConfig(VcoModel):
    enabled: Annotated[bool, DefaultingScalar(bool, default=False)] = False
    metric: Annotated[int, DefaultingScalar(int, default=20)] = 20


def _none_to_empty_object(value: Any) -> Any:
    """Normalize nullable effective-configuration objects to their defaults."""
    return {} if value is None else value


class BgpBase(VcoModel):
    aggregation: Annotated[
        list[BgpAggregation], KeyField("prefix", "prefix_length")
    ] = Field(default_factory=list)
    propagate_uplink: Annotated[bool, NoneIsFalse] = False
    overlay_prefix: Annotated[bool, NoneIsTrue] = True
    connected_routes: Annotated[bool, NoneIsTrue] = True
    ospf: Annotated[BgpOspfConfig, Lenient(_none_to_empty_object)] = Field(
        default_factory=BgpOspfConfig
    )
    disable_as_path_carry_over: Annotated[
        bool, NoneIsFalse, Alias("disableASPathCarryOver")
    ] = False
    default_route: Annotated[BgpDefaultRoute, Lenient(_none_to_empty_object)] = Field(
        default_factory=BgpDefaultRoute
    )
    neighbors: Annotated[list[BgpNeighbor], KeyField("neighbor_ip")] = Field(
        default_factory=list
    )
    filters: Annotated[
        list[BgpFilter],
        KeyField("name", alt="id_", renames=True),
        rules.MostItems(0),
    ] = Field(default_factory=list)
    networks: Annotated[
        list[BgpNetwork],
        DefaultingModel(list[BgpNetwork], default_factory=list),
        KeyField("cidr_ip", "prefix_length"),
    ] = Field(default_factory=list)


class SegmentBgp(BgpBase):
    filters: Annotated[
        list[BgpFilter],
        KeyField("name", alt="id_", renames=True),
        rules.Provides("bgp_filter", key="id_", scope="segment"),
    ] = Field(default_factory=list)
    enabled: bool = False
    override: Annotated[bool, NoneIsFalse, MARKER] = True
    asn: Annotated[str | None, Alias("ASN")] = None
    router_id: str | None = None
    uplink_community: str | None = None
    is_edge: Annotated[bool, WireOmit.PROFILE, rules.NoDefault()] = True
    keepalive: Annotated[str, DefaultingScalar(str, default="60")] = "60"
    holdtime: Annotated[
        str,
        DefaultingScalar(str, default="180"),
        rules.Related("at_least_times", ("holdtime", "keepalive"), factor=3),
    ] = "180"
    enable_graceful_restart: bool = False
    gr_restart_time: Annotated[str, Alias("restarttime")] = "120"
    gr_stale_path_time: Annotated[str, Alias("stalepathtime")] = "300"
    v6_detail: BgpBase = Field(default_factory=BgpBase)


class EcmpHashParams(VcoModel):
    src_ip: bool = True
    dest_ip: bool = True
    src_port: bool = True
    dest_port: bool = True
    protocol: bool = True


class EcmpLoadSharing(VcoModel):
    hash_params: EcmpHashParams


class SegmentEcmp(VcoModel):
    override: Annotated[bool, NoneIsFalse, MARKER] = True
    enabled_for_nsd: Annotated[bool, Alias("enabledForNSD")] = False
    enabled_for_interface: bool = False
    maximum_paths: int = 2
    load_sharing: EcmpLoadSharing
    as_path_multipath_relax: bool = False


def _whole_number_to_text(value: object) -> object:
    """*value* as its decimal text if it is an ``int`` but not a ``bool``, else as is.

    The VCO stores and accepts a static route's prefix only as text, so a
    number given for it is held as the text the VCO reads.
    """
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return value


class StaticRoute(VcoModel):
    destination: str
    netmask: str
    source_ip: Annotated[
        str | None, rules.UsedOnlyWhen("vlanId", unless=(None,), required=True)
    ] = None
    gateway: str
    cost: int = 0
    preferred: bool = True
    description: Annotated[str | None, rules.EMPTY_IS_NULL] = None
    cidr_prefix: Annotated[str, BeforeValidator(_whole_number_to_text)]
    wan_interface: Annotated[
        str,
        rules.RefersTo(
            "interface", none=("",), beside="subinterfaceId", per_segment=True
        ),
    ] = ""
    icmp_probe_logical_id: Annotated[
        uuid.UUID | None,
        rules.RefersTo("icmp_probe", none=(None,), scope="segment"),
    ] = None
    vlan_id: int | None = None
    advertise: bool = True
    subinterface_id: int = -1


class StaticRouteV6(StaticRoute):
    source_ip: str | None = None


IcmpProbeType = Literal["NONE", "802.1Q"]


class ICMPProbe(VcoModel):
    destination_ip: str
    enabled: bool = True
    frequency_seconds: str | int
    logical_id: uuid.UUID
    name: str
    next_hop_ip: Annotated[
        str | None, rules.UsedOnlyWhen("vlanId", unless=(-1,), required=True)
    ] = ""
    probe_type: IcmpProbeType = "NONE"
    source_ip: Annotated[
        str | None, rules.UsedOnlyWhen("vlanId", unless=(-1,), required=True)
    ] = ""
    threshold: str | int
    vlan_id: int = -1

    @model_validator(mode="after")
    def _validate_vlan_source_nexthop(self) -> Self:
        has_vlan = self.vlan_id not in (-1, None)
        has_source = bool(self.source_ip)
        has_nexthop = bool(self.next_hop_ip)
        if any([has_vlan, has_source, has_nexthop]) and not all(
            [has_vlan, has_source, has_nexthop]
        ):
            missing = []
            if not has_vlan:
                missing.append("vlan_id")
            if not has_source:
                missing.append("source_ip")
            if not has_nexthop:
                missing.append("next_hop_ip")
            raise ValueError(
                f"When any of vlan_id/source_ip/next_hop_ip are set, all three "
                f"are required. Missing: {', '.join(missing)}"
            )
        return self


class ICMPResponder(VcoModel):
    enabled: bool = True
    ip_address: str
    name: str
    logical_id: uuid.UUID
    mode: str


NsdType = Literal["dataCenter", "nvsViaEdgeService"]


def _int_to_str(v: Any) -> Any:
    return str(v) if isinstance(v, int) else v


class NsdRouteBase(VcoModel):
    name: str | None = None
    advertise: bool = False
    cidr_ip: str
    cidr_prefix: Annotated[str, BeforeValidator(_int_to_str)]
    netmask: Annotated[str, Alias("netMask")]
    cost: int = 5
    destination: str
    is_static: bool = True
    nsd_logical_id: uuid.UUID
    nsd: str = ""
    ip_version: Literal["IPv4", "IPv6"] = "IPv4"
    preferred: bool = True


class NsdEdgeRoute(NsdRouteBase):
    nsd_type: Literal["nvsViaEdgeService"] = "nvsViaEdgeService"
    gateway: Literal["PRIMARY", "BACKUP0"] | None = None
    metric: int = 5
    tunnel_protocol: Literal["IPSEC"] = "IPSEC"


class NsdVcgRoute(NsdRouteBase):
    nsd_type: Literal["dataCenter"] = "dataCenter"
    next_hop: Annotated[list[str], Positional()] = Field(default_factory=list)
    gateway_logical_id: GatewayLogicalId | None = None
    gateway_name: str | MISSING = MISSING


def _nsd_route_discriminator(v: Any) -> str:
    if isinstance(v, dict):
        stated = v.get("nsdType", v.get("nsd_type"))
        if stated is not None:
            return str(stated)
        for key in ("next_hop", "nextHop", "gateway_logical_id", "gatewayLogicalId"):
            if key in v:
                return "dataCenter"
        return "nvsViaEdgeService"
    return getattr(v, "nsd_type", "nvsViaEdgeService")


NsdRoute = Annotated[
    Annotated[NsdEdgeRoute, Tag("nvsViaEdgeService")]
    | Annotated[NsdVcgRoute, Tag("dataCenter")],
    Discriminator(_nsd_route_discriminator),
]


NSD_KEY = KeyField(
    "nsd_logical_id",
    "gateway_logical_id",
    "gateway",
    "cidr_ip",
    "cidr_prefix",
    optional=("gateway_logical_id", "gateway"),
)
NSD_FIXED = rules.FixedList(
    editable=("cost", "preferred", "advertise"),
    derived_from="routes configured on the attached NSD",
)


class SegmentRoutes(VcoModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="allow")

    icmp_probes: Annotated[
        list[ICMPProbe],
        KeyField("name", alt="logical_id", renames=True),
        rules.Provides("icmp_probe", key="logical_id", scope="segment"),
        rules.Unique(("vlanId", "destinationIp"), scope="segment"),
    ] = Field(default_factory=list)
    icmp_responders: Annotated[
        list[ICMPResponder], KeyField("name", alt="logical_id", renames=True)
    ] = Field(default_factory=list)
    static: Annotated[
        list[StaticRoute],
        KeyField("destination", "cidr_prefix", "gateway", "wan_interface"),
    ] = Field(default_factory=list)
    static_v6: Annotated[
        list[StaticRouteV6],
        Alias("staticV6"),
        KeyField("destination", "cidr_prefix", "gateway", "wan_interface"),
    ] = Field(default_factory=list)
    nsd: Annotated[list[SerializeAsAny[NsdRoute]], NSD_KEY, NSD_FIXED] = Field(
        default_factory=list
    )
    nsd_v6: Annotated[
        list[SerializeAsAny[NsdRoute]], Alias("nsdV6"), NSD_KEY, NSD_FIXED
    ] = Field(default_factory=list)


class SegmentAuthentication(VcoModel):
    """A segment's authentication settings.

    The data holds a stub (``ref``) and nothing that says which authentication
    service it is: the ``deviceSettings:authentication`` row of the segment
    says it, and ``service`` is that row's service (a ``RefOnly`` field, not
    part of the data on the wire).
    """

    # Effective configurations use an empty object when no authentication
    # service is resolved. Keep that object round-trippable instead of
    # converting it to MISSING, because this model is also used for updates.
    ref: DeviceSettingsRef | MISSING = MISSING
    override: Annotated[bool, SELECTOR] = True
    source_interface: Annotated[str, _SOURCE_INTERFACE, Default("", ON_EVERY)] = ""
    service: Annotated[
        uuid.UUID | None | MISSING,
        RefOnly(default="deviceSettings:authentication"),
        Resolvable(NetworkServiceIdentity, lambda i: i.logical_id),
    ] = MISSING


class NatRule(VcoModel):
    type_: Annotated[LanSideNatRuleType, Alias("type")]
    dest_cidr_ip: str | None = None
    dest_cidr_prefix: int | None = None
    dest_netmask: str | None = None
    src_cidr_ip: str | None = None
    src_cidr_prefix: int | None = None
    src_netmask: str | None = None
    description: Annotated[str | None, rules.EMPTY_IS_NULL] = None
    inside_cidr_ip: str
    inside_cidr_prefix: int
    inside_netmask: str
    inside_port: int = -1
    outside_cidr_ip: str
    outside_cidr_prefix: int
    outside_netmask: str
    outside_port: int = -1

    @field_validator("dest_cidr_prefix", "src_cidr_prefix", mode="before")
    @classmethod
    def empty_str_to_none(cls, v: object) -> object:
        return None if v == "" else v


class NatDualRule(VcoModel):
    description: Annotated[str | None, rules.EMPTY_IS_NULL] = None
    src_inside_cidr_ip: str
    src_inside_cidr_prefix: int
    src_outside_cidr_ip: str
    src_outside_cidr_prefix: int
    dest_inside_cidr_ip: str
    dest_inside_cidr_prefix: int
    dest_outside_cidr_ip: str
    dest_outside_cidr_prefix: int
    src_inside_netmask: str
    src_outside_netmask: str
    dest_inside_netmask: str
    dest_outside_netmask: str


_EMPTY_ON_PROFILE = rules.Default([], ON_PROFILE)


class SegmentLanSideNat(VcoModel):
    lan_to_lan_enabled: bool = False


class SegmentNat(VcoModel):
    override: Annotated[bool, MARKER] = True
    rules: Annotated[
        list[NatRule] | MISSING, Positional(), _EMPTY_ON_PROFILE, _INHERITS
    ] = MISSING
    dual_rules: Annotated[
        list[NatDualRule] | MISSING, Positional(), _EMPTY_ON_PROFILE, _INHERITS
    ] = MISSING
    lan_side_nat: Annotated[
        SegmentLanSideNat | MISSING,
        _INHERITS,
        Default({"lanToLanEnabled": False}, ON_PROFILE),
    ] = MISSING


class NetflowCollectorFilter(VcoModel):
    logical_id: uuid.UUID
    name: str
    type_: Annotated[str, Alias("type")]


class NetflowCollector(VcoModel):
    allow_all_segment: bool = False
    filter_list: Annotated[
        list[NetflowCollectorFilter], KeyField("logical_id", label="name")
    ] = Field(default_factory=list)
    logical_id: uuid.UUID
    name: str
    source_interface: Annotated[str, _SOURCE_INTERFACE] = ""
    type_: Annotated[str, Alias("type")]


type NetflowInterval = Annotated[int, Field(ge=60, le=300)]


class SegmentNetflowIntervals(VcoModel):
    flow_stats: NetflowInterval = 60
    flow_link_stats: NetflowInterval = 60
    tunnel_stats: NetflowInterval = 60
    vrf_table: NetflowInterval = 300
    application_table: NetflowInterval = 300
    interface_table: NetflowInterval = 300
    link_table: NetflowInterval = 300


class SegmentNetflow(VcoModel):
    enabled: bool = False
    override: Annotated[bool, MARKER] = True
    version: int = 10
    collectors: Annotated[
        list[NetflowCollector], KeyField("logical_id", label="name")
    ] = Field(default_factory=list)
    intervals: SegmentNetflowIntervals = Field(default_factory=SegmentNetflowIntervals)


SyslogSeverity = Literal[
    "INFO",
    "DEBUG",
    "ERR",
    "CRIT",
    "WARNING",
    "EMERG",
    "ALERT",
    "NOTICE",
]

SyslogRole = Literal["EDGE EVENT", "FIREWALL EVENT", "EDGE AND FIREWALL EVENT"]


class SyslogCollector(VcoModel):
    host: str
    port: int = 514
    roles: Annotated[list[SyslogRole], Positional(), rules.MostItems(1, least=1)] = (
        Field(default_factory=lambda: ["EDGE AND FIREWALL EVENT"])
    )
    all_segments: bool = True
    source_interface: Annotated[str, _SOURCE_INTERFACE] = ""
    protocol: Literal["UDP", "TCP"] = "UDP"
    severity: SyslogSeverity = "INFO"
    tag: str = ""


class SegmentSyslog(VcoModel):
    facility_code: str = "local0"
    enabled: bool = False
    collectors: Annotated[
        list[SyslogCollector],
        KeyField("host", "protocol", "port"),
        rules.MostItems(2),
    ] = Field(default_factory=list)
    override: Annotated[bool, MARKER] = True


class DnsProvider(VcoModel):
    # Effective configurations may expand a provider inline rather than return
    # its configuration ref. Preserve those VCO-specific fields for callers.
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="allow")

    ref: DeviceSettingsRef | MISSING = MISSING


class DnsPrimaryProvider(DnsProvider):
    service: Annotated[
        uuid.UUID | None | MISSING,
        RefOnly(default="deviceSettings:dns:primaryProvider"),
        Resolvable(NetworkServiceIdentity, lambda i: i.logical_id),
    ] = MISSING


class DnsBackupProvider(DnsProvider):
    service: Annotated[
        uuid.UUID | None | MISSING,
        RefOnly(default="deviceSettings:dns:backupProvider"),
        Resolvable(NetworkServiceIdentity, lambda i: i.logical_id),
    ] = MISSING


class DnsProviderItem(DnsProvider):
    name: str | None | MISSING = MISSING


class DnsPrimaryProviderItem(DnsProviderItem):
    service: Annotated[
        uuid.UUID | MISSING,
        Resolvable(NetworkServiceIdentity, lambda i: i.logical_id),
        RefOnly(default="deviceSettings:dns:primaryProvider", match_item=True),
        rules.FixedOnceStored("dns service", selects_record=False),
    ] = MISSING


class DnsBackupProviderItem(DnsProviderItem):
    service: Annotated[
        uuid.UUID | MISSING,
        Resolvable(NetworkServiceIdentity, lambda i: i.logical_id),
        RefOnly(default="deviceSettings:dns:backupProvider", match_item=True),
        rules.FixedOnceStored("dns service", selects_record=False),
    ] = MISSING


class DnsPrivateProviderItem(DnsProviderItem):
    service: Annotated[
        uuid.UUID | MISSING,
        Resolvable(NetworkServiceIdentity, lambda i: i.logical_id),
        RefOnly(default="deviceSettings:dns:privateProviders", match_item=True),
        rules.FixedOnceStored("dns service", selects_record=False),
    ] = MISSING


class LocalDomainItem(VcoModel):
    fqdn: str
    ipv4_address: list[str] = Field(default_factory=list)
    ipv6_address: list[str] = Field(default_factory=list)


class SegmentDns(VcoModel):
    primary_provider: Annotated[
        DnsPrimaryProvider | list[DnsPrimaryProviderItem],
        KeyField("service", label="name"),
        rules.PairedBy(("name",)),
        Positional(),
    ]
    backup_provider: Annotated[
        DnsBackupProvider | list[DnsBackupProviderItem],
        KeyField("service", label="name"),
        rules.PairedBy(("name",)),
        Positional(),
    ]
    private_providers: Annotated[
        DnsProvider | list[DnsPrivateProviderItem],
        KeyField("service", label="name"),
        rules.PairedBy(("name",)),
        Positional(),
    ]
    source_interface: Annotated[str, _SOURCE_INTERFACE] = ""
    override: Annotated[bool, NoneIsFalse, MARKER] = True
    local_dns: Annotated[list[LocalDomainItem], Alias("localDNS"), KeyField("fqdn")] = (
        Field(default_factory=list)
    )


class CssProviderRef(VcoModel):
    """A segment's cloud security service provider.

    A ``logical_id`` that holds a service owns the segment's
    ``deviceSettings:css:provider`` ref row; ``""`` holds none.
    """

    logical_id: Annotated[
        uuid.UUID | Literal[""],
        OwnsRef(
            "deviceSettings:css:provider",
            NetworkServiceIdentity,
            by=lambda i: i.logical_id,
            row="logicalId",
            per_segment=True,
        ),
        Resolvable(NetworkServiceIdentity, lambda i: i.logical_id),
    ] = ""
    ref: DeviceSettingsRef = "deviceSettings:css:provider"


class CssConfigBase(VcoModel):
    redirect: Literal["policy", "web", "all"] = "policy"


class CssConfigIpsecIkePropZscaler(VcoModel):
    protocol_version: Literal[2] = 2


class CssConfigIpsecBase(CssConfigBase):
    """An IPsec tunnel to the CSS, of Zscaler or of another provider."""

    encryption_algorithm: Literal["none", "AES_128_CBC", "AES_256_CBC"] = "none"
    tunneling_protocol: Literal["IPSEC"] = "IPSEC"


class CssConfigZscalerIpsec(CssConfigIpsecBase):
    authentication_algorithm: Literal["SHA_1", "SHA_256"] = "SHA_1"
    ike_proposal: Annotated[CssConfigIpsecIkePropZscaler, Alias("IKEPROP")] = Field(
        default_factory=CssConfigIpsecIkePropZscaler
    )


class CssConfigIpsecIkeProp(VcoModel):
    dh_group: Annotated[Literal[2], Alias("DHGroup")] = 2
    pfs: Annotated[Literal[0], Alias("PFS")] = 0
    authentication_algorithm: Literal["Any"] = "Any"
    authentication_method: Literal["PSK"] = "PSK"
    encryption_algorithm: Literal["Any"] = "Any"
    id_protect: Literal[False] = False
    life_time_seconds: Literal[86400] = 86400
    protocol_version: Literal[1, 2] = 2


class CssConfigIpsecIpsecProp(VcoModel):
    life_time_seconds: int = 28800


class CssConfigGenericIpsec(CssConfigIpsecBase):
    authentication_algorithm: Literal["SHA_1", "SHA_256", "MD5"] = "SHA_1"
    ike_proposal: Annotated[CssConfigIpsecIkeProp, Alias("IKEPROP")] = Field(
        default_factory=CssConfigIpsecIkeProp
    )
    ipsec_proposal: Annotated[CssConfigIpsecIpsecProp, Alias("IPSECPROP")] = Field(
        default_factory=CssConfigIpsecIpsecProp
    )


CssConfigIpsec = CssConfigZscalerIpsec | CssConfigGenericIpsec


class CssGreProp(VcoModel):
    keepalive_interval_secs: int = 5
    keepalive_retries: int = 3
    links: list[str] = Field(default_factory=list)


class CssConfigGre(CssConfigBase):
    tunneling_protocol: Literal["GRE"] = "GRE"
    greprop: Annotated[CssGreProp, Alias("GREPROP")] = Field(default_factory=CssGreProp)


CssConfig = CssConfigGre | CssConfigZscalerIpsec | CssConfigGenericIpsec


class CssIpsecSiteData(VcoModel):
    ike_id: str | MISSING = MISSING
    psk: Annotated[str | MISSING, Secret()] = MISSING
    ike_id_type: Literal["FQDN"] = "FQDN"
    psk_type: Literal["alpha"] = "alpha"


class CssSiteBase(VcoModel):
    logical_id: uuid.UUID | MISSING = MISSING


class CssIpsecSite(CssSiteBase):
    data: CssIpsecSiteData


class CssGreSiteAddressing(VcoModel):
    internal_router_ip: str
    internal_router_mask: str
    internal_zen_ip: str
    internal_zen_mask: str


class CssGreSiteData(VcoModel):
    use_custom_source_ip: bool = False
    custom_source_ip: str = ""
    link_internal_logical_id: uuid.UUID
    primary_addressing: CssGreSiteAddressing
    secondary_addressing: CssGreSiteAddressing


class CssGreSite(CssSiteBase):
    data: CssGreSiteData


def _css_site_kind(v: Any) -> str:
    data = v.get("data") if isinstance(v, dict) else getattr(v, "data", None)
    if isinstance(data, dict):
        keys = {key.replace("_", "").lower() for key in data}
        return "gre" if keys & _GRE_SITE_KEYS else "ipsec"
    return "gre" if isinstance(data, CssGreSiteData) else "ipsec"


_GRE_SITE_KEYS = {
    "usecustomsourceip",
    "customsourceip",
    "linkinternallogicalid",
    "primaryaddressing",
    "secondaryaddressing",
}

CssSite = Annotated[
    Annotated[CssIpsecSite, Tag("ipsec")] | Annotated[CssGreSite, Tag("gre")],
    Discriminator(_css_site_kind),
]


class SegmentCss(VcoModel):
    enabled: bool | MISSING = MISSING
    override: Annotated[bool, LayerFlag(shown=True, keep=("sites",))] = False
    provider: CssProviderRef | MISSING = MISSING
    config: CssConfig | MISSING = MISSING
    sites: Annotated[
        list[SerializeAsAny[CssSite]],
        rules.Default([], ON_EDGE),
        KeyField("logical_id"),
    ] = Field(default_factory=list)

    @field_validator("sites")
    @classmethod
    def _one_kind_of_site(
        cls, sites: list[SerializeAsAny[CssSite]]
    ) -> list[SerializeAsAny[CssSite]]:
        if len({type(site) for site in sites}) > 1:
            raise ValueError("sites are all IPsec or all GRE, never mixed")
        return sites


class SegmentOrc(VcoModel):
    enabled: bool = False
    network_prefix_v4_enabled: bool = False
    network_prefix_v6_enabled: bool = False
    community: str | None = None
    as_path_action: Annotated[
        Literal["DEFAULT", "CARRY_OWN_AS_ONLY"], Alias("ASPathAction")
    ] = "CARRY_OWN_AS_ONLY"


class DeviceSegment(VcoModel):
    """A segment of a device settings module.

    At the profile level ``segment`` owns the module's ``deviceSettings:segment``
    ref row: the row goes with the segment ID.
    """

    bfd: Annotated[
        SegmentBfd | MISSING,
        _INHERITS,
        rules.Default({"enabled": False, "rules": [], "rulesV6": []}, ON_PROFILE),
    ] = MISSING
    edge_direct: Annotated[
        SegmentEdgeDirect | MISSING,
        Layering("inheritable", rules.Flag("override", profile_base=True)),
    ] = MISSING
    hub_interconnect: Annotated[
        SegmentHubInterconnect | MISSING,
        rules.Layering("profile_only"),
        rules.CopiedToEdge(),
        rules.Default({"enabled": False}, ON_PROFILE),
    ] = MISSING
    handoff_controllers: Annotated[
        SegmentHandoffGateways | MISSING,
        Alias("handOffControllers"),
        _INHERITS,
        rules.NoDefault(),
    ] = MISSING
    handoff_gateways: Annotated[
        SegmentHandoffGateways | MISSING,
        Alias("handOffGateways"),
        _INHERITS,
        rules.NoDefault(),
    ] = MISSING
    segment: Annotated[
        SegmentMetadata,
        OwnsRef(
            "deviceSettings:segment",
            SegmentIdentity,
            by=lambda i: i.segment_id,
            value="segment_id",
            row="data.segmentId",
            level=ConfigContext.PROFILE,
        ),
    ]
    vrrp: SegmentVrrp | MISSING = MISSING
    vpn: Annotated[
        SegmentVpn,
        WireOmit.OTHER_LAYER,
        rules.Layering("profile_only"),
        rules.Default(
            {
                "enabled": False,
                "edgeToDataCenter": False,
                "conditionalBackhaul": False,
                "ref": "deviceSettings:vpn:dataCenter",
                "edgeToEdgeHub": {
                    "enabled": False,
                    "ref": "deviceSettings:vpn:edgeHub",
                    "vpnHubs": [],
                },
                "edgeToEdge": False,
                "edgeToEdgeDetail": {
                    "isolation": {"enabled": False},
                    "useCloudGateway": True,
                    "encryptionProtocol": "GROUP_IPSEC",
                    "dynamic": {
                        "enabled": True,
                        "type": "DIRECT",
                        "timeout": 180,
                        "isolation": {"enabled": False},
                    },
                    "vpnHubs": [],
                    "autoSelectVpnHubs": False,
                    "isolationGroupId": None,
                    "isolationGroups": [],
                },
                "backHaulEdges": [],
            },
            ON_PROFILE,
        ),
    ] = Field(default_factory=SegmentVpn)
    multicast: Annotated[
        SegmentMulticast | MISSING,
        rules.OnlyOnGlobalSegment(),
        _INHERITS,
        rules.Default(
            {
                "enabled": False,
                "rp": {"type": "STATIC", "staticGroups": []},
                "pimOnWanOverlay": {
                    "enabled": False,
                    "type": "SOURCE_IP",
                    "sourceCidrIp": None,
                    "sourceInterface": None,
                },
                "pimKeepAliveTimerSeconds": None,
                "pimPruneIntervalSeconds": None,
                "igmpHostQueryIntervalSeconds": None,
                "igmpMaxQueryResponse": None,
            },
            ON_PROFILE,
        ),
    ] = MISSING
    ospf: Annotated[SegmentOspf | MISSING, rules.Layering("profile_only")] = MISSING
    bgp: SegmentBgp | MISSING = MISSING
    orc: SegmentOrc | MISSING = MISSING
    route_maps_version: Annotated[str | MISSING, ServerOwned()] = MISSING
    vqm: Annotated[dict[str, Any] | MISSING, rules.Dead()] = MISSING
    ntp: Annotated[dict[str, Any] | MISSING, rules.Dead()] = MISSING
    snmp: Annotated[dict[str, Any] | MISSING, rules.Dead()] = MISSING
    analytics_settings: Annotated[dict[str, Any] | MISSING, rules.Dead()] = MISSING
    multi_source_qos: Annotated[dict[str, Any] | MISSING, rules.Dead()] = MISSING
    auth_override: Annotated[bool | MISSING, rules.Dead()] = MISSING
    ecmp: Annotated[
        SegmentEcmp | MISSING,
        Readded(("profile",)),
        _INHERITS,
        rules.Default(
            {
                "enabledForNSD": False,
                "enabledForInterface": False,
                "maximumPaths": 2,
                "loadSharing": {
                    "hashParams": {
                        "srcIp": True,
                        "destIp": True,
                        "srcPort": True,
                        "destPort": True,
                        "protocol": True,
                    }
                },
                "asPathMultipathRelax": False,
            },
            ON_PROFILE,
        ),
    ] = MISSING
    routes: Annotated[SegmentRoutes | MISSING, rules.Layering("edge_only")] = Field(
        default_factory=SegmentRoutes
    )
    authentication: Annotated[
        SegmentAuthentication | MISSING,
        rules.OnlyOnGlobalSegment(),
        Layering(
            "inheritable",
            rules.Flag(
                "override", absent_local=True, inherit_removes=True, profile_base=True
            ),
        ),
    ] = MISSING
    nat: SegmentNat | MISSING = MISSING
    netflow: Annotated[
        SegmentNetflow | MISSING,
        _INHERITS_WHEN_OMITTED,
        rules.Default(
            {
                "enabled": False,
                "version": 10,
                "collectors": [],
                "intervals": {
                    "flowStats": 60,
                    "flowLinkStats": 60,
                    "vrfTable": 300,
                    "applicationTable": 300,
                    "interfaceTable": 300,
                    "linkTable": 300,
                    "tunnelStats": 60,
                },
            },
            ON_PROFILE,
        ),
    ] = MISSING
    syslog: Annotated[
        SegmentSyslog | MISSING,
        _INHERITS,
        rules.Default(
            {"enabled": False, "facilityCode": "local0", "collectors": []}, ON_PROFILE
        ),
    ] = MISSING
    dns: Annotated[SegmentDns | MISSING, rules.OnlyOnGlobalSegment(), _DNS_INHERITS] = (
        MISSING
    )
    css: Annotated[
        SegmentCss | MISSING,
        Layering(
            "inheritable", rules.Flag("override", absent_local=True, profile_base=True)
        ),
    ] = MISSING
