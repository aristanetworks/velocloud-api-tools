"""The routed interfaces of ``deviceSettings``, one class per interface kind.

GE, SFP, DSL and GPON interfaces and their subinterfaces, with their IPv4 and IPv6
addressing, OSPF, DHCP, cellular and LAG settings.
"""

import uuid
from typing import Annotated, Any, Literal, Self

from pydantic import (
    MISSING,
    BeforeValidator,
    Discriminator,
    Field,
    Tag,
    model_validator,
)

from pyvelo.client.models.configuration.common import OverlayAddressPreferenceType
from pyvelo.core import (
    Alias,
    KeyField,
    NoneIsFalse,
    NoneIsZero,
    Positional,
    Resolvable,
    Secret,
    VcoModel,
)
from pyvelo.core.fields import Lenient, RefersTo, WireOmit
from pyvelo.core.identity import SegmentIdentity
from pyvelo.engine import annotations as rules
from pyvelo.engine.checks import (
    bfd_outside_global_segment,
    cell_addressing_dhcp_only,
    lag_addressing_pppoe,
    router_advertisement_with_static_address,
    secondary_ip_static_only,
    secondary_ip_unaddressed,
    subinterface_addressing_pppoe,
)

from .common import (
    ON_EDGE,
    DhcpServerOption,
    InterfaceL2,
    IPv4AddressingType,
    IPv6AddressingType,
    MulticastConfiguration,
    OspfAreaId,
    OspfMode,
    OspfRouteAction,
    PrefixDelegation,
    RadiusAuthentication,
    ReversePathFilter,
    SubInterfaceType,
    WanOverlay,
    bare_area,
)


class RoutedInterfaceAddressing(VcoModel):
    type_: Annotated[IPv4AddressingType, Alias("type")] = "DHCP"
    username: str | None | MISSING = MISSING
    password: Annotated[str | None | MISSING, Secret()] = MISSING
    cidr_ip: str | None = None
    cidr_prefix: Literal[""] | int | None = None
    netmask: str | None = None
    gateway: str | None = None

    @model_validator(mode="after")
    def _strip_non_pppoe_credentials(self) -> Self:
        if self.type_ != "PPPOE":
            self.username = MISSING
            self.password = MISSING
        return self


class RoutedInterfaceAddressingV6(VcoModel):
    type_: Annotated[IPv6AddressingType, Alias("type")] = "DHCP_STATELESS"
    username: str | None | MISSING = MISSING
    password: Annotated[str | None | MISSING, Secret()] = MISSING
    cidr_ip: str | None = None
    cidr_prefix: int | None = None
    netmask: str | None = None
    gateway: str | None = None
    interface_address: str | None = None
    tag: Annotated[str | None, rules.UsedOnlyWhen("type", ("DHCP_PD",))] = None
    tag_logical_id: Annotated[
        uuid.UUID | None, rules.UsedOnlyWhen("type", ("DHCP_PD",), required=True)
    ] = None


class OspfRouteFilter(VcoModel):
    cidr_ip: str
    cidr_prefix: str
    exact_match: bool = True
    action: OspfRouteAction


class OspfRoute(VcoModel):
    default_action: OspfRouteAction
    filters: Annotated[list[OspfRouteFilter], Positional()] = Field(
        default_factory=list
    )


def _normalize_ospf_area(v: Any) -> Any:
    if v in ("", "0", 0, [], [0]):
        return [0]
    if isinstance(v, (int, float, str)):
        return [v]
    return v


OspfAreaV4 = Annotated[
    list[OspfAreaId],
    BeforeValidator(_normalize_ospf_area),
    rules.Equivalent("_one_area", _normalize_ospf_area, shown=bare_area),
    Positional(),
    rules.UsedOnlyWhen("enabled", (True,)),
    rules.MostItems(1, least=1),
    rules.RefersTo("ospf_area", scope="segment", segment_at="segmentId"),
]
OspfAreaV6 = Annotated[
    list[OspfAreaId],
    BeforeValidator(_normalize_ospf_area),
    rules.Equivalent("_one_area", _normalize_ospf_area, shown=bare_area),
    Positional(),
    rules.UsedOnlyWhen("enabled", (True,)),
    rules.MostItems(1, least=1),
    rules.RefersTo("ospf6_area", scope="segment", segment_at="segmentId"),
]


class RoutedInterfaceOspfBase(VcoModel):
    enabled: bool = False
    area: OspfAreaV6 = Field(default_factory=lambda: [0])
    hello_timer: int = 10
    dead_timer: int = 40
    mode: OspfMode = "BCAST"
    cost: int = 1
    mtu: Annotated[int, Alias("MTU")] = 1380
    passive: bool = False
    inbound_route_learning: OspfRoute = Field(
        default_factory=lambda: OspfRoute(default_action="LEARN")
    )
    outbound_route_advertisement: OspfRoute = Field(
        default_factory=lambda: OspfRoute(default_action="IGNORE")
    )
    exclusion_routes: Annotated[list[OspfRouteFilter], Positional()] = Field(
        default_factory=list
    )
    enable_bfd: bool = False
    authentication: bool = False
    authentication_id: Annotated[int | str, Alias("authId")] = 0
    authentication_passphrase: Annotated[str, Alias("authPassphrase"), Secret()] = ""
    md5_authentication: bool = False


class RoutedInterfaceOspf(RoutedInterfaceOspfBase):
    area: OspfAreaV4 = Field(default_factory=lambda: [0])


class RoutedInterfaceDhcpServerV6(VcoModel):
    base_dhcp_address: Annotated[
        int, Alias("baseDhcpAddr"), rules.Default(2, ON_EDGE)
    ] = 2
    enabled: Annotated[bool, rules.Default(json=False, layers=ON_EDGE)] = False
    lease_time_seconds: Annotated[int, rules.Default(3600, ON_EDGE)] = 3600
    dhcp_address_count: Annotated[
        int, Alias("numDhcpAddr"), rules.Default(10, ON_EDGE)
    ] = 10
    options: Annotated[
        list[DhcpServerOption] | None,
        rules.Default(None, ON_EDGE),
        KeyField("option"),
        rules.Unique(("option",), scope="configuration"),
    ] = None
    static_reserved: Annotated[int, rules.Default(10, ON_EDGE)] = 10
    prefix_delegation: Annotated[
        PrefixDelegation,
        rules.Default({"enabled": True, "pdlist": []}, ON_EDGE),
    ] = Field(default_factory=PrefixDelegation)


class RoutedInterfaceClientPrefixDelegation(VcoModel):
    enabled: bool = False
    tag: str | None = None
    tag_logical_id: uuid.UUID | None = None


class RouterAdvertisementHostSettings(VcoModel):
    mtu: bool = True
    default_routes: bool = True
    specific_routes: bool = True
    nd6_timers: bool = True


class RoutedInterfaceV6Detail(VcoModel):
    addressing: RoutedInterfaceAddressingV6 = Field(
        default_factory=RoutedInterfaceAddressingV6
    )
    client_prefix_delegation: RoutedInterfaceClientPrefixDelegation = Field(
        default_factory=RoutedInterfaceClientPrefixDelegation
    )
    dhcp_server: Annotated[
        RoutedInterfaceDhcpServerV6,
        WireOmit.PROFILE,
        rules.Default(
            {
                "baseDhcpAddr": 2,
                "enabled": False,
                "leaseTimeSeconds": 3600,
                "numDhcpAddr": 10,
                "options": None,
                "staticReserved": 10,
                "prefixDelegation": {"enabled": True, "pdlist": []},
            },
            ON_EDGE,
        ),
    ] = Field(default_factory=RoutedInterfaceDhcpServerV6)
    wan_overlay: WanOverlay | None = "AUTO_DISCOVERED"
    trusted: bool = False
    rpf: ReversePathFilter = "SPECIFIC"
    router_advertisement_host_settings: Annotated[
        RouterAdvertisementHostSettings | MISSING,
        rules.Check(
            "router_advertisement_with_static_address",
            router_advertisement_with_static_address,
            holder=True,
        ),
    ] = MISSING
    advertise: bool = False
    nat_direct: bool = True
    ospf: RoutedInterfaceOspfBase = Field(default_factory=RoutedInterfaceOspfBase)


CellularNetworks = Literal["ATT", "SPRINT", "VERIZON", "VODAFONE", "TELSTRA", "GENERIC"]
CellularIpType = Literal["IPv4", "IPv4v6"]


class RoutedInterfaceCellular(VcoModel):
    sim_pin: Annotated[str, Secret()]
    network: CellularNetworks | Literal[""] = ""
    apn: str
    username: str
    password: Annotated[str | int, Secret()]
    ip_type: Annotated[CellularIpType | MISSING, Alias("iptype")] = MISSING


SfpType = Literal["dsl", "gpon", "standard"]


class Adsl2Properties(VcoModel):
    pvc: str
    vpi: str
    vci: str
    vlan: str
    vlanidtx: str
    vlanidrx: str
    vlanoptx: str
    vlanoprx: str


class AdslSettings(VcoModel):
    mode: Literal["adsl2"]
    properties: Adsl2Properties


Vdsl2Profile = Literal["17a", "30a"]


class Vdsl2Properties(VcoModel):
    profile: Vdsl2Profile


class VdslSettings(VcoModel):
    mode: Literal["vdsl2"]
    properties: Vdsl2Properties


DslSettings = Annotated[
    AdslSettings | VdslSettings, Discriminator(discriminator="mode")
]

GponLocationMode = Literal["ASCII", "HEX"]


class GponSettings(VcoModel):
    subscriber_location_id: str
    subscriber_location_mode: GponLocationMode


class RoutedInterfaceDhcpRelay(VcoModel):
    servers: Annotated[list[str], WireOmit.PROFILE, rules.Default([], ON_EDGE)] = Field(
        default_factory=list
    )


class RoutedInterfaceDhcpServer(VcoModel):
    base_dhcp_address: Annotated[
        int | Literal[""],
        Alias("baseDhcpAddr"),
        WireOmit.PROFILE,
        rules.Default("", ON_EDGE),
    ] = ""
    enabled: Annotated[
        bool, WireOmit.PROFILE, rules.Default(json=False, layers=ON_EDGE)
    ] = False
    lease_time_seconds: Annotated[
        int, WireOmit.PROFILE, rules.Default(3600, ON_EDGE)
    ] = 3600
    dhcp_address_count: Annotated[
        int,
        Alias("numDhcpAddr"),
        NoneIsZero,
        WireOmit.PROFILE,
        rules.Default(0, ON_EDGE),
    ] = 0
    options: Annotated[
        list[DhcpServerOption] | None,
        WireOmit.PROFILE,
        rules.Default([], ON_EDGE),
        KeyField("option"),
        rules.Unique(("option",), scope="configuration"),
    ] = Field(default_factory=list)
    static_reserved: Annotated[int, WireOmit.PROFILE, rules.Default(10, ON_EDGE)] = 10
    dhcp_relay: RoutedInterfaceDhcpRelay | MISSING = MISSING


LagMode = Literal["Active", "Passive"]


class Lacp(VcoModel):
    mode: LagMode = "Active"
    sys_priority: int = 65535
    lacp_rate: int = 0


class SlaveInterface(VcoModel):
    name: Annotated[str, rules.RefersTo("routed_row")]
    port_priority: int | MISSING = MISSING


def inside_a_lag(row: Any, rows: Any, layer: str | None) -> bool:
    if layer != "edge" or not isinstance(row, dict) or not isinstance(rows, list):
        return False
    name = row.get("name")
    lags = [r for r in rows if isinstance(r, dict) and _is_lag_name(r.get("name"))]
    if _is_lag_name(name):
        return not row.get("slaveInterfaces")
    return any(
        isinstance(m, dict) and m.get("name") == name
        for lag in lags
        for m in lag.get("slaveInterfaces") or ()
    )


def _is_lag_name(name: Any) -> bool:
    return isinstance(name, str) and name.rstrip("0123456789") == "LAG"


def _none_is_missing_dhcp_server(v: Any) -> Any:
    return MISSING if v is None else v


_BFD_ON_GLOBAL = rules.Check(
    "bfd_outside_global_segment",
    bfd_outside_global_segment,
    holder=True,
    refused_if_stated=True,
)


class RoutedInterfaceBase(VcoModel):
    advertise: bool = False
    disabled: bool = False
    disable_ipv4: Annotated[bool, Alias("disableV4")] = False
    disable_ipv6: Annotated[bool, Alias("disableV6")] = True
    addressing: RoutedInterfaceAddressing = Field(
        default_factory=RoutedInterfaceAddressing
    )
    nat_direct: bool = True
    ping_response: bool = True
    trusted: bool = False
    rpf: ReversePathFilter = "SPECIFIC"
    ospf: Annotated[RoutedInterfaceOspf, _BFD_ON_GLOBAL] = Field(
        default_factory=RoutedInterfaceOspf
    )
    vlan_id: int | None = None
    segment_id: Annotated[
        int,
        Resolvable(SegmentIdentity, lambda i: i.segment_id),
        RefersTo("segment", none=(-1,)),
    ] = -1
    v6_detail: RoutedInterfaceV6Detail = Field(default_factory=RoutedInterfaceV6Detail)
    multicast: MulticastConfiguration = Field(default_factory=MulticastConfiguration)
    override: Annotated[bool, NoneIsFalse, WireOmit.PROFILE] = False
    dhcp_server: Annotated[
        RoutedInterfaceDhcpServer | MISSING,
        Lenient(_none_is_missing_dhcp_server),
        WireOmit.PROFILE,
        rules.Default(
            {
                "baseDhcpAddr": "",
                "enabled": False,
                "leaseTimeSeconds": 3600,
                "numDhcpAddr": 0,
                "options": [],
                "staticReserved": 10,
            },
            ON_EDGE,
        ),
    ] = MISSING
    description: Annotated[
        str | MISSING, WireOmit.PROFILE, rules.NoDefault(), rules.EMPTY_IS_ABSENT
    ] = MISSING
    dns_proxy: bool = False
    edge_to_edge_encryption: bool = True


_ADDRESS = ("cidrIp", "cidrPrefix", "netmask", "gateway")
_V4_ADDRESS = tuple(f"addressing.{slot}" for slot in _ADDRESS)
_V4_CREDENTIALS = ("addressing.username", "addressing.password")
_V6_ADDRESS = tuple(f"v6Detail.addressing.{slot}" for slot in _ADDRESS)

RoutedParentFlag = Annotated[
    bool,
    NoneIsFalse,
    rules.Layering("edge_only"),
    rules.LayerFlag(
        shown=True,
        keep_by=(
            rules.KeepBy(
                at="addressing.type",
                clears=(*_V4_ADDRESS, *_V4_CREDENTIALS),
                kinds=(
                    ("STATIC", (*_V4_ADDRESS, "dhcpServer")),
                    ("PPPOE", _V4_CREDENTIALS),
                ),
            ),
            rules.KeepBy(
                at="v6Detail.addressing.type",
                clears=_V6_ADDRESS,
                kinds=(("STATIC", (*_V6_ADDRESS, "v6Detail.dhcpServer")),),
                within="v6Detail",
            ),
        ),
    ),
]

RoutedSubinterfaceFlag = Annotated[
    bool,
    NoneIsFalse,
    rules.Layering("edge_only"),
    rules.LayerFlag(
        shown=True,
        inherits=(
            "trusted",
            "rpf",
            "natDirect",
            "advertise",
            "ospf",
            "multicast",
            "pingResponse",
            "disableV4",
            "disableV6",
            "dnsProxy",
            "v6Detail.trusted",
            "v6Detail.rpf",
        ),
    ),
]


class RoutedSubInterface(RoutedInterfaceBase):
    override: RoutedSubinterfaceFlag = False
    addressing: Annotated[
        RoutedInterfaceAddressing,
        rules.Check(
            "subinterface_addressing_pppoe",
            subinterface_addressing_pppoe,
            refused_if_stated=True,
        ),
        rules.Check(
            "secondary_ip_static_only",
            secondary_ip_static_only,
            holder=True,
            refused_if_stated=True,
        ),
    ] = Field(default_factory=RoutedInterfaceAddressing)
    ospf: Annotated[
        RoutedInterfaceOspf,
        rules.UsedOnlyWhen("subinterfaceType", ("SUB_INTERFACE",)),
        _BFD_ON_GLOBAL,
    ] = Field(default_factory=RoutedInterfaceOspf)
    subinterface_id: int
    subinterface_type: Annotated[
        SubInterfaceType | MISSING,
        rules.Check(
            "secondary_ip_static_only",
            secondary_ip_unaddressed,
            holder=True,
            refused_if_stated=True,
        ),
    ]


class RoutedInterfaceCommon(RoutedInterfaceBase):
    override: RoutedParentFlag = False
    name: Annotated[str, rules.RefersTo("port")]
    overlay_preference: OverlayAddressPreferenceType = "IPv4"
    wan_overlay: WanOverlay = "AUTO_DISCOVERED"
    encrypt_overlay: bool = True
    l2: InterfaceL2 = Field(default_factory=InterfaceL2)
    radius_authentication: RadiusAuthentication = Field(
        default_factory=RadiusAuthentication
    )
    underlay_accounting: bool = True
    subinterfaces: Annotated[
        list[RoutedSubInterface] | MISSING,
        KeyField("subinterface_id"),
        rules.Provides("interface", key="subinterface_id", under="name"),
        rules.Provides("vlan", key="vlan_id", none=(-1,)),
    ] = MISSING


class RoutedInterfacePort(RoutedInterfaceCommon):
    """An Ethernet port, GE or SFP of any kind: what a LAG takes as a member."""

    slave: Annotated[bool | MISSING, WireOmit.PROFILE, rules.NoDefault()] = MISSING
    evdsl_modem_attached: Annotated[bool, NoneIsFalse] = False


class RoutedInterfaceGe(RoutedInterfacePort):
    pass


class RoutedInterfaceSfpStandard(RoutedInterfacePort):
    sfp_type: Literal["standard"] | MISSING = MISSING


class RoutedInterfaceSfpDsl(RoutedInterfacePort):
    sfp_type: Literal["dsl"]
    dsl_settings: DslSettings


class RoutedInterfaceSfpGpon(RoutedInterfacePort):
    sfp_type: Literal["gpon"]
    gpon_settings: GponSettings


def _sfp_discriminator(v: Any) -> str:
    if isinstance(v, dict):
        sfp_type = v.get("sfpType", v.get("sfp_type"))
    elif hasattr(v, "sfp_type"):
        sfp_type = v.sfp_type
    else:
        sfp_type = None

    if sfp_type == "dsl":
        return "dsl"
    if sfp_type == "gpon":
        return "gpon"
    return "standard"


RoutedInterfaceSfp = Annotated[
    Annotated[RoutedInterfaceSfpStandard, Tag("standard")]
    | Annotated[RoutedInterfaceSfpDsl, Tag("dsl")]
    | Annotated[RoutedInterfaceSfpGpon, Tag("gpon")],
    Discriminator(_sfp_discriminator),
]


class RoutedInterfaceCell(RoutedInterfaceCommon):
    addressing: Annotated[
        RoutedInterfaceAddressing,
        rules.Check(
            "cell_addressing_dhcp_only",
            cell_addressing_dhcp_only,
            refused_if_stated=True,
        ),
    ] = Field(default_factory=RoutedInterfaceAddressing)
    cellular: RoutedInterfaceCellular | None | MISSING = MISSING
    evdsl_modem_attached: Annotated[bool, NoneIsFalse] = False


class RoutedInterfaceLag(RoutedInterfaceCommon):
    addressing: Annotated[
        RoutedInterfaceAddressing,
        rules.Check(
            "lag_addressing_pppoe", lag_addressing_pppoe, refused_if_stated=True
        ),
    ] = Field(default_factory=RoutedInterfaceAddressing)
    lacp: Lacp = Field(default_factory=Lacp)
    slave_interfaces: Annotated[
        list[SlaveInterface],
        KeyField("name"),
        rules.Layering("edge_only"),
        rules.Provides("lag_member", key="name", under="name"),
    ] = Field(default_factory=list)
    evdsl_modem_attached: Annotated[bool, NoneIsFalse] = False


class RoutedInterfaceUsb(RoutedInterfaceCommon):
    pass


def _routed_interface_discriminator(v: Any) -> str:
    if isinstance(v, dict):
        name = v.get("name", "")
    elif hasattr(v, "name"):
        name = v.name
    else:
        name = ""

    if isinstance(name, str):
        prefix = name.rstrip("0123456789")
        if prefix == "LAG":
            return "lag"
        if prefix == "SFP":
            return _sfp_discriminator(v)
        if prefix in ("CELL", "CELL_"):
            return "cell"
        if prefix == "USB":
            return "usb"
    return "ge"


RoutedInterface = Annotated[
    Annotated[RoutedInterfaceGe, Tag("ge")]
    | Annotated[RoutedInterfaceSfpStandard, Tag("standard")]
    | Annotated[RoutedInterfaceSfpDsl, Tag("dsl")]
    | Annotated[RoutedInterfaceSfpGpon, Tag("gpon")]
    | Annotated[RoutedInterfaceCell, Tag("cell")]
    | Annotated[RoutedInterfaceLag, Tag("lag")]
    | Annotated[RoutedInterfaceUsb, Tag("usb")],
    Discriminator(_routed_interface_discriminator),
]
