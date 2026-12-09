"""The LAN of ``deviceSettings``: its networks, interfaces and settings.

VLAN networks with their addressing, DHCP, OSPF and IPv6 settings; LAN interfaces,
wired or wireless by discriminator; and LAN management and client visibility.
"""

import uuid
from typing import Annotated, Any, Literal

from pydantic import MISSING, BeforeValidator, Discriminator, Field, SerializeAsAny, Tag

from pyvelo.core import (
    Alias,
    NoneIsFalse,
    Secret,
    VcoModel,
)
from pyvelo.core.fields import (
    DefaultingScalar,
    KeyField,
    Lenient,
    RefersTo,
    Resolvable,
    WireOmit,
)
from pyvelo.core.identity import SegmentIdentity
from pyvelo.engine import annotations as rules
from pyvelo.engine.checks import copy_not_overriding, prefix_delegated_form

from .common import (
    ON_EDGE,
    ON_PROFILE,
    DhcpServerOption,
    InterfaceL2,
    IPv6AddressingType,
    MulticastConfiguration,
    OspfAreaId,
    RadiusAuthentication,
    bare_area,
)

VisibilityMode = Literal["IP", "MAC"]


class EdgeManagementTraffic(VcoModel):
    override: Annotated[bool, rules.LayerFlag(shown=False)] = True
    source_interface: Annotated[
        str,
        WireOmit.OTHER_LAYER,
        rules.Layering("edge_only"),
        rules.Default("", ON_EDGE),
        rules.RefersTo("source_interface", none=("",)),
    ] = ""


class EdgeClientVisibility(VcoModel):
    mode: VisibilityMode = "MAC"
    override: Annotated[bool, rules.LayerFlag(shown=True)] = True


DropUntagged = Literal["drop"]

LanPortMode = Literal["access", "trunk"]


LanInterfaceType = Literal["wired", "wireless"]


class LanInterfaceBase(VcoModel):
    override: Annotated[bool, rules.LayerFlag(shown=False)] = True
    name: str
    cwp: bool = False
    disabled: bool = False
    l2: InterfaceL2 = Field(default_factory=InterfaceL2)
    vlan_ids: Annotated[
        list[int],
        rules.RefersTo("vlan"),
        rules.UsedOnlyWhen("disabled", unless=(True,)),
    ] = Field(default_factory=list)


WirelessSecurityMode = Literal["Open", "WPA2Enterprise", "WPA2Personal"]


class AllowedMac(VcoModel):
    mac_address: Annotated[str, Alias("address")]
    description: str = ""


class MacAllowList(VcoModel):
    enabled: bool = False
    allowed_macs: Annotated[list[AllowedMac], KeyField("mac_address")] = Field(
        default_factory=list
    )
    enable_mac_filtering_for_ap_probes: Annotated[
        bool, Alias("enableMACFilteringForAPProbes")
    ] = False


_UNTAGGED_OFF_ITS_VLANS = (
    "a trunk port's untaggedVlan names a VLAN its vlanIds do not hold, so the "
    "port would send untagged traffic to a VLAN it is not on, and that VLAN's "
    "interface list would leave the port out; set the port's untaggedVlan to one "
    "of its vlanIds or to drop, or keep the VLAN in its vlanIds"
)


class LanWiredInterface(LanInterfaceBase):
    override: Annotated[bool, NoneIsFalse, rules.LayerFlag(shown=False)] = True
    name: Annotated[str, rules.RefersTo("port")]
    port_mode: Annotated[
        LanPortMode, DefaultingScalar(LanPortMode, default="access")
    ] = "access"
    space: str = "Corporate Network"
    type_: Annotated[Literal["wired"], Alias("type")] = "wired"
    untagged_vlan: Annotated[
        DropUntagged | int | None,
        rules.UsedOnlyWhen("portMode", ("trunk",)),
        rules.Related(
            "member_of",
            ("untaggedVlan", "vlanIds"),
            none=("drop", []),
            why=_UNTAGGED_OFF_ITS_VLANS,
        ),
    ] = "drop"  # may be None if interface is disabled


def _none_to_vcsecret(v: Any) -> Any:
    return "vcsecret" if v is None else v


class LanWirelessInterface(LanInterfaceBase):
    override: Annotated[bool, NoneIsFalse, rules.LayerFlag(shown=False)] = True
    type_: Annotated[Literal["wireless"], Alias("type")] = "wireless"
    vlan_ids: Annotated[
        list[int],
        rules.RefersTo("vlan"),
        rules.MostItems(1, least=1),
        rules.UsedOnlyWhen("disabled", unless=(True,)),
    ] = Field(default_factory=list)
    mac_allowlist: MacAllowList = Field(default_factory=MacAllowList)
    radius_acl_check: bool = False
    broadcast_ssid: bool = True
    passphrase: Annotated[str, Lenient(_none_to_vcsecret), Secret()]
    ssid: str
    security_mode: WirelessSecurityMode = "WPA2Personal"
    authentication_type: str = "none"


def _lan_interface_discriminator(v: Any) -> str:
    name = v.get("name", "") if isinstance(v, dict) else getattr(v, "name", "")
    return "wireless" if name.startswith("WLAN") else "wired"


LanInterface = Annotated[
    Annotated[LanWiredInterface, Tag("wired")]
    | Annotated[LanWirelessInterface, Tag("wireless")],
    Discriminator(_lan_interface_discriminator),
]


class EdgeLanDhcpRelay(VcoModel):
    enabled: bool = False
    servers: list[str] = Field(default_factory=list)
    source_from_secondary_ip: bool = False


def _none_to_default_lease_time(v: Any) -> Any:
    return 86400 if v is None else v


class EdgeLanDhcp(VcoModel):
    dhcp_relay: EdgeLanDhcpRelay = Field(default_factory=EdgeLanDhcpRelay)
    enabled: bool = True
    lease_time_seconds: Annotated[int, Lenient(_none_to_default_lease_time)] = 86400
    options: Annotated[
        list[DhcpServerOption],
        KeyField("option"),
        rules.Unique(("option",), scope="configuration"),
    ] = Field(default_factory=list)
    override: Annotated[bool, rules.LayerFlag(shown=False)] = True


# A reservation is its MAC. Its IP is a value, so two reservations can exchange
# IPs, and a reservation with another MAC is another reservation. The VCO
# matches a MAC whatever its letter case, so its lists fold case (KeyField).
class LanFixedIP(VcoModel):
    mac_address: str
    lan_ip: str
    description: str = ""


def _none_empty_str_to_true(v: Any) -> Any:
    return True if v is None or (isinstance(v, str) and v == "") else v


class LanOspf(VcoModel):
    enabled: bool = False
    override: Annotated[bool, rules.LayerFlag(shown=False)] = True
    passive_interface: Annotated[bool, Lenient(_none_empty_str_to_true)] = True
    area: Annotated[
        OspfAreaId | Literal[""],
        BeforeValidator(bare_area),
        rules.Equivalent("_bare_area", bare_area),
        rules.UsedOnlyWhen("enabled", (True,)),
        rules.RefersTo("ospf_area", scope="segment", segment_at="segmentId"),
    ] = ""


class LanOspfV6(LanOspf):
    override: Annotated[bool, NoneIsFalse, rules.LayerFlag(shown=False)] = True
    area: Annotated[
        OspfAreaId | Literal[""],
        BeforeValidator(bare_area),
        rules.Equivalent("_bare_area", bare_area),
        rules.UsedOnlyWhen("enabled", (True,)),
        rules.RefersTo("ospf6_area", scope="segment", segment_at="segmentId"),
    ] = ""


class LanDhcpRelayV6(VcoModel):
    enabled: bool = False
    servers: list[str] = Field(default_factory=list)


class LanAddressingV6(VcoModel):
    cidr_ip: str | None = None
    cidr_prefix: int | None = 64
    interface_address: str | None = None
    netmask: str | None = None
    tag_logical_id: Annotated[
        uuid.UUID | None,
        rules.UsedOnlyWhen("type", ("DHCP_PD",), required=True),
        rules.UsedOnlyWhen("disableV6", unless=(True,), above=2),
    ] = None
    type_: Annotated[IPv6AddressingType, Alias("type")] = "STATIC"


class LanPrefixDelegationEntry(VcoModel):
    pool_name: Annotated[str, Alias("poolname")]
    prefix: str
    prefix_length: Annotated[
        str | int,
        Alias("prefixLen"),
        rules.Related("at_most", ("prefixLen", "targetPrefixLen")),
    ]
    target_prefix_length: Annotated[str | int, Alias("targetPrefixLen")]


class LanPrefixDelegation(VcoModel):
    enabled: bool = True
    pd_list: Annotated[
        list[LanPrefixDelegationEntry], Alias("pdlist"), KeyField("pool_name")
    ] = Field(default_factory=list)


class LanDhcpServerV6(VcoModel):
    base_dhcp_address: Annotated[int, Alias("baseDhcpAddr")] = 1
    dhcp_relay: LanDhcpRelayV6 = Field(default_factory=LanDhcpRelayV6)
    enabled: bool = True
    fixed_ip: Annotated[list[LanFixedIP], KeyField("mac_address", fold_case=True)] = (
        Field(default_factory=list)
    )
    lease_time_seconds: int = 86400
    dhcp_address_count: Annotated[int, Alias("numDhcpAddr")] = 10
    options: Annotated[
        list[DhcpServerOption],
        KeyField("option"),
        rules.Unique(("option",), scope="configuration"),
    ] = Field(default_factory=list)
    prefix_delegation: LanPrefixDelegation = Field(default_factory=LanPrefixDelegation)
    static_reserved: int = 10


class LanV6Details(VcoModel):
    addressing: LanAddressingV6 = Field(default_factory=LanAddressingV6)
    advertise: bool = True
    bind_edge_address: Literal[False] = False
    dhcp_server: LanDhcpServerV6 = Field(default_factory=LanDhcpServerV6)
    ospf: LanOspfV6 = Field(default_factory=LanOspfV6)
    override: Annotated[bool, rules.LayerFlag(shown=False)] = True


class LanSecondaryIpAddress(VcoModel):
    cidr_ip: str
    cidr_prefix: int
    netmask: str


class LanSecondaryIP(VcoModel):
    addressing: LanSecondaryIpAddress
    advertise: bool = True
    override: bool = True
    ping_response: bool = True


def _empty_str_to_false(v: Any) -> Any:
    return False if v == "" else v


def _none_to_default_multicast(v: Any) -> Any:
    return MulticastConfiguration() if v is None else v


class LanNetwork(VcoModel):
    advertise: Annotated[bool, NoneIsFalse] = True
    disabled: bool = False
    angular_update: bool = True
    base_dhcp_address: Annotated[int, Alias("baseDhcpAddr")] = 13
    bind_edge_address: bool = False
    cidr_ip: str | None = None
    cidr_prefix: int | None = None
    cost: int = 10
    description: str | None | MISSING = MISSING
    dhcp: EdgeLanDhcp = Field(default_factory=EdgeLanDhcp)
    disable_ipv4: Annotated[bool, Alias("disableV4")] = False
    disable_ipv6: Annotated[bool, Alias("disableV6")] = True
    dns_proxy: bool = True
    fixed_ips: Annotated[
        list[LanFixedIP],
        Alias("fixedIp"),
        KeyField("mac_address", fold_case=True),
    ] = Field(default_factory=list)
    interface_address: str | None = None
    interfaces: Annotated[
        list[str], rules.RefersTo("switched_port", if_loaded=True)
    ] = Field(default_factory=list)
    multicast: Annotated[
        MulticastConfiguration, Lenient(_none_to_default_multicast)
    ] = Field(default_factory=MulticastConfiguration)
    name: Annotated[str, rules.ProfileRefreshes()]
    netmask: str = "255.255.255.0"
    dhcp_address_count: Annotated[int, Alias("numDhcpAddr")] = 242
    ospf: LanOspf = Field(default_factory=LanOspf)
    override: Annotated[
        bool,
        NoneIsFalse,
        rules.LayerFlag(
            shown=False,
            keep=(
                "fixedIp",
                "interfaceAddress",
                "secondaryIp",
                "interfaces",
                "cost",
                "v6Detail.dhcpServer.fixedIp",
            ),
            keep_by=(
                rules.KeepBy(
                    at="bindEdgeAddress",
                    clears=(),
                    kinds=(
                        (
                            False,
                            (
                                "cidrIp",
                                "cidrPrefix",
                                "netmask",
                                "baseDhcpAddr",
                                "numDhcpAddr",
                                "staticReserved",
                            ),
                        ),
                    ),
                    missing=False,
                ),
            ),
            inherit_form=("dhcp.override", "ospf.override"),
            derived_off_by="disableV4",
        ),
    ] = False
    ping_response: bool | None = True
    radius_authentication: RadiusAuthentication = Field(
        default_factory=RadiusAuthentication
    )
    segment_id: Annotated[
        int, Resolvable(SegmentIdentity, lambda i: i.segment_id), RefersTo("segment")
    ] = 0
    static_reserved: int = 10
    tag_logical_id: uuid.UUID | None = None
    ipv6_details: Annotated[
        LanV6Details,
        Alias("v6Detail"),
        rules.Check(
            "prefix_delegated_form",
            prefix_delegated_form,
            holder=True,
            refused_if_stated=True,
        ),
    ] = Field(default_factory=LanV6Details)
    vlan_id: int
    vnf_insertion: Annotated[bool | None, Lenient(_empty_str_to_false)] = None
    secondary_ips: Annotated[
        list[LanSecondaryIP] | MISSING,
        Alias("secondaryIp"),
        WireOmit.EDGE,
        rules.NoDefault(),
        KeyField("addressing.cidr_ip", "addressing.cidr_prefix"),
    ] = MISSING


class LanManagement(VcoModel):
    cidr_ip: str | None = "192.168.1.1"
    cidr_prefix: int = 32


class LanSettings(VcoModel):
    management: LanManagement = Field(default_factory=LanManagement)
    management_traffic: Annotated[
        EdgeManagementTraffic, rules.Layering("edge_only")
    ] = Field(default_factory=EdgeManagementTraffic)
    visibility: Annotated[
        EdgeClientVisibility | MISSING,
        rules.Layering("inheritable", rules.Flag("override", inherit_removes=True)),
        rules.Default({"mode": "MAC", "override": False}, ON_PROFILE),
        rules.Check("copy_not_overriding", copy_not_overriding, layer="edge"),
    ] = MISSING
    interfaces: Annotated[
        list[SerializeAsAny[LanInterface]],
        WireOmit.PROFILE,
        rules.Default([], ON_EDGE),
        rules.EmptyOmitted(),
        KeyField("name"),
        rules.Provides("interface", key="name"),
        rules.Provides("switched_port", key="name"),
    ] = Field(default_factory=list)
    networks: Annotated[
        list[LanNetwork],
        KeyField("vlan_id", label="name"),
        rules.Provides("vlan", key="vlan_id"),
        rules.Membership(
            members="interfaces",
            key="vlanId",
            of="interfaces",
            named_by="name",
            by="vlanIds",
        ),
    ] = Field(default_factory=list)
