"""The ``deviceSettings`` module's data and its module-level settings.

``DeviceSettingsData`` holds the LAN, the segments, the routed interfaces of each
model, and the module-level settings: HA, BFD, loopbacks, NTP, radio, SNMP,
Zscaler, VNFs and more.
"""

import uuid
from typing import Annotated, Any, Literal, get_args

from pydantic import MISSING, Field, SerializeAsAny

from pyvelo.client.models.configuration.common import (
    find_segment,
)
from pyvelo.core import (
    Alias,
    NoneIsFalse,
    NoneIsMissing,
    Secret,
    VcoModel,
)
from pyvelo.core.fields import (
    Lenient,
    Resolvable,
)
from pyvelo.core.identity import SegmentIdentity

from .common import (
    DeviceSettingsRef,
    RadioBand,
    RadioMode,
    SnmpV3AuthenticationAlgorithm,
    SnmpV3EncryptionAlgorithm,
)
from .lan import LanInterface, LanSettings
from .routed_interface import RoutedInterface
from .segment import DeviceSegment


class EdgeHaNode(VcoModel):
    serial_number: str | None = None
    instance_id: Literal[1, 2]


# for edge, most fields are filled
# for profile, this is just an empty object - all fields missing
class EdgeHaSettings(VcoModel):
    enabled: bool = False
    interface: str = "GE1"
    unique_lan_macs: Annotated[bool, Alias("vmacoverride")] = False
    unique_wan_macs: Annotated[bool, Alias("wanmacoverride")] = False
    nodes: list[EdgeHaNode] | MISSING = MISSING
    ha_graceful_switchover: bool = False
    ha_failover_count: float = 7
    preempt_switchover: Annotated[bool, Alias("preEmptSwitchover")] = False


class EdgeBfdRule(VcoModel):
    peer_address: str | None = None
    local_address: str | None = None
    multihop: bool | None = None
    detect_multiplier: int | None = None
    receive_interval: int | None = None
    transmit_interval: int | None = None


class EdgeBfdSettings(VcoModel):
    enabled: bool | None = None
    override: bool | None = None
    rules: list[EdgeBfdRule] | None = None
    rules_v6: list[EdgeBfdRule] | None = None


class LoopbackOspf(VcoModel):
    enabled: bool = False
    area: tuple[int | str] | list[Any] = Field(default_factory=list)


class LoopbackV6Detail(VcoModel):
    cidr_ip: str = ""
    cidr_prefix: Literal[128] = 128
    advertise: Annotated[bool, NoneIsFalse] = True
    ospf: LoopbackOspf = Field(default_factory=LoopbackOspf)


class LoopbackInterface(VcoModel):
    description: str | None | MISSING = MISSING
    cidr_ip: str
    cidr_prefix: Literal[32] = 32
    advertise: bool = True
    ping_response: bool = True
    segment_id: Annotated[int, Resolvable(SegmentIdentity, lambda i: i.segment_id)] = 0
    ospf: LoopbackOspf = Field(default_factory=LoopbackOspf)
    disable_ipv4: Annotated[bool, Alias("disableV4")] = False
    disable_ipv6: Annotated[bool, Alias("disableV6")] = True
    v6_detail: LoopbackV6Detail = Field(default_factory=LoopbackV6Detail)


class NtpServerEntry(VcoModel):
    server: str


class Ntp(VcoModel):
    override: bool = True
    enabled: bool = False
    servers: list[NtpServerEntry] = Field(default_factory=list)
    source_interface: Annotated[str | MISSING, NoneIsMissing] = MISSING


class Md5AuthKey(VcoModel):
    key_number: int | None = None
    key: Annotated[str, Secret()]


class NtpServer(VcoModel):
    override: bool = True
    enabled: bool = False
    authentication: Literal["NONE", "MD5"] = "NONE"
    keys: list[Md5AuthKey] = Field(default_factory=list)


class RadioSettingsItem(VcoModel):
    radio_id: int
    is_enabled: bool
    name: str
    mode: RadioMode
    band: RadioBand
    channel: Literal["auto"] | int
    width: str


class RadioSettings(VcoModel):
    country: str
    radios: list[RadioSettingsItem] = Field(default_factory=list)


class Layer2Settings(VcoModel):
    override_arp_timeout: Annotated[bool, Alias("overrideARPTimeout")] = False
    arp_stale_timeout_minutes: int = 2
    arp_dead_timeout_minutes: int = 25
    arp_cleanup_timeout_minutes: int = 240
    neighbor_discovery_reachable_time: int = 30


class GlobalIpv6SettingsAdvanced(VcoModel):
    disable_all_ipv6_traffic: Annotated[bool, Alias("disableAllIPv6Traffic")] = False
    drop_routing_header_type_zero_packets: bool = False
    drop_and_log_packets_for_rfc_reserved_fields: Annotated[
        bool, Alias("dropnLogPacketsForRFCReservedFields")
    ] = False
    enforce_extension_header_order_check: bool = False
    enforce_extension_header_validation: bool = False


class IcmpV6Messages(VcoModel):
    disable_destination_unreachable: bool = False
    disable_parameter_problem: bool = False
    disable_redirect: bool = False
    disable_time_exceeded: bool = False


class GlobalIpv6Settings(VcoModel):
    advanced_configuration: GlobalIpv6SettingsAdvanced = Field(
        default_factory=GlobalIpv6SettingsAdvanced
    )
    icmp_v6_messages: IcmpV6Messages = Field(default_factory=IcmpV6Messages)


class EdgeSnmpV2c(VcoModel):
    enabled: bool = False
    community: Annotated[str, Secret()] = ""
    community_list: Annotated[list[str], Secret()] = Field(default_factory=list)
    allowed_ips: Annotated[list[str], Alias("allowedIp")] = Field(default_factory=list)


def _none_to_md5(v: Any) -> Any:
    return "MD5" if v is None or (isinstance(v, str) and v == "") else v


class SnmpV3User(VcoModel):
    name: str
    passphrase: Annotated[str | None, Secret()] = None
    authentication_algorithm: Annotated[
        SnmpV3AuthenticationAlgorithm, Lenient(_none_to_md5), Alias("authAlg")
    ] = "MD5"
    encryption_algorithm: Annotated[SnmpV3EncryptionAlgorithm, Alias("encrAlg")] = "AES"
    authentication: bool | MISSING = MISSING
    privacy: bool = False


class EdgeSnmpV3(VcoModel):
    enabled: bool = False
    users: list[SnmpV3User] = Field(default_factory=list)


class EdgeSnmp(VcoModel):
    port: int = 161
    v2c: Annotated[EdgeSnmpV2c, Alias("snmpv2c")] = Field(default_factory=EdgeSnmpV2c)
    v3: Annotated[EdgeSnmpV3, Alias("snmpv3")] = Field(default_factory=EdgeSnmpV3)


class EdgeZscaler(VcoModel):
    class ZscalerConfig(VcoModel):
        class Provider(VcoModel):
            ref: str | None = None
            logical_id: uuid.UUID | None = None

        class Location(VcoModel):
            name: str | None = None
            gateway_properties: Annotated[
                dict[str, Any] | Literal[""] | MISSING, Alias("gwProperties")
            ] = MISSING

        class SubLocation(VcoModel):
            gateway_properties: Annotated[
                dict[str, Any] | Literal[""] | MISSING, Alias("gwProperties")
            ] = MISSING
            internal_id: str
            name: str | None = None
            rule_id: str = ""
            vlans: list[int] | MISSING = MISSING
            lan_routed_interfaces: list[str] | MISSING = MISSING
            ip_addresses: list[str] | MISSING = MISSING
            ip_address_selection_manual: bool | MISSING = MISSING
            include_all_vlans: bool | MISSING = MISSING
            include_all_lan_interfaces: bool | MISSING = MISSING
            other_sub_location: bool | MISSING = MISSING

        override: bool | MISSING = True
        enabled: bool = False
        vendor: Literal["zscaler"] = "zscaler"
        cloud: str = ""
        provider: Provider | MISSING = Field(default_factory=Provider)
        location: Location | MISSING = Field(default_factory=Location)
        sub_locations: list[SubLocation] = Field(default_factory=list)

    config_: Annotated[ZscalerConfig, Alias("config")] = Field(
        default_factory=ZscalerConfig
    )
    deployment: dict[str, Any] | MISSING = MISSING


class EdgeAutoSimSwitchover(VcoModel):
    enabled: bool = False
    switchover_interval: int = 60


class EdgeCcFirewall(VcoModel):
    enabled: bool = False


class EdgeWirelessLinkManagement(VcoModel):
    limit_control_traffic_frequency: bool = False


class ModelLanInterfaces(VcoModel):
    interfaces: list[SerializeAsAny[LanInterface]]


class ModelInterfaces(VcoModel):
    routed_interfaces: list[SerializeAsAny[RoutedInterface]]
    lan: ModelLanInterfaces


EdgeModelClass = Literal[
    "edge500",
    "edge5X0",
    "edge510",
    "edge515",
    "edge510lte",
    "edge6X0",
    "edge610lte",
    "me6200",
    "edge710",
    "edge7105g",
    "edge7X0",
    "edge840",
    "edge1000",
    "edge1000qat",
    "edge3X00",
    "edge3X10",
    "edge4100",
    "edge5100",
    "virtual",
]

EDGE_MODEL_CLASSES: set[str] = set(get_args(EdgeModelClass))


def _empty_string_to_zscaler(v: Any) -> Any:
    return EdgeZscaler() if v == "" else v


class EdgeVnfRef(VcoModel):
    ref: DeviceSettingsRef = "deviceSettings:vnfs:edge"
    logical_id: uuid.UUID | None = None


class EdgeVnfs(VcoModel):
    has_vnfs: bool = False
    edge: EdgeVnfRef = Field(default_factory=EdgeVnfRef)


class DeviceSettingsData(VcoModel):
    ha: EdgeHaSettings = Field(default_factory=EdgeHaSettings)
    lan: LanSettings
    loopback_interfaces: dict[str, LoopbackInterface] = Field(default_factory=dict)
    ntp: Ntp | MISSING = MISSING
    ntp_server: NtpServer | MISSING = MISSING
    radio_settings: RadioSettings | MISSING = MISSING
    l2_settings: Layer2Settings | MISSING = MISSING
    global_ipv6_settings: Annotated[
        GlobalIpv6Settings | MISSING, Alias("globalIPv6Settings")
    ] = MISSING
    routed_interfaces: list[SerializeAsAny[RoutedInterface]] | None = Field(
        default_factory=list
    )
    models: dict[EdgeModelClass, ModelInterfaces] = Field(default_factory=dict)
    segments: list[DeviceSegment]
    snmp: EdgeSnmp | MISSING = MISSING
    zscaler: Annotated[EdgeZscaler, Lenient(_empty_string_to_zscaler)] = Field(
        default_factory=EdgeZscaler
    )
    auto_sim_switchover: EdgeAutoSimSwitchover | MISSING = MISSING
    cc_firewall: EdgeCcFirewall | MISSING = MISSING
    vnfs: EdgeVnfs | MISSING = MISSING
    wireless_link_management: EdgeWirelessLinkManagement | MISSING = MISSING

    def get_segment(
        self, *, name: str | None = None, segment_id: int | None = None
    ) -> DeviceSegment:
        return find_segment(self.segments, name=name, segment_id=segment_id)
