"""The ``deviceSettings`` module's data and its module-level settings.

``DeviceSettingsData`` holds the LAN, the segments, the routed interfaces of each
model, and the module-level settings: HA, BFD, loopbacks, NTP, radio, SNMP,
Zscaler, VNFs and more.
"""

import uuid
from typing import Annotated, Any, Final, Literal

from pydantic import MISSING, BeforeValidator, Field, SerializeAsAny

from pyvelo.client.models.configuration.common import (
    find_segment,
)
from pyvelo.core import (
    Alias,
    NoneIsFalse,
    NoneIsMissing,
    Secret,
    ServerOwned,
    VcoModel,
)
from pyvelo.core.fields import (
    KeyField,
    Lenient,
    Provides,
    RefersTo,
    Resolvable,
    WireOmit,
)
from pyvelo.core.identity import SegmentIdentity
from pyvelo.engine import annotations as rules
from pyvelo.engine.checks import profile_ntp_source_auto
from pyvelo.engine.json import Json

from .common import (
    ON_EDGE,
    ON_PROFILE,
    DeviceSettingsRef,
    OspfAreaId,
    RadioBand,
    RadioMode,
    SnmpV3AuthenticationAlgorithm,
    SnmpV3EncryptionAlgorithm,
    bare_area,
    listed_area,
)
from .lan import LanInterface, LanSettings
from .routed_interface import RoutedInterface, inside_a_lag
from .segment import DeviceSegment


class EdgeHaNode(VcoModel):
    serial_number: Annotated[str | None, ServerOwned()] = None
    instance_id: Literal[1, 2]


_HA_EDGE = rules.Layering("edge_only")
_INHERITS = rules.Layering("inheritable", rules.Presence())
_INHERITS_OR_NULL = rules.Layering("inheritable", rules.Presence(null_inherits=True))


# for edge, most fields are filled
# for profile, this is just an empty object - all fields missing
class EdgeHaSettings(VcoModel):
    enabled: Annotated[
        bool, WireOmit.OTHER_LAYER, _HA_EDGE, rules.Default(json=False, layers=ON_EDGE)
    ] = False
    interface: Annotated[
        str,
        WireOmit.OTHER_LAYER,
        _HA_EDGE,
        rules.Default("GE1", ON_EDGE),
        rules.UsedOnlyWhen("enabled", (True,)),
        rules.RefersTo("interface", none=("",)),
    ] = "GE1"
    unique_lan_macs: Annotated[
        bool,
        Alias("vmacoverride"),
        WireOmit.OTHER_LAYER,
        _HA_EDGE,
        rules.Default(json=False, layers=ON_EDGE),
    ] = False
    unique_wan_macs: Annotated[
        bool,
        Alias("wanmacoverride"),
        WireOmit.OTHER_LAYER,
        _HA_EDGE,
        rules.Default(json=False, layers=ON_EDGE),
    ] = False
    nodes: Annotated[
        list[EdgeHaNode] | MISSING,
        WireOmit.OTHER_LAYER,
        _HA_EDGE,
        rules.NoDefault(),
        KeyField("instance_id"),
    ] = MISSING
    ha_graceful_switchover: Annotated[
        bool, WireOmit.OTHER_LAYER, _HA_EDGE, rules.Default(json=False, layers=ON_EDGE)
    ] = False
    ha_failover_count: Annotated[
        float, WireOmit.OTHER_LAYER, _HA_EDGE, rules.Default(7.0, ON_EDGE)
    ] = 7
    preempt_switchover: Annotated[
        bool,
        Alias("preEmptSwitchover"),
        WireOmit.OTHER_LAYER,
        _HA_EDGE,
        rules.Default(json=False, layers=ON_EDGE),
    ] = False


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
    area: Annotated[
        list[OspfAreaId],
        BeforeValidator(listed_area),
        rules.Equivalent("_listed_area", listed_area, shown=bare_area),
        rules.UsedOnlyWhen("enabled", (True,)),
        rules.MostItems(1, least=1),
        rules.RefersTo("ospf_area", scope="segment", segment_at="segmentId"),
    ] = Field(default_factory=list)


class LoopbackOspfV6(LoopbackOspf):
    area: Annotated[
        list[OspfAreaId],
        BeforeValidator(listed_area),
        rules.Equivalent("_listed_area", listed_area, shown=bare_area),
        rules.UsedOnlyWhen("enabled", (True,)),
        rules.MostItems(1, least=1),
        rules.RefersTo("ospf6_area", scope="segment", segment_at="segmentId"),
    ] = Field(default_factory=list)


class LoopbackV6Detail(VcoModel):
    cidr_ip: str = ""
    cidr_prefix: Literal[128] = 128
    advertise: Annotated[bool, NoneIsFalse] = True
    ospf: LoopbackOspfV6 = Field(default_factory=LoopbackOspfV6)


class LoopbackInterface(VcoModel):
    description: str | None | MISSING = MISSING
    cidr_ip: str
    cidr_prefix: Literal[32] = 32
    advertise: bool = True
    ping_response: bool = True
    segment_id: Annotated[
        int, Resolvable(SegmentIdentity, lambda i: i.segment_id), RefersTo("segment")
    ] = 0
    ospf: LoopbackOspf = Field(default_factory=LoopbackOspf)
    disable_ipv4: Annotated[bool, Alias("disableV4")] = False
    disable_ipv6: Annotated[bool, Alias("disableV6")] = True
    v6_detail: LoopbackV6Detail = Field(default_factory=LoopbackV6Detail)


class NtpServerEntry(VcoModel):
    server: str


class Ntp(VcoModel):
    override: Annotated[bool, rules.LayerFlag(shown=False)] = True
    enabled: bool = False
    servers: Annotated[list[NtpServerEntry], KeyField("server")] = Field(
        default_factory=list
    )
    source_interface: Annotated[
        str | MISSING,
        NoneIsMissing,
        rules.RefersTo("source_interface", none=("",)),
        rules.Check(
            "profile_ntp_source_auto",
            profile_ntp_source_auto,
            layer="profile",
            refused_if_stated=True,
        ),
    ] = MISSING


class Md5AuthKey(VcoModel):
    key_number: int | None = None
    key: Annotated[str, Secret()]


class NtpServer(VcoModel):
    override: Annotated[bool, rules.LayerFlag(shown=False)] = True
    enabled: bool = False
    authentication: Literal["NONE", "MD5"] = "NONE"
    keys: Annotated[
        list[Md5AuthKey],
        KeyField("key_number"),
        rules.UsedOnlyWhen("authentication", ("MD5",)),
        rules.MostItems(least=1),
    ] = Field(default_factory=list)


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
    radios: Annotated[list[RadioSettingsItem], KeyField("radio_id")] = Field(
        default_factory=list
    )


PROFILE_RADIO_SETTINGS: Final[Json] = {
    "country": "auto",
    "radios": [
        {
            "radioId": 0,
            "isEnabled": True,
            "name": "Radio1",
            "band": "2.4",
            "channel": "auto",
            "width": "auto",
            "mode": "n",
        },
        {
            "radioId": 1,
            "isEnabled": False,
            "name": "Radio2",
            "band": "5",
            "channel": "auto",
            "width": "auto",
            "mode": "ac",
        },
    ],
}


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
    users: Annotated[list[SnmpV3User], KeyField("name")] = Field(default_factory=list)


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

        override: Annotated[bool | MISSING, rules.LayerFlag(shown=True)] = True
        enabled: bool = False
        vendor: Literal["zscaler"] = "zscaler"
        cloud: str = ""
        provider: Provider | MISSING = Field(default_factory=Provider)
        location: Location | MISSING = Field(default_factory=Location)
        sub_locations: Annotated[
            list[SubLocation], KeyField("name", alt="internal_id", renames=True)
        ] = Field(default_factory=list)

    config_: Annotated[
        ZscalerConfig,
        Alias("config"),
        rules.Layering("inheritable", rules.Flag("override", absent_local=True)),
    ] = Field(default_factory=ZscalerConfig)
    deployment: Annotated[dict[str, Any] | MISSING, rules.Layering("edge_only")] = (
        MISSING
    )


class EdgeAutoSimSwitchover(VcoModel):
    enabled: bool = False
    switchover_interval: int = 60


class EdgeCcFirewall(VcoModel):
    enabled: bool = False


class EdgeWirelessLinkManagement(VcoModel):
    limit_control_traffic_frequency: bool = False


class FipsSettings(VcoModel):
    enabled: bool = False


class LldpSettings(VcoModel):
    lldp_summary_seconds: int = 3600


class ModelLanInterfaces(VcoModel):
    interfaces: Annotated[
        list[SerializeAsAny[LanInterface]],
        KeyField("name"),
        rules.Provides("interface", key="name"),
    ]


class ModelInterfaces(VcoModel):
    routed_interfaces: Annotated[
        list[SerializeAsAny[RoutedInterface]],
        KeyField("name"),
        rules.Provides("interface", key="name", skip=inside_a_lag),
        rules.Provides("routed_row", key="name"),
        rules.Provides("source_interface", key="name"),
        rules.Provides("vlan", key="vlan_id", none=(-1,)),
    ]
    lan: ModelLanInterfaces


def _empty_string_to_zscaler(v: Any) -> Any:
    return EdgeZscaler() if v == "" else v


class EdgeVnfRef(VcoModel):
    ref: DeviceSettingsRef = "deviceSettings:vnfs:edge"
    logical_id: uuid.UUID | None = None


class EdgeVnfs(VcoModel):
    has_vnfs: bool = False
    edge: EdgeVnfRef = Field(default_factory=EdgeVnfRef)


class DeviceSettingsData(VcoModel):
    ha: Annotated[
        EdgeHaSettings,
        rules.Default(
            {
                "enabled": False,
                "interface": "GE1",
                "vmacoverride": False,
                "wanmacoverride": False,
                "haGracefulSwitchover": False,
                "haFailoverCount": 7.0,
                "preEmptSwitchover": False,
            },
            ON_EDGE,
        ),
        rules.Default({}, ("profile",)),
    ] = Field(default_factory=EdgeHaSettings)
    lan: LanSettings
    loopback_interfaces: Annotated[
        dict[str, LoopbackInterface],
        WireOmit.OTHER_LAYER,
        rules.Layering("edge_only"),
        rules.Default({}, ON_EDGE),
        rules.Provides("loopback", key=None, scope="segment", segment_at="segmentId"),
        rules.Provides("source_interface", key=None),
        rules.Unique(("cidrIp",), scope="segment", segment_at="segmentId"),
        rules.Unique(("v6Detail.cidrIp",), scope="segment", segment_at="segmentId"),
    ] = Field(default_factory=dict)
    tacacs: Annotated[dict[str, Any] | MISSING, rules.Dead()] = MISSING
    analytics_settings: Annotated[dict[str, Any] | MISSING, rules.Dead()] = MISSING
    analytics_settings_override: Annotated[bool | MISSING, rules.Dead()] = MISSING
    client_connector: Annotated[dict[str, Any] | MISSING, rules.Dead()] = MISSING
    client_connector_override: Annotated[bool | MISSING, rules.Dead()] = MISSING
    software_update: Annotated[dict[str, Any] | MISSING, rules.Dead()] = MISSING
    wan: Annotated[dict[str, Any] | MISSING, rules.Dead()] = MISSING
    ntp: Annotated[
        Ntp | MISSING,
        _INHERITS,
        rules.Member("ntp", anchor=True),
        WireOmit.EDGE,
        rules.Default({"override": True, "enabled": False, "servers": []}, ON_PROFILE),
    ] = MISSING
    ntp_server: Annotated[
        NtpServer | MISSING,
        _INHERITS,
        rules.Member("ntp"),
        WireOmit.EDGE,
        rules.Default(
            {"override": True, "enabled": False, "authentication": "NONE", "keys": []},
            ON_PROFILE,
        ),
    ] = MISSING
    radio_settings: Annotated[
        RadioSettings | MISSING,
        rules.Layering("inheritable", rules.Presence(copies_default=True)),
        rules.Default(PROFILE_RADIO_SETTINGS, ON_PROFILE),
    ] = MISSING
    l2_settings: Annotated[
        Layer2Settings | MISSING,
        _INHERITS,
        WireOmit.EDGE,
        rules.Default(
            {
                "overrideARPTimeout": False,
                "arpStaleTimeoutMinutes": 2,
                "arpDeadTimeoutMinutes": 25,
                "arpCleanupTimeoutMinutes": 240,
                "neighborDiscoveryReachableTime": 30,
            },
            ON_PROFILE,
        ),
    ] = MISSING
    global_ipv6_settings: Annotated[
        GlobalIpv6Settings | MISSING,
        _INHERITS,
        Alias("globalIPv6Settings"),
        WireOmit.EDGE,
        rules.Default(
            {
                "advancedConfiguration": {
                    "disableAllIPv6Traffic": False,
                    "dropRoutingHeaderTypeZeroPackets": False,
                    "dropnLogPacketsForRFCReservedFields": False,
                    "enforceExtensionHeaderOrderCheck": False,
                    "enforceExtensionHeaderValidation": False,
                },
                "icmpV6Messages": {
                    "disableDestinationUnreachable": False,
                    "disableParameterProblem": False,
                    "disableRedirect": False,
                    "disableTimeExceeded": False,
                },
            },
            ON_PROFILE,
        ),
    ] = MISSING
    routed_interfaces: Annotated[
        list[SerializeAsAny[RoutedInterface]] | None,
        WireOmit.PROFILE,
        _INHERITS_OR_NULL,
        rules.NoDefault(),
        rules.ProfileItemsReturn(moved_to="lan.interfaces"),
        rules.EmptyOmitted(),
        KeyField("name"),
        rules.Provides("interface", key="name", skip=inside_a_lag),
        rules.Provides("routed_row", key="name"),
        rules.Provides("source_interface", key="name"),
        rules.Provides("vlan", key="vlan_id", none=(-1,)),
    ] = Field(default_factory=list)
    models: Annotated[
        dict[str, ModelInterfaces],
        WireOmit.OTHER_LAYER,
        rules.Layering("profile_only"),
        rules.Default({}, ON_PROFILE),
    ] = Field(default_factory=dict)
    segments: Annotated[
        list[DeviceSegment],
        KeyField("segment.name", alt="segment.segment_id", lasting=True),
        Provides("segment", key="segment.segment_id"),
        rules.Provides("segment_name", key="segment.name"),
    ]
    snmp: Annotated[
        EdgeSnmp | MISSING,
        _INHERITS,
        WireOmit.EDGE,
        rules.Default(
            {
                "port": 161,
                "snmpv2c": {
                    "enabled": False,
                    "community": "",
                    "communityList": [],
                    "allowedIp": [],
                },
                "snmpv3": {"enabled": False, "users": []},
            },
            ON_PROFILE,
        ),
    ] = MISSING
    zscaler: Annotated[EdgeZscaler, Lenient(_empty_string_to_zscaler)] = Field(
        default_factory=EdgeZscaler
    )
    auto_sim_switchover: Annotated[
        EdgeAutoSimSwitchover | MISSING,
        WireOmit.OTHER_LAYER,
        rules.Layering("edge_only"),
        rules.NoDefault(),
    ] = MISSING
    cc_firewall: Annotated[
        EdgeCcFirewall | MISSING,
        _INHERITS,
        WireOmit.EDGE,
        rules.Default({"enabled": False}, ON_PROFILE),
    ] = MISSING
    vnfs: Annotated[
        EdgeVnfs | MISSING,
        _INHERITS,
        WireOmit.EDGE,
        rules.Default({}, ON_PROFILE),
    ] = MISSING
    wireless_link_management: Annotated[
        EdgeWirelessLinkManagement | MISSING,
        _INHERITS_OR_NULL,
        WireOmit.EDGE,
        rules.Default({"limitControlTrafficFrequency": False}, ON_PROFILE),
    ] = MISSING
    fips: Annotated[
        FipsSettings | MISSING,
        WireOmit.OTHER_LAYER,
        rules.Layering("profile_only"),
        rules.Default({"enabled": False}, ON_PROFILE),
    ] = MISSING
    lldp: Annotated[
        LldpSettings | MISSING,
        WireOmit.OTHER_LAYER,
        rules.Layering("profile_only"),
        rules.Default({"lldpSummarySeconds": 3600}, ON_PROFILE),
    ] = MISSING

    def get_segment(
        self, *, name: str | None = None, segment_id: int | None = None
    ) -> DeviceSegment:
        return find_segment(self.segments, name=name, segment_id=segment_id)
