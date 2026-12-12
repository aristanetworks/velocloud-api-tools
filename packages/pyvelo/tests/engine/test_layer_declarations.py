from importlib import import_module
from typing import cast

from pyvelo.client.models.configuration import (
    DeviceSettingsData,
    FirewallData,
    QosData,
    WanData,
)
from pyvelo.core import Layered, field_kind
from pyvelo.core.fields import (
    WireOmit,
)
from pyvelo.engine.annotations import (
    EMPTY_IS_NULL,
    IPV6_TEXT,
    Annotation,
    CopiedToEdge,
    Default,
    Equivalent,
    Flag,
    Json,
    KeepBy,
    LayerFlag,
    Layering,
    LayerName,
    NoDefault,
    Presence,
)
from pyvelo.engine.schema import ROOTS, Field, Keyed, List, Object, schema_of

from .schema_support import reachable_classes
from .test_object_defaults import RADIO

MODELS = "pyvelo.client.models.configuration"

ON_EDGE: tuple[LayerName, ...] = ("edge", "composed")
ON_PROFILE: tuple[LayerName, ...] = ("profile", "composed")
ON_EVERY: tuple[LayerName, ...] = ("profile", "edge", "composed")

V4_ADDRESS = (
    "addressing.cidrIp",
    "addressing.cidrPrefix",
    "addressing.netmask",
    "addressing.gateway",
)
V4_CREDENTIALS = ("addressing.username", "addressing.password")
V6_ADDRESS = tuple(f"v6Detail.{path}" for path in V4_ADDRESS)
PARENT_KEEP_BY = (
    KeepBy(
        at="addressing.type",
        clears=(*V4_ADDRESS, *V4_CREDENTIALS),
        kinds=(
            ("STATIC", (*V4_ADDRESS, "dhcpServer")),
            ("PPPOE", V4_CREDENTIALS),
        ),
    ),
    KeepBy(
        at="v6Detail.addressing.type",
        clears=V6_ADDRESS,
        kinds=(("STATIC", (*V6_ADDRESS, "v6Detail.dhcpServer")),),
        within="v6Detail",
    ),
)
SUBINTERFACE_INHERITS = (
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
)
NETWORK_KEEP = (
    "fixedIp",
    "interfaceAddress",
    "secondaryIp",
    "interfaces",
    "cost",
    "v6Detail.dhcpServer.fixedIp",
)
NETWORK_ADDRESS = (
    "cidrIp",
    "cidrPrefix",
    "netmask",
    "baseDhcpAddr",
    "numDhcpAddr",
    "staticReserved",
)

HA_EDGE = {
    "enabled": False,
    "interface": "GE1",
    "vmacoverride": False,
    "wanmacoverride": False,
    "haGracefulSwitchover": False,
    "haFailoverCount": 7.0,
    "preEmptSwitchover": False,
}
V6_DHCP_EDGE = {
    "baseDhcpAddr": 2,
    "enabled": False,
    "leaseTimeSeconds": 3600,
    "numDhcpAddr": 10,
    "options": None,
    "staticReserved": 10,
    "prefixDelegation": {"enabled": True, "pdlist": []},
}
NTP = {"override": True, "enabled": False, "servers": []}
NTP_SERVER = {
    "override": True,
    "enabled": False,
    "authentication": "NONE",
    "keys": [],
}
SNMP = {
    "port": 161,
    "snmpv2c": {
        "enabled": False,
        "community": "",
        "communityList": [],
        "allowedIp": [],
    },
    "snmpv3": {"enabled": False, "users": []},
}
L2 = {
    "overrideARPTimeout": False,
    "arpStaleTimeoutMinutes": 2,
    "arpDeadTimeoutMinutes": 25,
    "arpCleanupTimeoutMinutes": 240,
    "neighborDiscoveryReachableTime": 30,
}
GLOBAL_IPV6 = {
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
}
VPN = {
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
}

ROUTED_PARENTS = (
    "RoutedInterfaceGe",
    "RoutedInterfaceSfpStandard",
    "RoutedInterfaceSfpDsl",
    "RoutedInterfaceSfpGpon",
    "RoutedInterfaceCell",
    "RoutedInterfaceLag",
    "RoutedInterfaceUsb",
)
PORTS = ROUTED_PARENTS[:4]
SEGMENT_MARKERS = (
    "SegmentBfd",
    "SegmentBgp",
    "SegmentDns",
    "SegmentEcmp",
    "SegmentHandoffGateways",
    "SegmentMulticast",
    "SegmentNat",
    "SegmentNetflow",
    "SegmentSyslog",
)
LAN_MARKERS = (
    "lan.EdgeLanDhcp",
    "lan.EdgeManagementTraffic",
    "lan.LanOspf",
    "lan.LanOspfV6",
    "lan.LanV6Details",
    "lan.LanWiredInterface",
    "lan.LanWirelessInterface",
    "root.Ntp",
    "root.NtpServer",
)

type Table = dict[tuple[str, str], list[Annotation]]

EDGE_ONLY = Layering("edge_only")
INHERIT_REMOVES = Layering("inheritable", Flag("override", inherit_removes=True))
V4_DHCP_EDGE = {
    "baseDhcpAddr": "",
    "enabled": False,
    "leaseTimeSeconds": 3600,
    "numDhcpAddr": 0,
    "options": [],
    "staticReserved": 10,
}


def _selector(
    *, keep: tuple[str, ...] = (), inherits: tuple[str, ...] | None = None
) -> list[Annotation]:
    return [LayerFlag(shown=True, keep=keep, inherits=inherits)]


def _marker(*, keep: tuple[str, ...] = ()) -> list[Annotation]:
    return [LayerFlag(shown=False, keep=keep)]


def _default(json: object, layers: tuple[LayerName, ...]) -> Default:
    return Default(cast("Json", json), layers)


def _table() -> Table:
    table: Table = {}
    _routed(table)
    _lan(table)
    _segment(table)
    _root(table)
    _other_modules(table)
    return table


def _routed(table: Table) -> None:
    for name in ROUTED_PARENTS:
        table[f"routed_interface.{name}", "override"] = [
            EDGE_ONLY,
            LayerFlag(shown=True, keep_by=PARENT_KEEP_BY),
        ]
        table[f"routed_interface.{name}", "dhcp_server"] = [
            _default(V4_DHCP_EDGE, ON_EDGE)
        ]
        table[f"routed_interface.{name}", "description"] = [NoDefault()]
    for name in PORTS:
        table[f"routed_interface.{name}", "slave"] = [NoDefault()]
    sub = "routed_interface.RoutedSubInterface"
    table[sub, "override"] = [EDGE_ONLY, *_selector(inherits=SUBINTERFACE_INHERITS)]
    table[sub, "dhcp_server"] = [_default(V4_DHCP_EDGE, ON_EDGE)]
    table[sub, "description"] = [NoDefault()]
    v6 = "routed_interface.RoutedInterfaceDhcpServerV6"
    table["routed_interface.RoutedInterfaceV6Detail", "dhcp_server"] = [
        _default(V6_DHCP_EDGE, ON_EDGE)
    ]
    for attr, value in (
        ("base_dhcp_address", 2),
        ("enabled", False),
        ("lease_time_seconds", 3600),
        ("dhcp_address_count", 10),
        ("options", None),
        ("static_reserved", 10),
        ("prefix_delegation", {"enabled": True, "pdlist": []}),
    ):
        table[v6, attr] = [_default(value, ON_EDGE)]
    v4 = "routed_interface.RoutedInterfaceDhcpServer"
    for attr, value in (
        ("base_dhcp_address", ""),
        ("enabled", False),
        ("lease_time_seconds", 3600),
        ("dhcp_address_count", 0),
        ("options", []),
        ("static_reserved", 10),
    ):
        table[v4, attr] = [_default(value, ON_EDGE)]
    table["routed_interface.RoutedInterfaceDhcpRelay", "servers"] = [
        _default([], ON_EDGE)
    ]
    for name in ("RoutedInterfaceOspf", "RoutedInterfaceOspfBase"):
        table[f"routed_interface.{name}", "area"] = [Equivalent("_one_area", str)]
    for name in ("LoopbackOspf", "LoopbackOspfV6"):
        table[f"root.{name}", "area"] = [Equivalent("_listed_area", str)]


def _lan(table: Table) -> None:
    for name in ("LanOspf", "LanOspfV6"):
        table[f"lan.{name}", "area"] = [Equivalent("_bare_area", str)]
    for name in LAN_MARKERS:
        table[name, "override"] = _marker()
    table["lan.EdgeClientVisibility", "override"] = _selector()
    table["lan.LanNetwork", "override"] = [
        LayerFlag(
            shown=False,
            keep=NETWORK_KEEP,
            keep_by=(
                KeepBy(
                    at="bindEdgeAddress",
                    clears=(),
                    kinds=((False, NETWORK_ADDRESS),),
                    missing=False,
                ),
            ),
            inherit_form=("dhcp.override", "ospf.override"),
            derived_off_by="disableV4",
        )
    ]
    table["lan.LanNetwork", "secondary_ips"] = [NoDefault()]
    table["lan.EdgeManagementTraffic", "source_interface"] = [
        Layering("edge_only"),
        _default("", ON_EDGE),
    ]
    table["lan.LanSettings", "interfaces"] = [_default([], ON_EDGE)]
    table["lan.LanSettings", "management_traffic"] = [Layering("edge_only")]
    table["lan.LanSettings", "visibility"] = [
        INHERIT_REMOVES,
        _default({"mode": "MAC", "override": False}, ON_PROFILE),
    ]
    table["root.EdgeZscaler.ZscalerConfig", "override"] = _selector()
    table["root.EdgeZscaler", "config_"] = [
        Layering("inheritable", Flag("override", absent_local=True))
    ]


INHERITS = Layering("inheritable", Presence())
INHERITING_ROOT = (
    "ntp",
    "ntp_server",
    "snmp",
    "l2_settings",
    "global_ipv6_settings",
    "cc_firewall",
    "vnfs",
)
ECMP = {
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
}
INHERITING_SEGMENT = ("handoff_gateways", "handoff_controllers")
MULTICAST: Json = {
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
}
NETFLOW: Json = {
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
}
SEGMENT_DEFAULTS: dict[str, Json] = {
    "bfd": {"enabled": False, "rules": [], "rulesV6": []},
    "syslog": {"enabled": False, "facilityCode": "local0", "collectors": []},
    "multicast": MULTICAST,
}


def _segment(table: Table) -> None:
    table["segment.SegmentMulticast", "pim_keep_alive_timer_seconds"] = [
        Equivalent("_null_is_210", str)
    ]
    table["segment.SegmentMulticast", "pim_prune_interval_seconds"] = [
        Equivalent("_null_is_60", str)
    ]
    for attr, number in (
        ("igmp_host_query_interval_seconds", 125),
        ("igmp_max_query_response", 10),
        ("pim_hello_timer_seconds", 30),
    ):
        table["common.MulticastConfiguration", attr] = [
            Equivalent(f"_null_is_{number}", str)
        ]
    for name in ("NatRule", "NatDualRule", "StaticRoute", "StaticRouteV6"):
        table[f"segment.{name}", "description"] = [EMPTY_IS_NULL]
    for name in SEGMENT_MARKERS:
        table[f"segment.{name}", "override"] = _marker()
    table["segment.SegmentEdgeDirect", "override"] = [
        LayerFlag(shown=True, keep=("providers[].sites",), drop_without="providers")
    ]
    table["segment.SegmentCss", "sites"] = [_default([], ON_EDGE)]
    table["segment.SegmentBgp", "is_edge"] = [NoDefault()]
    table["segment.BgpFilter", "is_locked_by_profile"] = [
        Layering("profile_only"),
        _default(json=False, layers=ON_PROFILE),
    ]
    table["segment.DeviceSegment", "vpn"] = [
        Layering("profile_only"),
        _default(VPN, ON_PROFILE),
    ]
    table["segment.DeviceSegment", "hub_interconnect"] = [
        Layering("profile_only"),
        CopiedToEdge(),
        _default({"enabled": False}, ON_PROFILE),
    ]
    table["segment.DeviceSegment", "ospf"] = [Layering("profile_only")]
    table["segment.DeviceSegment", "routes"] = [Layering("edge_only")]
    table["segment.DeviceSegment", "edge_direct"] = [
        Layering("inheritable", Flag("override", profile_base=True))
    ]
    table["segment.DeviceSegment", "css"] = [
        Layering("inheritable", Flag("override", absent_local=True, profile_base=True))
    ]
    table["segment.DeviceSegment", "authentication"] = [
        Layering(
            "inheritable",
            Flag(
                "override", absent_local=True, inherit_removes=True, profile_base=True
            ),
        )
    ]
    table["segment.SegmentAuthentication", "override"] = _selector()
    table["segment.SegmentAuthentication", "source_interface"] = [
        _default("", ON_EVERY)
    ]
    table["segment.SegmentCss", "override"] = [LayerFlag(shown=True, keep=("sites",))]
    for attr in INHERITING_SEGMENT:
        table["segment.DeviceSegment", attr] = [INHERITS, NoDefault()]
    for attr in ("rules", "dual_rules"):
        table["segment.SegmentNat", attr] = [INHERITS, _default([], ON_PROFILE)]
    for attr, default in SEGMENT_DEFAULTS.items():
        table["segment.DeviceSegment", attr] = [INHERITS, _default(default, ON_PROFILE)]
    table["segment.SegmentNat", "lan_side_nat"] = [
        INHERITS,
        _default({"lanToLanEnabled": False}, ON_PROFILE),
    ]
    table["segment.DeviceSegment", "ecmp"] = [INHERITS, _default(ECMP, ON_PROFILE)]
    table["segment.DeviceSegment", "netflow"] = [
        Layering("inheritable", Presence(inherit_on_owned_omission=True)),
        _default(NETFLOW, ON_PROFILE),
    ]
    table["segment.DeviceSegment", "dns"] = [
        Layering(
            "inheritable",
            Presence(inherit_on_owned_omission=True, profile_base=True),
        )
    ]


def _root(table: Table) -> None:
    root = "root.DeviceSettingsData"
    table[root, "ha"] = [_default(HA_EDGE, ON_EDGE), _default({}, ("profile",))]
    table[root, "auto_sim_switchover"] = [Layering("edge_only"), NoDefault()]
    table[root, "loopback_interfaces"] = [Layering("edge_only"), _default({}, ON_EDGE)]
    table[root, "routed_interfaces"] = [
        Layering("inheritable", Presence(null_inherits=True)),
        NoDefault(),
    ]
    table[root, "models"] = [Layering("profile_only"), _default({}, ON_PROFILE)]
    table[root, "fips"] = [
        Layering("profile_only"),
        _default({"enabled": False}, ON_PROFILE),
    ]
    table[root, "lldp"] = [
        Layering("profile_only"),
        _default({"lldpSummarySeconds": 3600}, ON_PROFILE),
    ]
    table[root, "ntp"] = [_default(NTP, ON_PROFILE)]
    table[root, "ntp_server"] = [_default(NTP_SERVER, ON_PROFILE)]
    table[root, "snmp"] = [_default(SNMP, ON_PROFILE)]
    table[root, "l2_settings"] = [_default(L2, ON_PROFILE)]
    table[root, "global_ipv6_settings"] = [_default(GLOBAL_IPV6, ON_PROFILE)]
    table[root, "cc_firewall"] = [_default({"enabled": False}, ON_PROFILE)]
    table[root, "wireless_link_management"] = [
        _default({"limitControlTrafficFrequency": False}, ON_PROFILE)
    ]
    table[root, "radio_settings"] = [INHERITS, _default(RADIO, ON_PROFILE)]
    table[root, "vnfs"] = [_default({}, ON_PROFILE)]
    for attr in INHERITING_ROOT:
        table[root, attr] = [INHERITS, *table[root, attr]]
    table[root, "wireless_link_management"] = [
        Layering("inheritable", Presence(null_inherits=True)),
        *table[root, "wireless_link_management"],
    ]
    table["root.EdgeZscaler", "deployment"] = [Layering("edge_only")]
    table["routed_interface.RoutedInterfaceLag", "slave_interfaces"] = [
        Layering("edge_only")
    ]
    ha = "root.EdgeHaSettings"
    for attr, value in (
        ("enabled", False),
        ("interface", "GE1"),
        ("unique_lan_macs", False),
        ("unique_wan_macs", False),
        ("ha_graceful_switchover", False),
        ("ha_failover_count", 7.0),
        ("preempt_switchover", False),
    ):
        table[ha, attr] = [Layering("edge_only"), _default(value, ON_EDGE)]
    table[ha, "nodes"] = [Layering("edge_only"), NoDefault()]


def _other_modules(table: Table) -> None:
    table["wan.root.WanData", "networks"] = [Layering("edge_only"), NoDefault()]
    table["wan.root.WanData", "links"] = [Layering("edge_only"), NoDefault()]
    for name in ("qos.rule.QosRuleMatch", "firewall.rule_match.OutboundRuleMatch"):
        for attr in ("source_subnet_mask", "destination_subnet_mask"):
            table[name, attr] = [
                Equivalent("_subnet_mask_normalizer", str, sent_as_stated=True)
            ]


def _class(name: str) -> type:
    if not name.startswith(("device_settings.", "wan.", "qos.", "firewall.")):
        name = f"device_settings.{name}"
    parts = name.split(".")
    for i in range(len(parts) - 1, 0, -1):
        try:
            found: object = import_module(f"{MODELS}.{'.'.join(parts[:i])}")
        except ModuleNotFoundError:
            continue
        for part in parts[i:]:
            found = getattr(found, part)
        assert isinstance(found, type)
        return found
    raise AssertionError(name)


def _declared(field: Field) -> list[Annotation]:
    flagged = field.annotation(LayerFlag) is not None
    return [
        a
        for a in field.annotations
        if (
            isinstance(a, LayerFlag | Layering | CopiedToEdge | Equivalent)
            and a != IPV6_TEXT
        )
        or (isinstance(a, NoDefault) and not flagged)
        or (isinstance(a, Default) and a.layers is not None)
    ]


def _same(actual: list[Annotation], expected: list[Annotation]) -> bool:
    return len(actual) == len(expected) and all(a in actual for a in expected)


def _qualname(cls: type) -> str:
    return f"{cls.__module__.removeprefix(MODELS + '.')}.{cls.__qualname__}"


def test_device_settings_declare_the_model_doc_tables() -> None:
    table = _table()
    for (name, attr), expected in table.items():
        cls = _class(name)
        actual = _declared(schema_of(cls).field(attr))
        assert _same(actual, expected), f"{name}.{attr}: {actual}"


def test_no_field_outside_the_tables_declares_a_layer_rule() -> None:
    table = _table()
    declared = {
        (_qualname(cls), field.attr)
        for cls in reachable_classes((DeviceSettingsData, WanData))
        for field in schema_of(cls).fields
        if _declared(field)
    } | {
        (_qualname(cls), field.attr)
        for cls in reachable_classes((QosData, FirewallData))
        for field in schema_of(cls).fields
        if field.annotation(Equivalent) not in (None, IPV6_TEXT)
    }
    listed = {(_qualname(_class(name)), attr) for name, attr in table}
    assert declared - listed == set()


def _step(current: Object, part: str, path: str) -> Field:
    field = current.by_key(part.removesuffix("[]"))
    assert field is not None, f"{current.cls.__name__}: no {part} in {path}"
    if part.endswith("[]"):
        assert isinstance(field.node, List), path
        assert isinstance(field.node.identity, Keyed), path
        assert isinstance(field.node.item, Object), path
    return field


def _resolve(obj: Object, path: str) -> Field:
    parts = path.split(".")
    assert sum(p.endswith("[]") for p in parts) <= 1, path
    assert not parts[-1].endswith("[]"), path
    field: Field | None = None
    current: Object | None = obj
    for part in parts:
        assert current is not None, path
        field = _step(current, part, path)
        current = _object_under(field)
    assert field is not None
    return field


def _object_under(field: Field) -> Object | None:
    node = field.node
    if isinstance(node, List):
        node = node.item
    return node if isinstance(node, Object) else None


def _flag_fields() -> list[tuple[Object, Field, LayerFlag]]:
    found: list[tuple[Object, Field, LayerFlag]] = []
    for cls in reachable_classes((DeviceSettingsData,)):
        obj = schema_of(cls)
        for field in obj.fields:
            flag = field.annotation(LayerFlag)
            if flag is not None:
                found.append((obj, field, flag))
    return found


def test_every_declared_flag_path_names_a_field() -> None:
    flags = _flag_fields()
    assert flags
    for obj, _field, flag in flags:
        for path in (*flag.keep, *(flag.inherits or ())):
            _ = _resolve(obj, path)
        if flag.drop_without is not None:
            target = obj.by_key(flag.drop_without)
            assert target is not None
            required = target.node
            assert isinstance(required, List)
            assert isinstance(required.identity, Keyed)
            assert isinstance(required.item, Object)


def test_the_flag_fields_are_the_selectors_and_the_markers() -> None:
    flags = _flag_fields()
    selectors = {obj.cls.__name__ for obj, _f, flag in flags if flag.shown}
    markers = [obj.cls.__name__ for obj, _f, flag in flags if not flag.shown]
    assert selectors == {
        *ROUTED_PARENTS,
        "RoutedSubInterface",
        "EdgeClientVisibility",
        "SegmentAuthentication",
        "SegmentCss",
        "SegmentEdgeDirect",
        "ZscalerConfig",
    }
    assert len(markers) == len(set(markers))
    assert set(markers) == {name.rpartition(".")[2] for name in LAN_MARKERS} | {
        *SEGMENT_MARKERS,
        "LanNetwork",
    }


def test_each_typed_omission_has_a_document_layer_declaration() -> None:
    for cls in reachable_classes(ROOTS):
        if issubclass(cls, Layered):
            continue
        for attr, info in cls.model_fields.items():
            if any(isinstance(m, WireOmit) for m in field_kind(info).metadata):
                field = schema_of(cls).field(attr)
                assert any(
                    isinstance(a, LayerFlag | NoDefault)
                    or (isinstance(a, Default) and a.layers is not None)
                    for a in field.annotations
                ), (cls, attr)
