"""What no answer reads: each gap with the section it belongs to and its wire keys."""

from dataclasses import dataclass
from typing import Final, Literal

from pyvelo.manage.snapshot import Module
from pyvelo.view.facts import NSD_ROUTE_LEFT_OUT

type ConfigSection = Literal[
    "interfaces", "vlans", "wan_links", "vpn", "routing", "services"
]
type RuleSection = Literal["firewall", "business_policy"]
type Section = ConfigSection | RuleSection


@dataclass(frozen=True)
class Gap:
    """Settings no answer shows, by a name a reader knows."""

    what: str
    section: Section
    module: Module = "deviceSettings"
    keys: tuple[str, ...] = ()
    """The module's keys that hold them; `segments[].nat` is nat in each segment."""


NOT_COVERED: Final[tuple[Gap, ...]] = (
    Gap(
        "IPv6, multicast, link aggregation and DHCP server on ports",
        "interfaces",
        keys=tuple(
            f"routedInterfaces[].{key}"
            for key in (
                "v6Detail",
                "multicast",
                "lacp",
                "slaveInterfaces",
                "dhcpServer",
            )
        ),
    ),
    Gap(
        "Wi-Fi, USB and cell ports, radio settings",
        "interfaces",
        keys=(
            "radioSettings",
            *(
                f"lan.interfaces[].{key}"
                for key in (
                    "authenticationType",
                    "broadcastSsid",
                    "macAllowlist",
                    "passphrase",
                    "radiusAclCheck",
                    "securityMode",
                    "ssid",
                )
            ),
        ),
    ),
    Gap("OSPF on ports", "interfaces"),
    Gap(
        "trust and RPF with no effect",
        "interfaces",
        keys=("routedInterfaces[].trusted", "routedInterfaces[].rpf"),
    ),
    Gap("loopbacks", "interfaces", keys=("loopbackInterfaces",)),
    Gap("LLDP and ARP timers", "interfaces", keys=("lldp", "l2Settings")),
    Gap(
        "the port list each edge VLAN stores",
        "vlans",
        keys=("lan.networks[].interfaces",),
    ),
    Gap(
        "IPv6 settings of VLANs with IPv6 off",
        "vlans",
        keys=("lan.networks[].v6Detail",),
    ),
    Gap(
        "management address and traffic",
        "vlans",
        keys=("lan.management", "lan.managementTraffic"),
    ),
    Gap("client visibility mode", "vlans", keys=("lan.visibility",)),
    Gap("settings of discovered links other than their ports", "wan_links"),
    Gap(
        "SIM switchover and wireless link management",
        "wan_links",
        keys=("autoSimSwitchover", "wirelessLinkManagement", "wan"),
    ),
    Gap(
        "Zscaler and other per-edge cloud security sites",
        "vpn",
        keys=("zscaler", "segments[].css"),
    ),
    Gap("tunnels from the edge to an NSD", "vpn", keys=("segments[].edgeDirect",)),
    Gap("hub interconnect", "vpn", keys=("segments[].hubInterconnect",)),
    Gap(
        "secure client access",
        "vpn",
        keys=("clientConnector", "clientConnectorOverride", "ccFirewall"),
    ),
    Gap("the inbound rules themselves", "firewall", "firewall"),
    Gap(
        "firewall logging and syslog",
        "firewall",
        "firewall",
        (
            "firewall_logging_enabled",
            "segments[].firewall_logging_enabled",
            "inboundLoggingEnabled",
            "syslog_forwarding",
        ),
    ),
    Gap(
        "threat protection",
        "firewall",
        "firewall",
        ("atp_enabled", "securityFeatures", "etm"),
    ),
    Gap(
        "network protection",
        "firewall",
        "firewall",
        ("networkProtectionSettings", "networkProtectionSettingsV6"),
    ),
    Gap(
        "stateful timeouts",
        "firewall",
        "firewall",
        ("statefulFirewallSettings", "statefulFirewallSettingsV6"),
    ),
    Gap("services on the edge such as SSH", "firewall", "firewall", ("services",)),
    Gap("rate limits", "business_policy", "QOS", ("serviceRateLimit",)),
    Gap(
        "class of service mapping",
        "business_policy",
        "QOS",
        ("segments[].cosMapping", "qoe"),
    ),
    Gap("web proxy", "business_policy", "QOS", ("segments[].webProxy",)),
    Gap(
        "multi-source QoS and voice quality monitoring",
        "business_policy",
        keys=("segments[].multiSourceQos", "segments[].vqm"),
    ),
    Gap("NAT", "routing", keys=("segments[].nat",)),
    Gap("BFD", "routing", keys=("segments[].bfd",)),
    Gap("multicast", "routing", keys=("segments[].multicast",)),
    Gap(
        "ECMP and route control", "routing", keys=("segments[].ecmp", "segments[].orc")
    ),
    Gap("ICMP probes and responders", "routing"),
    Gap(
        f"{', '.join(NSD_ROUTE_LEFT_OUT.values())} of static routes through an NSD",
        "routing",
    ),
    Gap("OSPF areas and every other OSPF setting but its switch", "routing"),
    Gap("BGP over IPv6, BGP router ID and default route", "routing"),
    Gap("global IPv6 settings", "routing", keys=("globalIPv6Settings",)),
    Gap("DNS", "services", keys=("segments[].dns",)),
    Gap(
        "TACACS and RADIUS",
        "services",
        keys=("tacacs", "segments[].authentication", "segments[].authOverride"),
    ),
    Gap("NetFlow intervals, syslog facilities and SNMP users", "services"),
    Gap("the edge as an NTP server", "services", keys=("ntpServer",)),
    Gap("VNFs", "services", keys=("vnfs", "routedInterfaces[].vnfInsertion")),
    Gap(
        "analytics",
        "services",
        keys=(
            "analyticsSettings",
            "analyticsSettingsOverride",
            "segments[].analyticsSettings",
        ),
    ),
    Gap("FIPS mode", "services", keys=("fips",)),
    Gap("software updates", "services", keys=("softwareUpdate",)),
)
NOT_SETTINGS: Final[frozenset[str]] = frozenset(
    {"lan.networks[].angularUpdate", "segments[].routeMapsVersion"}
)
"""Device settings keys that hold page state and a version stamp, not a setting."""
