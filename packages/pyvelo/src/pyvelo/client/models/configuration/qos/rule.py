"""A QoS (business policy) rule: its match and its action.

The action sets the rule's priority and service class, its link steering, its
route (direct, Gateway or backhaul to a hub) and its NAT.
"""

import uuid
from dataclasses import replace
from typing import Annotated, Any, Final, Literal, override

from pydantic import MISSING, Field

from pyvelo.client.models.configuration.common import (
    AddressGroupRef,
    AddressType,
    RuleMatchType,
    ServiceGroupRef,
    VlanType,
)
from pyvelo.core import Alias, NameOf, ServerOwned, VcoModel
from pyvelo.core.fields import KeyField, OwnsRef, RefersTo, Resolvable
from pyvelo.core.identity import (
    ApplicationIdentity,
    HubIdentity,
    HubService,
    LinkClassIdentity,
)
from pyvelo.engine import annotations as rules
from pyvelo.engine.checks import nat_needs_ipv4, nat_v6_needs_ipv6

from .common import (
    BackhaulEdgeType,
    QosLinkPolicy,
    RouteConfigType,
    RoutePolicy,
    RouteType,
    WANLinkServiceGroup,
)
from .scheduler import QosSettings

_VLAN = rules.RefersTo("vlan", none=(-1,))
_INTERFACE = rules.RefersTo("interface", none=("",), per_segment=True)


_NO_NAT: Final[dict[str, rules.Json]] = {"sourceIp": "no", "destIp": "no"}
_V4 = rules.UsedOnlyWhen("ipVersion", unless=("IPv6",), unused="other_family")
_V6 = rules.UsedOnlyWhen("ipVersion", unless=("IPv4",), unused="other_family")
_V4_PRE_NAT = replace(_V4, fixed_when=("IPv4v6",), fixed=0)
_V6_PRE_NAT = replace(_V6, fixed_when=("IPv6", "IPv4v6"), fixed=0)
_V4_NAT = replace(
    _V4, field="match.ipVersion", above=1, fixed_when=("IPv4v6",), fixed=_NO_NAT
)
_V6_NAT = replace(
    _V6, field="match.ipVersion", above=1, fixed_when=("IPv4v6",), fixed=_NO_NAT
)


def _subnet_mask_normalizer(v: Any) -> Any:
    return "any" if isinstance(v, str) and v == "255.255.255.255" else v


class QosRuleMatch(VcoModel):
    # IP addressing
    ip_version: AddressType = "IPv4v6"
    source_ip: Annotated[str | MISSING, Alias("sip"), _V4] = "any"
    source_ip_pre_nat_enabled: Annotated[
        int | MISSING, Alias("sip_prenat_enabled"), _V4_PRE_NAT
    ] = 0
    source_ip_v6: Annotated[str | MISSING, Alias("sipV6"), rules.IPV6_TEXT, _V6] = "any"
    source_ip_v6_pre_nat_enabled: Annotated[
        int | MISSING, Alias("sip_prenat_enabledV6"), _V6_PRE_NAT
    ] = 0
    destination_ip: Annotated[str | MISSING, Alias("dip"), _V4] = "any"
    destination_ip_pre_nat_enabled: Annotated[
        int | MISSING, Alias("dip_prenat_enabled"), _V4_PRE_NAT
    ] = 0
    destination_ip_v6: Annotated[
        str | MISSING, Alias("dipV6"), rules.IPV6_TEXT, _V6
    ] = "any"
    destination_ip_v6_pre_nat_enabled: Annotated[
        int | MISSING, Alias("dip_prenat_enabledV6"), _V6_PRE_NAT
    ] = 0

    @override
    def model_post_init(self, __context: Any, /) -> None:
        """Strip the address fields of the family that *ip_version* leaves out.

        The Orchestrator refuses a rule that has them (FW00000023):
        - IPv4: the IPv6 addresses and their pre-NAT flags must be absent
        - IPv6: the IPv4 addresses and their pre-NAT flags must be absent
        - IPv4v6: all of them are present

        Like the firewall's ``OutboundRuleMatch``, this happens when the match is
        validated; a rule read from the Orchestrator keeps the keys it had (the
        write starts from the raw data, which is not changed here).
        """
        super().model_post_init(__context)
        if self.ip_version == "IPv4":
            self.source_ip_v6 = MISSING
            self.source_ip_v6_pre_nat_enabled = MISSING
            self.destination_ip_v6 = MISSING
            self.destination_ip_v6_pre_nat_enabled = MISSING
        elif self.ip_version == "IPv6":
            self.source_ip = MISSING
            self.source_ip_pre_nat_enabled = MISSING
            self.destination_ip = MISSING
            self.destination_ip_pre_nat_enabled = MISSING

    # Subnet masks
    source_subnet_mask: Annotated[
        str,
        Alias("ssm"),
        rules.Equivalent(
            "_subnet_mask_normalizer", _subnet_mask_normalizer, sent_as_stated=True
        ),
    ] = "255.255.255.255"
    destination_subnet_mask: Annotated[
        str,
        Alias("dsm"),
        rules.Equivalent(
            "_subnet_mask_normalizer", _subnet_mask_normalizer, sent_as_stated=True
        ),
    ] = "255.255.255.255"

    # Port ranges
    source_port_low: Annotated[int, Alias("sport_low")] = -1
    source_port_high: Annotated[int, Alias("sport_high")] = -1
    destination_port_low: Annotated[int, Alias("dport_low")] = -1
    destination_port_high: Annotated[int, Alias("dport_high")] = -1

    # Application and traffic classification
    application_id: Annotated[
        int, Alias("appid"), Resolvable(ApplicationIdentity, lambda i: i.id)
    ] = -1
    application_class_id: Annotated[int, Alias("classid")] = -1
    dscp: int = -1

    # Network attributes
    hostname: str = ""
    proto: int = -1
    source_vlan: Annotated[int, Alias("svlan"), _VLAN] = -1
    destination_vlan: Annotated[int, Alias("dvlan"), _VLAN] = -1

    # Interface matching
    source_interface: Annotated[str, Alias("sInterface"), _INTERFACE] = ""
    destination_interface: Annotated[str, Alias("dInterface"), _INTERFACE] = ""

    # Rule types for source/destination
    source_rule_type: Annotated[RuleMatchType, Alias("s_rule_type")] = "prefix"
    destination_rule_type: Annotated[RuleMatchType, Alias("d_rule_type")] = "prefix"

    os_version: Annotated[int, Alias("os_version")] = -1

    source_address_group: Annotated[AddressGroupRef, Alias("sAddressGroup")] = MISSING
    destination_address_group: Annotated[AddressGroupRef, Alias("dAddressGroup")] = (
        MISSING
    )

    source_port_group: Annotated[ServiceGroupRef, Alias("sPortGroup")] = MISSING
    destination_port_group: Annotated[ServiceGroupRef, Alias("dPortGroup")] = MISSING

    vlan_type: VlanType = "end-to-end"


class BackhaulEdge(VcoModel):
    type_: Annotated[
        BackhaulEdgeType, Alias("type"), Resolvable(HubIdentity, lambda i: i.type_)
    ] = "edgeHub"
    logical_id: Annotated[
        uuid.UUID | MISSING,
        OwnsRef(
            "deviceSettings:backHaulEdge",
            HubService,
            by=lambda i: i.logical_id,
            row="logicalId",
            per_segment=True,
        ),
    ] = MISSING
    edge_logical_id: Annotated[
        uuid.UUID | MISSING,
        Resolvable(HubIdentity, lambda i: i.logical_id),
        RefersTo("backhaul_hub", per_segment=True),
    ] = MISSING
    edge_id: Annotated[
        int | None | MISSING, Resolvable(HubIdentity, lambda i: i.edge_id)
    ] = MISSING
    edge_name: Annotated[str | MISSING, Alias("name"), NameOf(HubIdentity)] = MISSING


class RouteConfig(VcoModel):
    type_: Annotated[RouteConfigType | MISSING, Alias("type")] = MISSING
    name: str | None = None
    logical_id: uuid.UUID | None = None
    bypass_gateway: bool = False
    backhaul_edges: Annotated[
        list[BackhaulEdge] | MISSING,
        KeyField("edge_logical_id", alt="logical_id", label="edge_name"),
    ] = MISSING
    backhaul_edges_auto_selection: bool = False


class RouteAction(VcoModel):
    interface: Annotated[
        str,
        rules.RefersTo(
            "interface", none=("auto", ""), beside="subinterfaceId", per_segment=True
        ),
    ] = "auto"
    subinterface_id: int = -1
    link_internal_logical_id: uuid.UUID | Literal["auto"] = "auto"
    link_policy: QosLinkPolicy = "auto"
    route_cfg: RouteConfig = Field(default_factory=RouteConfig)
    route_policy: RoutePolicy = "auto"
    service_group: WANLinkServiceGroup = "ALL"
    vlan_id: Annotated[int, _VLAN] = -1
    wan_link: Annotated[str, Alias("wanlink")] = "auto"
    wan_link_name: str = ""
    link_cos_logical_id: Annotated[
        uuid.UUID | None,
        Resolvable(LinkClassIdentity, lambda i: i.id),
        rules.RefersTo(
            "link_class",
            none=(None,),
            beside="linkInternalLogicalId",
            beside_none=("auto",),
            beside_first=True,
        ),
    ] = None
    link_outer_dscp_tag: str | None = None
    link_inner_dscp_tag: str | None = None
    icmp_logical_id: Annotated[
        uuid.UUID | None,
        rules.RefersTo("icmp_probe", none=(None,), scope="segment"),
    ] = None


class SlaSettings(VcoModel):
    latency_ms: str = "0"
    jitter_ms: str = "0"
    loss_percent: Annotated[str, Alias("lossPct")] = "0.0"


class QosNatSettings(VcoModel):
    source_ip: Annotated[str, rules.IPV6_TEXT] = "no"
    destination_ip: Annotated[str, Alias("destIp"), rules.IPV6_TEXT] = "no"


class QosRuleAction(VcoModel):
    route_type: RouteType = "edge2Any"
    route_policy: str | MISSING = MISSING  # only in profiles - maybe legacy

    allow_conditional_bh: bool = False
    user_disable_conditional_bh: bool = False

    # Route actions for different route types
    edge_to_edge_route_action: Annotated[RouteAction, Alias("edge2EdgeRouteAction")]
    edge_to_data_center_route_action: Annotated[
        RouteAction, Alias("edge2DataCenterRouteAction")
    ]
    edge_to_cloud_route_action: Annotated[RouteAction, Alias("edge2CloudRouteAction")]

    # QoS and SLA settings
    qos: Annotated[QosSettings, Alias("QoS")]
    sla: SlaSettings | MISSING = MISSING

    # NAT configuration
    nat_ip_version: AddressType | None = None
    nat: Annotated[
        QosNatSettings, rules.Check(nat_needs_ipv4.__name__, nat_needs_ipv4), _V4_NAT
    ] = Field(default_factory=QosNatSettings)
    nat_v6: Annotated[
        QosNatSettings,
        Alias("natV6"),
        rules.Check(nat_v6_needs_ipv6.__name__, nat_v6_needs_ipv6),
        _V6_NAT,
    ] = Field(default_factory=QosNatSettings)

    # Security settings
    edge_to_edge_encryption: bool = True


class QosRule(VcoModel):
    name: str
    match: QosRuleMatch
    action: QosRuleAction
    rule_logical_id: Annotated[str | MISSING, ServerOwned()] = MISSING
