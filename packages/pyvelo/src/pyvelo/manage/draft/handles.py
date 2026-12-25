"""The handles of a draft: one class per model, with one property per setting.

Written from the engine's models by `tests/manage_support/draft_handles.py`; a change
made here is lost. An editor offers the choices of a setting only when it is a
property that states them, so each is spelled out.
"""

# ruff: noqa: PLR0913 (an item's settings are the arguments that add it)
# ruff: noqa: D205 (a setting's description can take two lines)
# A setting takes more than it reads as, such as text for a prefix.
# pyright: reportPropertyTypeMismatch=false

from abc import ABC
from decimal import Decimal
from ipaddress import IPv4Address, IPv4Network
from typing import Literal, NotRequired, TypedDict

from pyvelo.manage.draft.handle import (
    AddsGroups,
    FixedHandle,
    GroupHandle,
    Handle,
    ListHandle,
    MapHandle,
    RuleHandle,
    RulesHandle,
    SwitchedHandle,
    add,
    add_entries,
    node_under,
    read,
    remove_entries,
    segment_of,
    write,
)
from pyvelo.manage.draft.nodes import Node
from pyvelo.manage.model.common import PortRange, ResourceKey
from pyvelo.manage.model.rule_match import GroupRef
from pyvelo.manage.model.service_group import CodeRange, IcmpMatch


class VpnHandle(SwitchedHandle):
    """VPN for a segment."""

    __slots__: tuple[str, ...] = ()

    @property
    def hubs(self) -> tuple[str, ...]:
        """The hub Edges this profile's Edges build VPN tunnels to, by name."""
        return read(self, "hubs")

    @hubs.setter
    def hubs(self, value: tuple[str, ...] | list[str]) -> None:
        write(self, value, "hubs")

    @property
    def backhaul(self) -> tuple[str, ...]:
        """The hub Edges that internet traffic is backhauled through, by name."""
        return read(self, "backhaul")

    @backhaul.setter
    def backhaul(self, value: tuple[str, ...] | list[str]) -> None:
        write(self, value, "backhaul")

    @property
    def conditional_backhaul(self) -> bool:
        """Whether internet traffic falls back to the hubs when direct links fail."""
        return read(self, "conditional_backhaul")

    @conditional_backhaul.setter
    def conditional_backhaul(self, value: bool) -> None:
        write(self, value, "conditional_backhaul")


class CloudSecurityHandle(SwitchedHandle):
    """A cloud security service for a segment."""

    __slots__: tuple[str, ...] = ()

    @property
    def service(self) -> str:
        """The cloud security service to use, by name."""
        return read(self, "service")

    @service.setter
    def service(self, value: str) -> None:
        write(self, value, "service")


class GroupRefSettings(TypedDict):
    """Groups, by name: an address group, a service group or both."""

    address_group: NotRequired[str | None]
    """An address group, by name; None matches any address."""
    service_group: NotRequired[str | None]
    """A service group, by name; None matches any protocol and port."""


class PortRangeSettings(TypedDict):
    """A range of ports, such as {low: 8000, high: 8100}."""

    low: int
    """The lowest port, 0-65535."""
    high: int
    """The highest port, 0-65535; above low."""


class FirewallRuleHandle(RuleHandle):
    """A firewall rule."""

    __slots__: tuple[str, ...] = ()

    @property
    def name(self) -> str:
        """The rule's name; unique within the firewall rules."""
        return read(self, "name")

    @name.setter
    def name(self, value: str) -> None:
        write(self, value, "name")

    @property
    def application(self) -> str | None:
        """An application by the name the VCO shows, such as Salesforce; None: any."""
        return read(self, "match", "application")

    @application.setter
    def application(self, value: str | None) -> None:
        write(self, value, "match", "application")

    @property
    def source(self) -> IPv4Network | GroupRef | None:
        """A prefix, such as 10.20.0.0/16, or {address_group: NAME}; None: any."""
        return read(self, "match", "source")

    @source.setter
    def source(
        self, value: IPv4Network | str | GroupRef | GroupRefSettings | None
    ) -> None:
        write(self, value, "match", "source")

    @property
    def destination(self) -> IPv4Network | GroupRef | None:
        """A prefix, such as 10.20.0.0/16, or {address_group: NAME}; None: any."""
        return read(self, "match", "destination")

    @destination.setter
    def destination(
        self, value: IPv4Network | str | GroupRef | GroupRefSettings | None
    ) -> None:
        write(self, value, "match", "destination")

    @property
    def protocol(self) -> Literal["tcp", "udp", "gre", "icmp"] | None:
        """Tcp, udp, gre or icmp; None matches any protocol."""
        return read(self, "match", "protocol")

    @protocol.setter
    def protocol(self, value: Literal["tcp", "udp", "gre", "icmp"] | None) -> None:
        write(self, value, "match", "protocol")

    @property
    def source_ports(self) -> int | PortRange | None:
        """A port, such as 443, or {low: 8000, high: 8100}; None: any."""
        return read(self, "match", "source_ports")

    @source_ports.setter
    def source_ports(self, value: int | PortRange | PortRangeSettings | None) -> None:
        write(self, value, "match", "source_ports")

    @property
    def destination_ports(self) -> int | PortRange | None:
        """A port, such as 443, or {low: 8000, high: 8100}; None: any."""
        return read(self, "match", "destination_ports")

    @destination_ports.setter
    def destination_ports(
        self, value: int | PortRange | PortRangeSettings | None
    ) -> None:
        write(self, value, "match", "destination_ports")

    @property
    def action(self) -> Literal["allow", "deny"]:
        """Allow or deny the matched traffic."""
        return read(self, "action")

    @action.setter
    def action(self, value: Literal["allow", "deny"]) -> None:
        write(self, value, "action")

    @property
    def comments(self) -> tuple[str, ...] | None:
        """The rule's comments, oldest first; None keeps the VCO's, stated only adds."""
        return read(self, "comments")

    @comments.setter
    def comments(self, value: tuple[str, ...] | list[str] | None) -> None:
        write(self, value, "comments")


class FirewallRulesHandle(RulesHandle[FirewallRuleHandle]):
    """Each firewall rule, in order."""

    __slots__: tuple[str, ...] = ()

    def __init__(self, node: Node, /) -> None:
        """View *node*."""
        super().__init__(node, FirewallRuleHandle)

    def add_first(
        self,
        name: str,
        *,
        application: str | None = None,
        source: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        destination: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        protocol: Literal["tcp", "udp", "gre", "icmp"] | None = None,
        source_ports: int | PortRange | PortRangeSettings | None = None,
        destination_ports: int | PortRange | PortRangeSettings | None = None,
        action: Literal["allow", "deny"],
        comments: tuple[str, ...] | list[str] | None = None,
    ) -> FirewallRuleHandle:
        """Add the firewall rule *name* above all others.

        application: An application by the name the VCO shows, such as Salesforce;
            None: any.
        source: A prefix, such as 10.20.0.0/16, or {address_group: NAME}; None:
            any.
        destination: A prefix, such as 10.20.0.0/16, or {address_group: NAME};
            None: any.
        protocol: Tcp, udp, gre or icmp; None matches any protocol.
        source_ports: A port, such as 443, or {low: 8000, high: 8100}; None: any.
        destination_ports: A port, such as 443, or {low: 8000, high: 8100}; None:
            any.
        action: Allow or deny the matched traffic.
        comments: The rule's comments, oldest first; None keeps the VCO's, stated
            only adds.
        """
        return FirewallRuleHandle(
            add(
                self,
                name,
                {
                    "match": {
                        "application": application,
                        "source": source,
                        "destination": destination,
                        "protocol": protocol,
                        "source_ports": source_ports,
                        "destination_ports": destination_ports,
                    },
                    "action": action,
                    "comments": comments,
                },
                "first",
            )
        )

    def add_last(
        self,
        name: str,
        *,
        application: str | None = None,
        source: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        destination: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        protocol: Literal["tcp", "udp", "gre", "icmp"] | None = None,
        source_ports: int | PortRange | PortRangeSettings | None = None,
        destination_ports: int | PortRange | PortRangeSettings | None = None,
        action: Literal["allow", "deny"],
        comments: tuple[str, ...] | list[str] | None = None,
    ) -> FirewallRuleHandle:
        """Add the firewall rule *name* below all others.

        application: An application by the name the VCO shows, such as Salesforce;
            None: any.
        source: A prefix, such as 10.20.0.0/16, or {address_group: NAME}; None:
            any.
        destination: A prefix, such as 10.20.0.0/16, or {address_group: NAME};
            None: any.
        protocol: Tcp, udp, gre or icmp; None matches any protocol.
        source_ports: A port, such as 443, or {low: 8000, high: 8100}; None: any.
        destination_ports: A port, such as 443, or {low: 8000, high: 8100}; None:
            any.
        action: Allow or deny the matched traffic.
        comments: The rule's comments, oldest first; None keeps the VCO's, stated
            only adds.
        """
        return FirewallRuleHandle(
            add(
                self,
                name,
                {
                    "match": {
                        "application": application,
                        "source": source,
                        "destination": destination,
                        "protocol": protocol,
                        "source_ports": source_ports,
                        "destination_ports": destination_ports,
                    },
                    "action": action,
                    "comments": comments,
                },
                "last",
            )
        )

    def add_before(
        self,
        other: str,
        name: str,
        *,
        application: str | None = None,
        source: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        destination: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        protocol: Literal["tcp", "udp", "gre", "icmp"] | None = None,
        source_ports: int | PortRange | PortRangeSettings | None = None,
        destination_ports: int | PortRange | PortRangeSettings | None = None,
        action: Literal["allow", "deny"],
        comments: tuple[str, ...] | list[str] | None = None,
    ) -> FirewallRuleHandle:
        """Add the firewall rule *name* just above *other*.

        application: An application by the name the VCO shows, such as Salesforce;
            None: any.
        source: A prefix, such as 10.20.0.0/16, or {address_group: NAME}; None:
            any.
        destination: A prefix, such as 10.20.0.0/16, or {address_group: NAME};
            None: any.
        protocol: Tcp, udp, gre or icmp; None matches any protocol.
        source_ports: A port, such as 443, or {low: 8000, high: 8100}; None: any.
        destination_ports: A port, such as 443, or {low: 8000, high: 8100}; None:
            any.
        action: Allow or deny the matched traffic.
        comments: The rule's comments, oldest first; None keeps the VCO's, stated
            only adds.
        """
        return FirewallRuleHandle(
            add(
                self,
                name,
                {
                    "match": {
                        "application": application,
                        "source": source,
                        "destination": destination,
                        "protocol": protocol,
                        "source_ports": source_ports,
                        "destination_ports": destination_ports,
                    },
                    "action": action,
                    "comments": comments,
                },
                "before",
                other,
            )
        )

    def add_after(
        self,
        other: str,
        name: str,
        *,
        application: str | None = None,
        source: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        destination: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        protocol: Literal["tcp", "udp", "gre", "icmp"] | None = None,
        source_ports: int | PortRange | PortRangeSettings | None = None,
        destination_ports: int | PortRange | PortRangeSettings | None = None,
        action: Literal["allow", "deny"],
        comments: tuple[str, ...] | list[str] | None = None,
    ) -> FirewallRuleHandle:
        """Add the firewall rule *name* just below *other*.

        application: An application by the name the VCO shows, such as Salesforce;
            None: any.
        source: A prefix, such as 10.20.0.0/16, or {address_group: NAME}; None:
            any.
        destination: A prefix, such as 10.20.0.0/16, or {address_group: NAME};
            None: any.
        protocol: Tcp, udp, gre or icmp; None matches any protocol.
        source_ports: A port, such as 443, or {low: 8000, high: 8100}; None: any.
        destination_ports: A port, such as 443, or {low: 8000, high: 8100}; None:
            any.
        action: Allow or deny the matched traffic.
        comments: The rule's comments, oldest first; None keeps the VCO's, stated
            only adds.
        """
        return FirewallRuleHandle(
            add(
                self,
                name,
                {
                    "match": {
                        "application": application,
                        "source": source,
                        "destination": destination,
                        "protocol": protocol,
                        "source_ports": source_ports,
                        "destination_ports": destination_ports,
                    },
                    "action": action,
                    "comments": comments,
                },
                "after",
                other,
            )
        )


class PolicyRoutesHandle(Handle):
    """How matched traffic is forwarded to each kind of destination."""

    __slots__: tuple[str, ...] = ()

    @property
    def internet(self) -> Literal["multi-path", "direct", "backhaul"]:
        """Traffic to the internet: multi-path through a gateway, direct, or
        backhaul.
        """
        return read(self, "internet")

    @internet.setter
    def internet(self, value: Literal["multi-path", "direct", "backhaul"]) -> None:
        write(self, value, "internet")

    @property
    def edges(self) -> Literal["auto", "multi-path"]:
        """Traffic to other Edges: multi-path, or auto to let the VCO choose."""
        return read(self, "edges")

    @edges.setter
    def edges(self, value: Literal["auto", "multi-path"]) -> None:
        write(self, value, "edges")

    @property
    def nsds(self) -> Literal["auto", "multi-path", "direct"]:
        """Traffic to Non SD-WAN Destinations: direct, multi-path, or auto for the
        VCO.
        """
        return read(self, "nsds")

    @nsds.setter
    def nsds(self, value: Literal["auto", "multi-path", "direct"]) -> None:
        write(self, value, "nsds")


class SteeringHandle(Handle):
    """Which of an Edge's links carry matched traffic."""

    __slots__: tuple[str, ...] = ()

    @property
    def mode(
        self,
    ) -> Literal["auto", "preferred", "error-correction", "mandatory", "available"]:
        """Auto, preferred, error-correction, mandatory or available."""
        return read(self, "mode")

    @mode.setter
    def mode(
        self,
        value: Literal[
            "auto", "preferred", "error-correction", "mandatory", "available"
        ],
    ) -> None:
        write(self, value, "mode")

    @property
    def transport_group(
        self,
    ) -> Literal["public-wired", "public-wireless", "private-wired"] | None:
        """The links to steer to, by group; every mode but auto needs this or port."""
        return read(self, "transport_group")

    @transport_group.setter
    def transport_group(
        self, value: Literal["public-wired", "public-wireless", "private-wired"] | None
    ) -> None:
        write(self, value, "transport_group")

    @property
    def port(self) -> str | None:
        """The link to steer to, by the profile's port name, such as GE3."""
        return read(self, "port")

    @port.setter
    def port(self, value: str | None) -> None:
        write(self, value, "port")

    @property
    def subinterface(self) -> int | None:
        """With a port, for direct traffic: its subinterface to steer to, by ID."""
        return read(self, "subinterface")

    @subinterface.setter
    def subinterface(self, value: int | None) -> None:
        write(self, value, "subinterface")

    @property
    def loss_pct(self) -> Decimal | None:
        """With error correction: the packet loss, in percent, that turns it on."""
        return read(self, "loss_pct")

    @loss_pct.setter
    def loss_pct(self, value: Decimal | float | str | None) -> None:
        write(self, value, "loss_pct")

    @property
    def jitter_ms(self) -> int | None:
        """With error correction of realtime traffic: the jitter, in ms, to turn it
        on.
        """
        return read(self, "jitter_ms")

    @jitter_ms.setter
    def jitter_ms(self, value: int | None) -> None:
        write(self, value, "jitter_ms")


class BusinessPolicyRuleHandle(RuleHandle):
    """A business policy rule."""

    __slots__: tuple[str, ...] = ()

    @property
    def name(self) -> str:
        """The rule's name, such as Email bulk/DATA; unique within the business
        policy.
        """
        return read(self, "name")

    @name.setter
    def name(self, value: str) -> None:
        write(self, value, "name")

    @property
    def application(self) -> str | None:
        """An application by the name the VCO shows, such as Salesforce; None: any."""
        return read(self, "match", "application")

    @application.setter
    def application(self, value: str | None) -> None:
        write(self, value, "match", "application")

    @property
    def source(self) -> IPv4Network | GroupRef | None:
        """A prefix, such as 10.20.0.0/16, or {address_group: NAME}; None: any."""
        return read(self, "match", "source")

    @source.setter
    def source(
        self, value: IPv4Network | str | GroupRef | GroupRefSettings | None
    ) -> None:
        write(self, value, "match", "source")

    @property
    def destination(self) -> IPv4Network | GroupRef | None:
        """A prefix, such as 10.20.0.0/16, or {address_group: NAME}; None: any."""
        return read(self, "match", "destination")

    @destination.setter
    def destination(
        self, value: IPv4Network | str | GroupRef | GroupRefSettings | None
    ) -> None:
        write(self, value, "match", "destination")

    @property
    def protocol(self) -> Literal["tcp", "udp", "gre", "icmp"] | None:
        """Tcp, udp, gre or icmp; None matches any protocol."""
        return read(self, "match", "protocol")

    @protocol.setter
    def protocol(self, value: Literal["tcp", "udp", "gre", "icmp"] | None) -> None:
        write(self, value, "match", "protocol")

    @property
    def source_ports(self) -> int | PortRange | None:
        """A port, such as 443, or {low: 8000, high: 8100}; None: any."""
        return read(self, "match", "source_ports")

    @source_ports.setter
    def source_ports(self, value: int | PortRange | PortRangeSettings | None) -> None:
        write(self, value, "match", "source_ports")

    @property
    def destination_ports(self) -> int | PortRange | None:
        """A port, such as 443, or {low: 8000, high: 8100}; None: any."""
        return read(self, "match", "destination_ports")

    @destination_ports.setter
    def destination_ports(
        self, value: int | PortRange | PortRangeSettings | None
    ) -> None:
        write(self, value, "match", "destination_ports")

    @property
    def category(self) -> str | None:
        """An application category, by the name the VCO shows, such as Web."""
        return read(self, "match", "category")

    @category.setter
    def category(self, value: str | None) -> None:
        write(self, value, "match", "category")

    @property
    def ip_version(self) -> Literal["both", "ipv4"]:
        """The IP versions matched: both or ipv4; a prefix or icmp needs ipv4."""
        return read(self, "match", "ip_version")

    @ip_version.setter
    def ip_version(self, value: Literal["both", "ipv4"]) -> None:
        write(self, value, "match", "ip_version")

    @property
    def priority(self) -> Literal["high", "normal", "low"]:
        """The priority the matched traffic gets: high, normal or low."""
        return read(self, "action", "priority")

    @priority.setter
    def priority(self, value: Literal["high", "normal", "low"]) -> None:
        write(self, value, "action", "priority")

    @property
    def service_class(self) -> Literal["transactional", "bulk", "realtime"]:
        """The kind of traffic: transactional, bulk or realtime."""
        return read(self, "action", "service_class")

    @service_class.setter
    def service_class(
        self, value: Literal["transactional", "bulk", "realtime"]
    ) -> None:
        write(self, value, "action", "service_class")

    @property
    def routes(self) -> PolicyRoutesHandle:
        """How the traffic is forwarded to each kind of destination."""
        return PolicyRoutesHandle(node_under(self, "action", "routes"))

    @property
    def backhaul_hubs(self) -> tuple[str, ...]:
        """With internet backhaul: which hubs of the segment's vpn.backhaul, by name."""
        return read(self, "action", "backhaul_hubs")

    @backhaul_hubs.setter
    def backhaul_hubs(self, value: tuple[str, ...] | list[str]) -> None:
        write(self, value, "action", "backhaul_hubs")

    @property
    def steering(self) -> SteeringHandle:
        """Which links carry the traffic."""
        return SteeringHandle(node_under(self, "action", "steering"))

    @property
    def scope(self) -> Literal["any", "internet", "edge"]:
        """The destinations the rule applies to: any, internet or edge (other Edges)."""
        return read(self, "action", "scope")

    @scope.setter
    def scope(self, value: Literal["any", "internet", "edge"]) -> None:
        write(self, value, "action", "scope")


class PolicyRoutesSettings(TypedDict):
    """How matched traffic is forwarded to each kind of destination."""

    internet: NotRequired[Literal["multi-path", "direct", "backhaul"]]
    """Traffic to the internet: multi-path through a gateway, direct, or backhaul."""
    edges: NotRequired[Literal["auto", "multi-path"]]
    """Traffic to other Edges: multi-path, or auto to let the VCO choose."""
    nsds: NotRequired[Literal["auto", "multi-path", "direct"]]
    """Traffic to Non SD-WAN Destinations: direct, multi-path, or auto for the VCO."""


class SteeringSettings(TypedDict):
    """Which of an Edge's links carry matched traffic."""

    mode: NotRequired[
        Literal["auto", "preferred", "error-correction", "mandatory", "available"]
    ]
    """Auto, preferred, error-correction, mandatory or available."""
    transport_group: NotRequired[
        Literal["public-wired", "public-wireless", "private-wired"] | None
    ]
    """The links to steer to, by group; every mode but auto needs this or port."""
    port: NotRequired[str | None]
    """The link to steer to, by the profile's port name, such as GE3."""
    subinterface: NotRequired[int | None]
    """With a port, for direct traffic: its subinterface to steer to, by ID."""
    loss_pct: NotRequired[Decimal | float | str | None]
    """With error correction: the packet loss, in percent, that turns it on."""
    jitter_ms: NotRequired[int | None]
    """With error correction of realtime traffic: the jitter, in ms, to turn it on."""


class BusinessPolicyRulesHandle(RulesHandle[BusinessPolicyRuleHandle]):
    """Each business policy rule, in order."""

    __slots__: tuple[str, ...] = ()

    def __init__(self, node: Node, /) -> None:
        """View *node*."""
        super().__init__(node, BusinessPolicyRuleHandle)

    def add_first(
        self,
        name: str,
        *,
        application: str | None = None,
        source: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        destination: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        protocol: Literal["tcp", "udp", "gre", "icmp"] | None = None,
        source_ports: int | PortRange | PortRangeSettings | None = None,
        destination_ports: int | PortRange | PortRangeSettings | None = None,
        category: str | None = None,
        ip_version: Literal["both", "ipv4"] = "both",
        priority: Literal["high", "normal", "low"],
        service_class: Literal["transactional", "bulk", "realtime"] = "transactional",
        routes: PolicyRoutesSettings | None = None,
        backhaul_hubs: tuple[str, ...] | list[str] = (),
        steering: SteeringSettings | None = None,
        scope: Literal["any", "internet", "edge"] = "any",
    ) -> BusinessPolicyRuleHandle:
        """Add the business policy rule *name* above all others.

        application: An application by the name the VCO shows, such as Salesforce;
            None: any.
        source: A prefix, such as 10.20.0.0/16, or {address_group: NAME}; None:
            any.
        destination: A prefix, such as 10.20.0.0/16, or {address_group: NAME};
            None: any.
        protocol: Tcp, udp, gre or icmp; None matches any protocol.
        source_ports: A port, such as 443, or {low: 8000, high: 8100}; None: any.
        destination_ports: A port, such as 443, or {low: 8000, high: 8100}; None:
            any.
        category: An application category, by the name the VCO shows, such as Web.
        ip_version: The IP versions matched: both or ipv4; a prefix or icmp needs
            ipv4.
        priority: The priority the matched traffic gets: high, normal or low.
        service_class: The kind of traffic: transactional, bulk or realtime.
        routes: How the traffic is forwarded to each kind of destination.
        backhaul_hubs: With internet backhaul: which hubs of the segment's
            vpn.backhaul, by name.
        steering: Which links carry the traffic.
        scope: The destinations the rule applies to: any, internet or edge (other
            Edges).
        """
        return BusinessPolicyRuleHandle(
            add(
                self,
                name,
                {
                    "match": {
                        "application": application,
                        "source": source,
                        "destination": destination,
                        "protocol": protocol,
                        "source_ports": source_ports,
                        "destination_ports": destination_ports,
                        "category": category,
                        "ip_version": ip_version,
                    },
                    "action": {
                        "priority": priority,
                        "service_class": service_class,
                        "routes": routes,
                        "backhaul_hubs": backhaul_hubs,
                        "steering": steering,
                        "scope": scope,
                    },
                },
                "first",
            )
        )

    def add_last(
        self,
        name: str,
        *,
        application: str | None = None,
        source: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        destination: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        protocol: Literal["tcp", "udp", "gre", "icmp"] | None = None,
        source_ports: int | PortRange | PortRangeSettings | None = None,
        destination_ports: int | PortRange | PortRangeSettings | None = None,
        category: str | None = None,
        ip_version: Literal["both", "ipv4"] = "both",
        priority: Literal["high", "normal", "low"],
        service_class: Literal["transactional", "bulk", "realtime"] = "transactional",
        routes: PolicyRoutesSettings | None = None,
        backhaul_hubs: tuple[str, ...] | list[str] = (),
        steering: SteeringSettings | None = None,
        scope: Literal["any", "internet", "edge"] = "any",
    ) -> BusinessPolicyRuleHandle:
        """Add the business policy rule *name* below all others.

        application: An application by the name the VCO shows, such as Salesforce;
            None: any.
        source: A prefix, such as 10.20.0.0/16, or {address_group: NAME}; None:
            any.
        destination: A prefix, such as 10.20.0.0/16, or {address_group: NAME};
            None: any.
        protocol: Tcp, udp, gre or icmp; None matches any protocol.
        source_ports: A port, such as 443, or {low: 8000, high: 8100}; None: any.
        destination_ports: A port, such as 443, or {low: 8000, high: 8100}; None:
            any.
        category: An application category, by the name the VCO shows, such as Web.
        ip_version: The IP versions matched: both or ipv4; a prefix or icmp needs
            ipv4.
        priority: The priority the matched traffic gets: high, normal or low.
        service_class: The kind of traffic: transactional, bulk or realtime.
        routes: How the traffic is forwarded to each kind of destination.
        backhaul_hubs: With internet backhaul: which hubs of the segment's
            vpn.backhaul, by name.
        steering: Which links carry the traffic.
        scope: The destinations the rule applies to: any, internet or edge (other
            Edges).
        """
        return BusinessPolicyRuleHandle(
            add(
                self,
                name,
                {
                    "match": {
                        "application": application,
                        "source": source,
                        "destination": destination,
                        "protocol": protocol,
                        "source_ports": source_ports,
                        "destination_ports": destination_ports,
                        "category": category,
                        "ip_version": ip_version,
                    },
                    "action": {
                        "priority": priority,
                        "service_class": service_class,
                        "routes": routes,
                        "backhaul_hubs": backhaul_hubs,
                        "steering": steering,
                        "scope": scope,
                    },
                },
                "last",
            )
        )

    def add_before(
        self,
        other: str,
        name: str,
        *,
        application: str | None = None,
        source: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        destination: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        protocol: Literal["tcp", "udp", "gre", "icmp"] | None = None,
        source_ports: int | PortRange | PortRangeSettings | None = None,
        destination_ports: int | PortRange | PortRangeSettings | None = None,
        category: str | None = None,
        ip_version: Literal["both", "ipv4"] = "both",
        priority: Literal["high", "normal", "low"],
        service_class: Literal["transactional", "bulk", "realtime"] = "transactional",
        routes: PolicyRoutesSettings | None = None,
        backhaul_hubs: tuple[str, ...] | list[str] = (),
        steering: SteeringSettings | None = None,
        scope: Literal["any", "internet", "edge"] = "any",
    ) -> BusinessPolicyRuleHandle:
        """Add the business policy rule *name* just above *other*.

        application: An application by the name the VCO shows, such as Salesforce;
            None: any.
        source: A prefix, such as 10.20.0.0/16, or {address_group: NAME}; None:
            any.
        destination: A prefix, such as 10.20.0.0/16, or {address_group: NAME};
            None: any.
        protocol: Tcp, udp, gre or icmp; None matches any protocol.
        source_ports: A port, such as 443, or {low: 8000, high: 8100}; None: any.
        destination_ports: A port, such as 443, or {low: 8000, high: 8100}; None:
            any.
        category: An application category, by the name the VCO shows, such as Web.
        ip_version: The IP versions matched: both or ipv4; a prefix or icmp needs
            ipv4.
        priority: The priority the matched traffic gets: high, normal or low.
        service_class: The kind of traffic: transactional, bulk or realtime.
        routes: How the traffic is forwarded to each kind of destination.
        backhaul_hubs: With internet backhaul: which hubs of the segment's
            vpn.backhaul, by name.
        steering: Which links carry the traffic.
        scope: The destinations the rule applies to: any, internet or edge (other
            Edges).
        """
        return BusinessPolicyRuleHandle(
            add(
                self,
                name,
                {
                    "match": {
                        "application": application,
                        "source": source,
                        "destination": destination,
                        "protocol": protocol,
                        "source_ports": source_ports,
                        "destination_ports": destination_ports,
                        "category": category,
                        "ip_version": ip_version,
                    },
                    "action": {
                        "priority": priority,
                        "service_class": service_class,
                        "routes": routes,
                        "backhaul_hubs": backhaul_hubs,
                        "steering": steering,
                        "scope": scope,
                    },
                },
                "before",
                other,
            )
        )

    def add_after(
        self,
        other: str,
        name: str,
        *,
        application: str | None = None,
        source: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        destination: IPv4Network | str | GroupRef | GroupRefSettings | None = None,
        protocol: Literal["tcp", "udp", "gre", "icmp"] | None = None,
        source_ports: int | PortRange | PortRangeSettings | None = None,
        destination_ports: int | PortRange | PortRangeSettings | None = None,
        category: str | None = None,
        ip_version: Literal["both", "ipv4"] = "both",
        priority: Literal["high", "normal", "low"],
        service_class: Literal["transactional", "bulk", "realtime"] = "transactional",
        routes: PolicyRoutesSettings | None = None,
        backhaul_hubs: tuple[str, ...] | list[str] = (),
        steering: SteeringSettings | None = None,
        scope: Literal["any", "internet", "edge"] = "any",
    ) -> BusinessPolicyRuleHandle:
        """Add the business policy rule *name* just below *other*.

        application: An application by the name the VCO shows, such as Salesforce;
            None: any.
        source: A prefix, such as 10.20.0.0/16, or {address_group: NAME}; None:
            any.
        destination: A prefix, such as 10.20.0.0/16, or {address_group: NAME};
            None: any.
        protocol: Tcp, udp, gre or icmp; None matches any protocol.
        source_ports: A port, such as 443, or {low: 8000, high: 8100}; None: any.
        destination_ports: A port, such as 443, or {low: 8000, high: 8100}; None:
            any.
        category: An application category, by the name the VCO shows, such as Web.
        ip_version: The IP versions matched: both or ipv4; a prefix or icmp needs
            ipv4.
        priority: The priority the matched traffic gets: high, normal or low.
        service_class: The kind of traffic: transactional, bulk or realtime.
        routes: How the traffic is forwarded to each kind of destination.
        backhaul_hubs: With internet backhaul: which hubs of the segment's
            vpn.backhaul, by name.
        steering: Which links carry the traffic.
        scope: The destinations the rule applies to: any, internet or edge (other
            Edges).
        """
        return BusinessPolicyRuleHandle(
            add(
                self,
                name,
                {
                    "match": {
                        "application": application,
                        "source": source,
                        "destination": destination,
                        "protocol": protocol,
                        "source_ports": source_ports,
                        "destination_ports": destination_ports,
                        "category": category,
                        "ip_version": ip_version,
                    },
                    "action": {
                        "priority": priority,
                        "service_class": service_class,
                        "routes": routes,
                        "backhaul_hubs": backhaul_hubs,
                        "steering": steering,
                        "scope": scope,
                    },
                },
                "after",
                other,
            )
        )


class DefaultRuleActionHandle(Handle):
    """What a business policy rule does to matched traffic, its scope aside."""

    __slots__: tuple[str, ...] = ()

    @property
    def priority(self) -> Literal["high", "normal", "low"]:
        """The priority the matched traffic gets: high, normal or low."""
        return read(self, "priority")

    @priority.setter
    def priority(self, value: Literal["high", "normal", "low"]) -> None:
        write(self, value, "priority")

    @property
    def service_class(self) -> Literal["transactional", "bulk", "realtime"]:
        """The kind of traffic: transactional, bulk or realtime."""
        return read(self, "service_class")

    @service_class.setter
    def service_class(
        self, value: Literal["transactional", "bulk", "realtime"]
    ) -> None:
        write(self, value, "service_class")

    @property
    def routes(self) -> PolicyRoutesHandle:
        """How the traffic is forwarded to each kind of destination."""
        return PolicyRoutesHandle(node_under(self, "routes"))

    @property
    def backhaul_hubs(self) -> tuple[str, ...]:
        """With internet backhaul: which hubs of the segment's vpn.backhaul, by name."""
        return read(self, "backhaul_hubs")

    @backhaul_hubs.setter
    def backhaul_hubs(self, value: tuple[str, ...] | list[str]) -> None:
        write(self, value, "backhaul_hubs")

    @property
    def steering(self) -> SteeringHandle:
        """Which links carry the traffic."""
        return SteeringHandle(node_under(self, "steering"))


class DefaultRulesHandle(
    FixedHandle[
        DefaultRuleActionHandle,
        Literal[
            "Default-Internet-UDP",
            "Default-Internet-Other",
            "Default-Any-UDP",
            "Default-Any-Other",
        ],
    ]
):
    """The default rules, by name; none is added or removed."""

    __slots__: tuple[str, ...] = ()

    def __init__(self, node: Node, /) -> None:
        """View *node*."""
        super().__init__(node, DefaultRuleActionHandle)


class SegmentHandle(Handle):
    """Settings for one segment."""

    __slots__: tuple[str, ...] = ()

    @property
    def vpn(self) -> VpnHandle:
        """Branch-to-branch and hub VPN."""
        return VpnHandle(node_under(self, "vpn"))

    @property
    def cloud_security(self) -> CloudSecurityHandle:
        """Sending traffic to a cloud security service."""
        return CloudSecurityHandle(node_under(self, "cloud_security"))

    @property
    def firewall(self) -> FirewallRulesHandle:
        """Firewall rules, applied in the order listed."""
        return FirewallRulesHandle(node_under(self, "firewall"))

    @property
    def business_policy(self) -> BusinessPolicyRulesHandle:
        """Business policy rules, applied in the order listed."""
        return BusinessPolicyRulesHandle(node_under(self, "business_policy"))

    @property
    def default_rules(self) -> DefaultRulesHandle:
        """The fixed Default-* rules' actions, all four by name."""
        return DefaultRulesHandle(node_under(self, "default_rules"))


class ProfileHandle(Handle):
    """The settings of one profile that a draft can edit."""

    __slots__: tuple[str, ...] = ()

    @property
    def vpn(self) -> VpnHandle:
        """Branch-to-branch and hub VPN."""
        return SegmentHandle(segment_of(self)).vpn

    @property
    def cloud_security(self) -> CloudSecurityHandle:
        """Sending traffic to a cloud security service."""
        return SegmentHandle(segment_of(self)).cloud_security

    @property
    def firewall(self) -> FirewallRulesHandle:
        """Firewall rules, applied in the order listed."""
        return SegmentHandle(segment_of(self)).firewall

    @property
    def business_policy(self) -> BusinessPolicyRulesHandle:
        """Business policy rules, applied in the order listed."""
        return SegmentHandle(segment_of(self)).business_policy

    @property
    def default_rules(self) -> DefaultRulesHandle:
        """The fixed Default-* rules' actions, all four by name."""
        return SegmentHandle(segment_of(self)).default_rules

    def segment(self, name: str) -> SegmentHandle:
        """The settings of the segment *name*; those above are the Global Segment's."""
        return SegmentHandle(segment_of(self, name))


class NeighborHandle(Handle):
    """A BGP neighbor."""

    __slots__: tuple[str, ...] = ()

    @property
    def remote_as(self) -> int:
        """The neighbor's AS number."""
        return read(self, "remote_as")

    @remote_as.setter
    def remote_as(self, value: int) -> None:
        write(self, value, "remote_as")

    @property
    def inbound(self) -> tuple[str, ...]:
        """Filters applied to routes learned from the neighbor, by name, in order."""
        return read(self, "inbound")

    @inbound.setter
    def inbound(self, value: tuple[str, ...] | list[str]) -> None:
        write(self, value, "inbound")

    @property
    def outbound(self) -> tuple[str, ...]:
        """Filters applied to routes sent to the neighbor, by name, in order."""
        return read(self, "outbound")

    @outbound.setter
    def outbound(self, value: tuple[str, ...] | list[str]) -> None:
        write(self, value, "outbound")


class NeighborsHandle(MapHandle[NeighborHandle, IPv4Address | str]):
    """The neighbors, by address."""

    __slots__: tuple[str, ...] = ()

    def __init__(self, node: Node, /) -> None:
        """View *node*."""
        super().__init__(node, NeighborHandle)

    def add(
        self,
        address: IPv4Address | str,
        *,
        remote_as: int,
        inbound: tuple[str, ...] | list[str] = (),
        outbound: tuple[str, ...] | list[str] = (),
    ) -> NeighborHandle:
        """Add the BGP neighbor *address*.

        remote_as: The neighbor's AS number.
        inbound: Filters applied to routes learned from the neighbor, by name, in
            order.
        outbound: Filters applied to routes sent to the neighbor, by name, in
            order.
        """
        return NeighborHandle(
            add(
                self,
                address,
                {"remote_as": remote_as, "inbound": inbound, "outbound": outbound},
            )
        )


class FilterRuleHandle(Handle):
    """One rule of a BGP route filter."""

    __slots__: tuple[str, ...] = ()

    @property
    def prefix(self) -> IPv4Network:
        """The prefix to match, such as 10.0.0.0/8."""
        return read(self, "prefix")

    @prefix.setter
    def prefix(self, value: IPv4Network | str) -> None:
        write(self, value, "prefix")

    @property
    def exact(self) -> bool:
        """True to match only the prefix itself, false to match longer prefixes too."""
        return read(self, "exact")

    @exact.setter
    def exact(self, value: bool) -> None:
        write(self, value, "exact")

    @property
    def action(self) -> Literal["permit", "deny"]:
        """Permit or deny matched routes."""
        return read(self, "action")

    @action.setter
    def action(self, value: Literal["permit", "deny"]) -> None:
        write(self, value, "action")


class FilterRulesHandle(ListHandle[FilterRuleHandle]):
    """Each rule, in order."""

    __slots__: tuple[str, ...] = ()

    def __init__(self, node: Node, /) -> None:
        """View *node*."""
        super().__init__(node, FilterRuleHandle)

    def add_first(
        self,
        *,
        prefix: IPv4Network | str,
        exact: bool = False,
        action: Literal["permit", "deny"],
    ) -> FilterRuleHandle:
        """Add a rule above all others.

        prefix: The prefix to match, such as 10.0.0.0/8.
        exact: True to match only the prefix itself, false to match longer
            prefixes too.
        action: Permit or deny matched routes.
        """
        return FilterRuleHandle(
            add(
                self,
                None,
                {"prefix": prefix, "exact": exact, "action": action},
                "first",
            )
        )

    def add_last(
        self,
        *,
        prefix: IPv4Network | str,
        exact: bool = False,
        action: Literal["permit", "deny"],
    ) -> FilterRuleHandle:
        """Add a rule below all others.

        prefix: The prefix to match, such as 10.0.0.0/8.
        exact: True to match only the prefix itself, false to match longer
            prefixes too.
        action: Permit or deny matched routes.
        """
        return FilterRuleHandle(
            add(
                self, None, {"prefix": prefix, "exact": exact, "action": action}, "last"
            )
        )


class FiltersHandle(MapHandle[FilterRulesHandle, str]):
    """The filters, by name."""

    __slots__: tuple[str, ...] = ()

    def __init__(self, node: Node, /) -> None:
        """View *node*."""
        super().__init__(node, FilterRulesHandle)

    def add(self, name: str) -> FilterRulesHandle:
        """Add an empty one named *name*."""
        return FilterRulesHandle(add(self, name, {}))


class BgpHandle(SwitchedHandle):
    """BGP on the Edge."""

    __slots__: tuple[str, ...] = ()

    @property
    def local_as(self) -> int:
        """The Edge's own AS number."""
        return read(self, "local_as")

    @local_as.setter
    def local_as(self, value: int) -> None:
        write(self, value, "local_as")

    @property
    def neighbors(self) -> NeighborsHandle:
        """BGP neighbors, by address."""
        return NeighborsHandle(node_under(self, "neighbors"))

    @property
    def filters(self) -> FiltersHandle:
        """Route filters, by name; each a list of rules checked in order."""
        return FiltersHandle(node_under(self, "filters"))


class EdgeSegmentHandle(Handle):
    """The Edge's own settings for one segment."""

    __slots__: tuple[str, ...] = ()

    @property
    def bgp(self) -> BgpHandle:
        """BGP on the Edge in the segment."""
        return BgpHandle(node_under(self, "bgp"))


class EdgeHandle(Handle):
    """The settings of one edge that a draft can edit."""

    __slots__: tuple[str, ...] = ()

    @property
    def bgp(self) -> BgpHandle:
        """BGP on the Edge in the segment."""
        return EdgeSegmentHandle(segment_of(self)).bgp

    def segment(self, name: str) -> EdgeSegmentHandle:
        """The settings of the segment *name*; those above are the Global Segment's."""
        return EdgeSegmentHandle(segment_of(self, name))


class AddressGroupHandle(GroupHandle):
    """A named group of IPv4 prefixes and domains; at least one entry in all."""

    __slots__: tuple[str, ...] = ()

    @property
    def name(self) -> str:
        """The group's name, which rules use to refer to it; unique ignoring case."""
        return read(self, "name")

    @property
    def prefixes(self) -> tuple[IPv4Network, ...]:
        """IPv4 prefixes such as 10.99.0.0/16, each once; none with host bits set."""
        return read(self, "prefixes")

    @prefixes.setter
    def prefixes(
        self,
        value: tuple[IPv4Network | str, ...]
        | list[IPv4Network | str]
        | list[IPv4Network]
        | list[str],
    ) -> None:
        write(self, value, "prefixes")

    @property
    def domains(self) -> tuple[str, ...]:
        """Host names in the group, such as login.example.com; case kept, no
        wildcards.
        """
        return read(self, "domains")

    @domains.setter
    def domains(self, value: tuple[str, ...] | list[str]) -> None:
        write(self, value, "domains")

    def add(
        self,
        *,
        prefixes: tuple[IPv4Network | str, ...]
        | list[IPv4Network | str]
        | list[IPv4Network]
        | list[str] = (),
        domains: tuple[str, ...] | list[str] = (),
    ) -> None:
        """Add entries; one that is already there is left as it is.

        prefixes: IPv4 prefixes such as 10.99.0.0/16, each once; none with host
            bits set.
        domains: Host names in the group, such as login.example.com; case kept, no
            wildcards.
        """
        add_entries(self, {"prefixes": prefixes, "domains": domains})

    def remove(
        self,
        *,
        prefixes: tuple[IPv4Network | str, ...]
        | list[IPv4Network | str]
        | list[IPv4Network]
        | list[str] = (),
        domains: tuple[str, ...] | list[str] = (),
    ) -> None:
        """Remove entries; one that is not there is refused.

        prefixes: IPv4 prefixes such as 10.99.0.0/16, each once; none with host
            bits set.
        domains: Host names in the group, such as login.example.com; case kept, no
            wildcards.
        """
        remove_entries(self, {"prefixes": prefixes, "domains": domains})


class CodeRangeSettings(TypedDict):
    """A range of ICMP codes, such as {low: 0, high: 5}."""

    low: int
    """The lowest code, 0-254."""
    high: int
    """The highest code, 0-254; above low."""


class IcmpMatchSettings(TypedDict):
    """An ICMP type, with one code or a range of codes."""

    type: int
    """The ICMP type, 0-254, such as 8 for echo request."""
    code: NotRequired[int | CodeRange | CodeRangeSettings | None]
    """One code or a range of codes, 0-254; None matches any code of the type."""


class ServiceGroupHandle(GroupHandle):
    """A named group of ports and ICMP types; 1 to 256 entries in all."""

    __slots__: tuple[str, ...] = ()

    @property
    def name(self) -> str:
        """The group's name, which rules use to refer to it; unique ignoring case."""
        return read(self, "name")

    @property
    def tcp(self) -> tuple[int | PortRange, ...]:
        """TCP ports and ranges, such as 443 or {low: 8000, high: 8100}."""
        return read(self, "tcp")

    @tcp.setter
    def tcp(
        self,
        value: tuple[int | PortRange | PortRangeSettings, ...]
        | list[int | PortRange | PortRangeSettings]
        | list[int | PortRange]
        | list[int]
        | list[PortRange],
    ) -> None:
        write(self, value, "tcp")

    @property
    def udp(self) -> tuple[int | PortRange, ...]:
        """UDP ports and ranges, such as 53 or {low: 5060, high: 5061}."""
        return read(self, "udp")

    @udp.setter
    def udp(
        self,
        value: tuple[int | PortRange | PortRangeSettings, ...]
        | list[int | PortRange | PortRangeSettings]
        | list[int | PortRange]
        | list[int]
        | list[PortRange],
    ) -> None:
        write(self, value, "udp")

    @property
    def icmp(self) -> tuple[IcmpMatch, ...]:
        """ICMP types, each with an optional code or code range."""
        return read(self, "icmp")

    @icmp.setter
    def icmp(
        self,
        value: tuple[IcmpMatch | IcmpMatchSettings, ...]
        | list[IcmpMatch | IcmpMatchSettings]
        | list[IcmpMatch],
    ) -> None:
        write(self, value, "icmp")

    @property
    def icmpv6(self) -> tuple[IcmpMatch, ...]:
        """ICMPv6 types, each with an optional code or code range."""
        return read(self, "icmpv6")

    @icmpv6.setter
    def icmpv6(
        self,
        value: tuple[IcmpMatch | IcmpMatchSettings, ...]
        | list[IcmpMatch | IcmpMatchSettings]
        | list[IcmpMatch],
    ) -> None:
        write(self, value, "icmpv6")

    def add(
        self,
        *,
        tcp: tuple[int | PortRange | PortRangeSettings, ...]
        | list[int | PortRange | PortRangeSettings]
        | list[int | PortRange]
        | list[int]
        | list[PortRange] = (),
        udp: tuple[int | PortRange | PortRangeSettings, ...]
        | list[int | PortRange | PortRangeSettings]
        | list[int | PortRange]
        | list[int]
        | list[PortRange] = (),
        icmp: tuple[IcmpMatch | IcmpMatchSettings, ...]
        | list[IcmpMatch | IcmpMatchSettings]
        | list[IcmpMatch] = (),
        icmpv6: tuple[IcmpMatch | IcmpMatchSettings, ...]
        | list[IcmpMatch | IcmpMatchSettings]
        | list[IcmpMatch] = (),
    ) -> None:
        """Add entries; one that is already there is left as it is.

        tcp: TCP ports and ranges, such as 443 or {low: 8000, high: 8100}.
        udp: UDP ports and ranges, such as 53 or {low: 5060, high: 5061}.
        icmp: ICMP types, each with an optional code or code range.
        icmpv6: ICMPv6 types, each with an optional code or code range.
        """
        add_entries(self, {"tcp": tcp, "udp": udp, "icmp": icmp, "icmpv6": icmpv6})

    def remove(
        self,
        *,
        tcp: tuple[int | PortRange | PortRangeSettings, ...]
        | list[int | PortRange | PortRangeSettings]
        | list[int | PortRange]
        | list[int]
        | list[PortRange] = (),
        udp: tuple[int | PortRange | PortRangeSettings, ...]
        | list[int | PortRange | PortRangeSettings]
        | list[int | PortRange]
        | list[int]
        | list[PortRange] = (),
        icmp: tuple[IcmpMatch | IcmpMatchSettings, ...]
        | list[IcmpMatch | IcmpMatchSettings]
        | list[IcmpMatch] = (),
        icmpv6: tuple[IcmpMatch | IcmpMatchSettings, ...]
        | list[IcmpMatch | IcmpMatchSettings]
        | list[IcmpMatch] = (),
    ) -> None:
        """Remove entries; one that is not there is refused.

        tcp: TCP ports and ranges, such as 443 or {low: 8000, high: 8100}.
        udp: UDP ports and ranges, such as 53 or {low: 5060, high: 5061}.
        icmp: ICMP types, each with an optional code or code range.
        icmpv6: ICMPv6 types, each with an optional code or code range.
        """
        remove_entries(self, {"tcp": tcp, "udp": udp, "icmp": icmp, "icmpv6": icmpv6})


class NewGroups(AddsGroups, ABC):
    """What adds object groups to a draft."""

    def new_address_group(
        self,
        name: str,
        *,
        prefixes: tuple[IPv4Network | str, ...]
        | list[IPv4Network | str]
        | list[IPv4Network]
        | list[str] = (),
        domains: tuple[str, ...] | list[str] = (),
    ) -> AddressGroupHandle:
        """Add an address group named *name*; `apply` creates it.

        prefixes: IPv4 prefixes such as 10.99.0.0/16, each once; none with host
            bits set.
        domains: Host names in the group, such as login.example.com; case kept, no
            wildcards.
        """
        key = ResourceKey("AddressGroup", name)
        return AddressGroupHandle(
            self._add_group(key, {"prefixes": prefixes, "domains": domains}),
            self._group_actions(key),
        )

    def new_service_group(
        self,
        name: str,
        *,
        tcp: tuple[int | PortRange | PortRangeSettings, ...]
        | list[int | PortRange | PortRangeSettings]
        | list[int | PortRange]
        | list[int]
        | list[PortRange] = (),
        udp: tuple[int | PortRange | PortRangeSettings, ...]
        | list[int | PortRange | PortRangeSettings]
        | list[int | PortRange]
        | list[int]
        | list[PortRange] = (),
        icmp: tuple[IcmpMatch | IcmpMatchSettings, ...]
        | list[IcmpMatch | IcmpMatchSettings]
        | list[IcmpMatch] = (),
        icmpv6: tuple[IcmpMatch | IcmpMatchSettings, ...]
        | list[IcmpMatch | IcmpMatchSettings]
        | list[IcmpMatch] = (),
    ) -> ServiceGroupHandle:
        """Add a service group named *name*; `apply` creates it.

        tcp: TCP ports and ranges, such as 443 or {low: 8000, high: 8100}.
        udp: UDP ports and ranges, such as 53 or {low: 5060, high: 5061}.
        icmp: ICMP types, each with an optional code or code range.
        icmpv6: ICMPv6 types, each with an optional code or code range.
        """
        key = ResourceKey("ServiceGroup", name)
        return ServiceGroupHandle(
            self._add_group(
                key, {"tcp": tcp, "udp": udp, "icmp": icmp, "icmpv6": icmpv6}
            ),
            self._group_actions(key),
        )
