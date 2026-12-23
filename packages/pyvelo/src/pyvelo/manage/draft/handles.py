"""The handles of a draft: one class per model, with one property per setting.

Written from the engine's models by `tests/manage_support/draft_handles.py`; a change
made here is lost. An editor offers the choices of a setting only when it is a
property that states them, so each is spelled out.
"""

# ruff: noqa: PLR0913 (an item's settings are the arguments that add it)
# A setting takes more than it reads as, such as text for a prefix.
# pyright: reportPropertyTypeMismatch=false

from ipaddress import IPv4Address, IPv4Network
from typing import Literal, NotRequired, TypedDict

from pyvelo.manage.draft.handle import (
    Handle,
    ListHandle,
    MapHandle,
    RuleHandle,
    RulesHandle,
    SwitchedHandle,
    add,
    node_under,
    read,
    segment_of,
    write,
)
from pyvelo.manage.draft.nodes import Node
from pyvelo.manage.model.common import PortRange
from pyvelo.manage.model.rule_match import GroupRef


class GroupRefSettings(TypedDict):
    """Groups, by name: an address group, a service group or both."""

    address_group: NotRequired[str]
    """An address group, by name; None matches any address."""
    service_group: NotRequired[str]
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


class SegmentHandle(Handle):
    """Settings for one segment."""

    __slots__: tuple[str, ...] = ()

    @property
    def firewall(self) -> FirewallRulesHandle:
        """Firewall rules, applied in the order listed."""
        return FirewallRulesHandle(node_under(self, "firewall"))


class ProfileHandle(Handle):
    """The settings of one profile that a draft can edit."""

    __slots__: tuple[str, ...] = ()

    @property
    def firewall(self) -> FirewallRulesHandle:
        """Firewall rules, applied in the order listed."""
        return SegmentHandle(segment_of(self)).firewall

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
