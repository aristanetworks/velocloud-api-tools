"""A configuration profile: segments, VLANs, per-model interfaces and rules."""

from collections.abc import Collection, Mapping
from typing import Annotated, Final, Literal, Self, get_args

from pydantic import (
    BaseModel,
    Field,
    StringConstraints,
    model_validator,
)

from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model.common import (
    GLOBAL_SEGMENT,
    EdgeName,
    Family,
    FieldProblem,
    Name,
    ObjectName,
    RenamedFrom,
    SegmentName,
    SortedSet,
    UserModel,
    lan_ports,
    names_of,
    port_problems,
    refuse,
    repeated,
    repeated_names,
    steering_ports,
)
from pyvelo.manage.model.policy import (
    BusinessPolicyRule,
    DefaultRuleAction,
    DefaultRuleName,
    PolicyAction,
    PolicyMatch,
    PolicyRoutes,
    Steering,
    policy_problems,
    steering_port_problems,
)
from pyvelo.manage.model.rule_match import Endpoint, GroupRef, RuleMatch
from pyvelo.manage.model.vlan import Vlan
from pyvelo.manage.ownership import Ordered, OwnedWhenStated, Ref
from pyvelo.wire.families import PortMode
from pyvelo.wire.routed_rows import PortAddressing, PortRole, WanOverlay

__all__ = [
    "Access",
    "BusinessPolicyRule",
    "CloudSecurity",
    "DefaultRuleAction",
    "Disabled",
    "Endpoint",
    "FirewallMatch",
    "FirewallRule",
    "GroupRef",
    "Interface",
    "ModelSettings",
    "PolicyAction",
    "PolicyMatch",
    "PolicyRoutes",
    "Profile",
    "Routed",
    "RoutedLan",
    "RoutedPort",
    "RoutedWan",
    "Segment",
    "Steering",
    "Trunk",
    "Vpn",
]


class Vpn(UserModel):
    """VPN for a segment.

    A hub that a business policy rule uses cannot be dropped or lose backhaul. When it
    only loses backhaul, an Edge's own rule is found only if the VCO lists the Edge as
    using the hub: not if the rule was saved through the API without a reference to it.
    """

    hubs: tuple[Annotated[EdgeName, Ref("Edge")], ...] = ()
    """The hub Edges this profile's Edges build VPN tunnels to, by name."""
    backhaul: tuple[Annotated[EdgeName, Ref("Edge")], ...] = ()
    """The hub Edges that internet traffic is backhauled through, by name."""
    conditional_backhaul: bool = False
    """Whether internet traffic falls back to the hubs when direct links fail."""


class CloudSecurity(UserModel):
    """A cloud security service for a segment."""

    service: Name
    """The cloud security service to use, by name."""
    deployment: Literal["automated"]
    """How tunnels to the service are set up; only automated."""


class Access(UserModel):
    """A switched port carrying one VLAN untagged."""

    mode: Literal["access"]
    """A switched port carrying one VLAN untagged."""
    vlan: Name
    """The VLAN the port carries, by profile VLAN name."""


class Trunk(UserModel):
    """A switched port carrying several VLANs tagged."""

    mode: Literal["trunk"]
    """A switched port carrying several tagged VLANs."""
    vlans: SortedSet[Name]
    """The VLANs the port carries, by profile VLAN name."""
    untagged: Name = "drop"
    """drop to drop untagged frames, or the VLAN they belong to, from vlans."""

    @model_validator(mode="after")
    def _untagged_carried(self) -> Self:
        if self.untagged not in {"drop", *self.vlans}:
            refuse(
                [
                    (
                        ("untagged",),
                        (
                            f"{self.untagged!r} is not one of the trunk's vlans;"
                            f" write drop or one of {', '.join(self.vlans)}"
                        ),
                    )
                ]
            )
        return self


type ReversePathForwarding = Literal["specific", "loose", "disabled"]


class Routed(UserModel):
    """What a routed port states on either side."""

    addressing: PortAddressing
    """dhcp to take an address from the link, static to set it on each Edge."""
    advertise: bool
    """Whether the Edge advertises the port's network to the overlay; always stated."""
    ping_response: bool = True
    """Whether the Edge answers pings on the port."""
    dns_proxy: bool = False
    """Whether the Edge acts as DNS proxy for clients on the port."""
    lldp: bool = False
    """Whether the port sends and receives LLDP."""
    rpf: ReversePathForwarding = "specific"
    """Reverse path forwarding: how strictly the port checks source addresses."""
    description: str = ""
    """A note about the port."""


# The sides are bases so that a dump and the schema start with mode and overlay.
class _WanSide(UserModel):
    mode: Literal["wan"]
    """A routed port for an internet or private WAN link."""
    overlay: WanOverlay = "auto_detected"
    """The port's links: auto_detected, or user_defined by the Edge's wan_links."""


class _LanSide(UserModel):
    mode: Literal["lan"]
    """A routed LAN port."""
    segment: SegmentName = GLOBAL_SEGMENT
    """The segment the port belongs to, by name."""


class RoutedWan(Routed, _WanSide):
    """A routed port for an internet or private WAN link."""

    nat_direct: bool = True
    """Whether direct traffic is NATed."""
    edge_to_edge_encryption: bool = True
    """Whether Edge traffic is encrypted."""
    underlay_accounting: bool = True
    """Whether underlay traffic is counted."""


class RoutedLan(Routed, _LanSide):
    """A routed LAN port."""

    nat_direct: bool = False
    """Whether direct traffic is NATed."""
    edge_to_edge_encryption: bool = False
    """Whether Edge traffic is encrypted."""
    underlay_accounting: bool = False
    """Whether underlay traffic is counted."""


RoutedPort = RoutedWan | RoutedLan


class Disabled(UserModel):
    """A port that is shut down."""

    mode: Literal["disabled"]
    """The port is shut down."""


type Interface = Annotated[
    Access | Trunk | RoutedPort | Disabled, Field(discriminator="mode")
]

SWITCHED_MODES: Final = ("access", "trunk")
ROUTED_MODES: Final[tuple[PortRole, ...]] = get_args(PortRole.__value__)
_MODES: Final[dict[PortMode, tuple[str, ...]]] = {
    "SWITCHED": SWITCHED_MODES,
    "ROUTED": ROUTED_MODES,
}
_NEEDS: Final[Mapping[str, PortMode]] = {
    mode: needed for needed, modes in _MODES.items() for mode in modes
}


def takes_edge_address(made: Interface) -> bool:
    """Whether each edge sets its own address on profile port *made*."""
    return isinstance(made, Routed) and made.addressing == "static"


class ModelSettings(UserModel):
    """Settings for one device family."""

    interfaces: dict[str, Interface]
    """Every wired and SFP port of the model, by port name, such as GE1 or SFP1."""


class FirewallMatch(RuleMatch):
    """The traffic a firewall rule matches; with nothing given, any traffic."""


COMMENTS_ONLY_ADDED: Final = (
    "comments can only be added; list the VCO's comments first, in order"
)


def only_adds(stored: tuple[str, ...], stated: tuple[str, ...]) -> bool:
    """Whether *stated* starts with the *stored* comments, in order."""
    return stated[: len(stored)] == stored


class FirewallRule(UserModel):
    """A firewall rule."""

    name: Name
    """The rule's name; unique within the firewall rules."""
    match: FirewallMatch
    """The traffic the rule applies to."""
    action: Literal["allow", "deny"]
    """allow or deny the matched traffic."""
    comments: Annotated[
        tuple[Annotated[str, StringConstraints(min_length=1)], ...] | None,
        Field(min_length=1, exclude_if=lambda value: value is None),
    ] = None
    """The rule's comments, oldest first; absent keeps the VCO's, stated only adds."""


LIFTED: Final[Mapping[type[BaseModel], tuple[str, ...]]] = {
    FirewallRule: ("match",),
    BusinessPolicyRule: ("match", "action"),
}
"""Fields whose own settings read as settings of the model that holds them."""


class Segment(UserModel):
    """Settings for one segment."""

    vpn: Vpn | None = None
    """Branch-to-branch and hub VPN; present turns VPN on."""
    cloud_security: CloudSecurity | None = None
    """Sending traffic to a cloud security service; absent turns it off."""
    firewall: Annotated[tuple[FirewallRule, ...], Ordered("name")] = ()
    """Firewall rules, applied in the order listed."""
    business_policy: Annotated[tuple[BusinessPolicyRule, ...], Ordered("name")] = ()
    """Business policy rules, applied in the order listed."""
    default_rules: Annotated[
        dict[DefaultRuleName, DefaultRuleAction] | None, OwnedWhenStated()
    ] = None
    """The fixed Default-* rules' actions, all four by name; absent leaves them."""


class Profile(UserModel):
    """A configuration profile shared by its Edges."""

    kind: Literal["Profile"]
    """Always Profile."""
    version: Literal[1] = 1
    """The file format version; always 1."""
    name: ObjectName
    """The profile's name, which Edges use to refer to it."""
    renamed_from: RenamedFrom = None
    segments: dict[SegmentName, Segment] = Field(
        default_factory=dict[SegmentName, Segment]
    )
    """Settings per segment, by segment name."""
    vlans: dict[Name, Vlan] = Field(default_factory=dict[Name, Vlan])
    """The profile's VLANs, by name."""
    models: dict[Family, ModelSettings] = Field(
        default_factory=dict[Family, ModelSettings]
    )
    """Interface settings per device family, such as edge6X0."""

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        problems = self._vlan_id_problems()
        ports = frozenset[str]().union(*map(steering_ports, self.models))
        for family, settings in self.models.items():
            problems += self._interface_problems(family, settings)
        for name, segment in self.segments.items():
            at = ("segments", name)
            problems += repeated_names(
                (*at, "firewall"), (r.name for r in segment.firewall)
            )
            problems += repeated_names(
                (*at, "business_policy"), (r.name for r in segment.business_policy)
            )
            hubs = segment.vpn.hubs if segment.vpn else ()
            rules, defaults = segment.business_policy, segment.default_rules
            problems += policy_problems(at, hubs, rules, defaults)
            problems += steering_port_problems(at, ports, rules, defaults)
        refuse(problems)
        return self

    def _vlan_id_problems(self) -> list[FieldProblem]:
        problems: list[FieldProblem] = []
        for vlan_id in repeated(v.vlan_id for v in self.vlans.values()):
            users = [n for n, v in self.vlans.items() if v.vlan_id == vlan_id]
            problems.append(
                (
                    ("vlans",),
                    (
                        f"VLAN ID {vlan_id} is used by {', '.join(users)};"
                        " give each VLAN its own ID"
                    ),
                )
            )
        return problems

    def _interface_problems(
        self, family: str, settings: ModelSettings
    ) -> list[FieldProblem]:
        path = ("models", family, "interfaces")
        problems = port_problems(path, family, settings.interfaces)
        known = lan_ports(family)
        for port, interface in settings.interfaces.items():
            at = (*path, port)
            needed = _NEEDS.get(interface.mode)
            if port in known and needed and needed not in known[port].mode_options:
                modes = [m for o in known[port].mode_options for m in _MODES[o]]
                problems.append(
                    (
                        at,
                        (
                            f"{port} cannot be {needed.lower()}; use mode"
                            f" {', '.join(modes)} or disabled"
                        ),
                    )
                )
            problems += unknown_vlans(at, interface, self.vlans, "the profile's vlans")
        return problems


def vlans_carried(interface: Interface) -> tuple[str, ...]:
    """The VLANs that *interface* carries as a switched port, by name."""
    match interface:
        case Access(vlan=vlan):
            return (vlan,)
        case Trunk(vlans=vlans):
            return vlans
        case _:
            return ()


def unknown_vlans(
    at: FieldPath, interface: Interface, known: Collection[str], whose: str
) -> list[FieldProblem]:
    """The VLANs switched port *interface* at *at* names outside *known*, *whose*."""
    unknown = [n for n in vlans_carried(interface) if n not in known]
    if not unknown:
        return []
    field = "vlan" if isinstance(interface, Access) else "vlans"
    return [
        (
            (*at, field),
            (
                f"unknown VLAN {', '.join(unknown)};"
                f" name one of {whose}: {names_of(known)}"
            ),
        )
    ]
