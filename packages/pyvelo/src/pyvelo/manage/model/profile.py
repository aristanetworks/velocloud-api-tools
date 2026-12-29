"""A configuration profile: segments, VLANs, per-model interfaces and rules."""

from collections.abc import Collection, Mapping
from typing import Annotated, ClassVar, Final, Literal, Self, cast

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializationInfo,
    SerializerFunctionWrapHandler,
    StringConstraints,
    model_serializer,
    model_validator,
)
from pydantic.config import JsonDict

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
    untagged: Literal["drop"] | Name = "drop"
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

ROLE_DEFAULTS: Final[Mapping[PortRole, Mapping[str, bool]]] = {
    "lan": {
        "nat_direct": False,
        "edge_to_edge_encryption": False,
        "underlay_accounting": False,
    },
    "wan": {
        "nat_direct": True,
        "edge_to_edge_encryption": True,
        "underlay_accounting": True,
    },
}
"""What a routed port of each role takes for the settings its file leaves out."""


def _role_settings_optional(schema: JsonDict) -> None:
    if isinstance(required := schema.get("required"), list):
        schema["required"] = [n for n in required if n not in ROLE_DEFAULTS["lan"]]


class Routed(UserModel):
    """A routed port."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        json_schema_extra=_role_settings_optional
    )

    mode: Literal["routed"]
    """A routed port with its own address."""
    role: PortRole
    """lan for a routed LAN port, wan for an internet or private WAN link."""
    addressing: PortAddressing
    """dhcp to take an address from the link, static to set it on each Edge."""
    advertise: bool
    """Whether the Edge advertises the port's network to the overlay; always stated."""
    segment: SegmentName | None = None
    """The segment a lan port belongs to, by name; a wan port belongs to none."""
    overlay: WanOverlay = "auto_detected"
    """A wan port's links: auto_detected, or user_defined by the Edge's wan_links."""
    # Required once the role has filled them, so that a dump never drops their value.
    nat_direct: bool = Field(default=...)
    """Whether direct traffic is NATed; left out, false on lan and true on wan."""
    edge_to_edge_encryption: bool = Field(default=...)
    """Whether Edge traffic is encrypted; left out, false on lan and true on wan."""
    underlay_accounting: bool = Field(default=...)
    """Whether underlay traffic is counted; left out, false on lan and true on wan."""
    ping_response: bool = True
    """Whether the Edge answers pings on the port."""
    dns_proxy: bool = False
    """Whether the Edge acts as DNS proxy for clients on the port."""
    trusted: bool = False
    """Whether the port is a trusted source."""
    lldp: bool = False
    """Whether the port sends and receives LLDP."""
    reverse_path_forwarding: ReversePathForwarding = "specific"
    """How a trusted port checks source addresses: specific, loose or disabled."""
    description: str = ""
    """A note about the port."""

    @model_validator(mode="before")
    @classmethod
    def _fill_by_role(cls, data: object) -> object:
        if not isinstance(data, dict):
            return data
        stated = cast("dict[str, object]", data)
        role = stated.get("role")
        filled = {**ROLE_DEFAULTS["wan" if role == "wan" else "lan"], **stated}
        if role == "lan" and stated.get("segment") is None:
            filled["segment"] = GLOBAL_SEGMENT
        return filled

    @model_serializer(mode="wrap")
    def _without_role_defaults(
        self, handler: SerializerFunctionWrapHandler, info: SerializationInfo
    ) -> dict[str, object]:
        fields: dict[str, object] = handler(self)
        if not info.exclude_defaults:
            return fields
        usual = ROLE_DEFAULTS[self.role]
        return {
            name: value
            for name, value in fields.items()
            if name not in usual or value != usual[name]
        }

    @model_validator(mode="after")
    def _role_fields(self) -> Self:
        problems: list[FieldProblem] = []
        if self.role == "wan" and self.segment is not None:
            problems.append(
                (("segment",), "a wan port belongs to no segment; drop segment")
            )
        if self.role == "lan" and self.overlay != "auto_detected":
            problems.append(
                (("overlay",), "a lan port carries no WAN links; drop overlay")
            )
        if self.reverse_path_forwarding != "specific" and not self.trusted:
            problems.append(
                (
                    ("reverse_path_forwarding",),
                    "applies only to a trusted port; state trusted: true or drop it",
                )
            )
        refuse(problems)
        return self


class Disabled(UserModel):
    """A port that is shut down."""

    mode: Literal["disabled"]
    """The port is shut down."""


type Interface = Annotated[
    Access | Trunk | Routed | Disabled, Field(discriminator="mode")
]

_NEEDS: Final[dict[type[UserModel], PortMode]] = {
    Access: "SWITCHED",
    Trunk: "SWITCHED",
    Routed: "ROUTED",
}
SWITCHED_MODES: Final = ("access", "trunk")
_MODES: Final[dict[PortMode, tuple[str, ...]]] = {
    "SWITCHED": SWITCHED_MODES,
    "ROUTED": ("routed",),
}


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
        ports = frozenset(p for s in self.models.values() for p in s.interfaces)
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
            needed = _NEEDS.get(type(interface))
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


def unknown_vlans(
    at: FieldPath, interface: Interface, known: Collection[str], whose: str
) -> list[FieldProblem]:
    """The VLANs switched port *interface* at *at* names outside *known*, *whose*."""
    match interface:
        case Access(vlan=vlan):
            field, names = "vlan", (vlan,)
        case Trunk(vlans=vlans):
            field, names = "vlans", vlans
        case _:
            return []
    unknown = [n for n in names if n not in known]
    if not unknown:
        return []
    return [
        (
            (*at, field),
            (
                f"unknown VLAN {', '.join(unknown)};"
                f" name one of {whose}: {names_of(known)}"
            ),
        )
    ]
