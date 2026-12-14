"""A configuration profile: segments, VLANs, per-model interfaces and rules."""

from collections import Counter
from datetime import timedelta
from ipaddress import IPv4Interface, IPv4Network
from typing import Annotated, Final, Literal, Self, cast

from pydantic import Field, model_validator

from pyvelo.config.flatten import render_path
from pyvelo.config.model.common import (
    GLOBAL_SEGMENT,
    Duration,
    Family,
    Name,
    SegmentName,
    SortedSet,
    UserModel,
    VlanId,
    lan_ports,
    names_of,
    port_problems,
    refuse,
    repeated_names,
)
from pyvelo.config.ownership import Ordered, Ref


class Vpn(UserModel):
    """VPN for a segment."""

    hubs: tuple[Annotated[Name, Ref("Edge")], ...] = ()
    """The hub Edges this profile's Edges build VPN tunnels to, by name."""
    backhaul: tuple[Annotated[Name, Ref("Edge")], ...] = ()
    """The hub Edges that internet traffic is backhauled through, by name."""
    conditional_backhaul: bool = False
    """Whether internet traffic falls back to the hubs when direct links fail."""


class CloudSecurity(UserModel):
    """A cloud security service for a segment."""

    service: Name
    """The cloud security service to use, by name."""
    deployment: Literal["automated"]
    """How tunnels to the service are set up; only automated."""


class PerEdge(UserModel):
    """Each Edge sets its own address on the VLAN."""

    mode: Literal["per_edge"]
    """Each Edge gives the VLAN its own address."""
    prefix_length: Annotated[int, Field(ge=1, le=32)] = 24
    """The prefix length of every Edge's address on the VLAN."""


class Shared(UserModel):
    """All Edges share one address on the VLAN."""

    mode: Literal["shared"]
    """Every Edge uses the same address."""
    address: IPv4Interface
    """The Edge's address and prefix length on the VLAN, such as 172.16.30.1/24."""


class DhcpServer(UserModel):
    """The Edge serves DHCP on the VLAN."""

    mode: Literal["server"] = "server"
    """Always server."""
    lease: Duration = Field(
        default=timedelta(hours=24), json_schema_extra={"default": "24h"}
    )
    """How long a lease lasts, such as 24h, 90m or 3600 (seconds)."""


class Vlan(UserModel):
    """A VLAN on the profile's Edges."""

    vlan_id: VlanId
    """The 802.1Q VLAN ID, 1 to 4094; unique within the profile."""
    segment: SegmentName = GLOBAL_SEGMENT
    """The segment the VLAN belongs to, by name."""
    addressing: Annotated[PerEdge | Shared, Field(discriminator="mode")]
    """Where the Edge's address comes from: per_edge or shared."""
    dhcp: DhcpServer = DhcpServer()
    """DHCP on the VLAN."""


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


class Routed(UserModel):
    """A routed port."""

    mode: Literal["routed"]
    """A routed port with its own address."""
    role: Literal["lan", "wan"]
    """lan for a routed LAN port, wan for an internet or private WAN link."""
    addressing: Literal["dhcp", "static"]
    """dhcp to take an address from the link, static to set it on each Edge."""
    segment: SegmentName | None = None
    """The segment a lan port belongs to, by name; a wan port belongs to none."""

    @model_validator(mode="before")
    @classmethod
    def _lan_segment(cls, data: object) -> object:
        if not isinstance(data, dict):
            return data
        stated = cast("dict[str, object]", data)
        if stated.get("role") == "lan" and stated.get("segment") is None:
            return {**stated, "segment": GLOBAL_SEGMENT}
        return stated

    @model_validator(mode="after")
    def _wan_segment(self) -> Self:
        if self.role == "wan" and self.segment is not None:
            raise ValueError("segment: a wan port belongs to no segment; drop segment")
        return self


class Disabled(UserModel):
    """A port that is shut down."""

    mode: Literal["disabled"]
    """The port is shut down."""


type Interface = Annotated[
    Access | Trunk | Routed | Disabled, Field(discriminator="mode")
]

_NEEDS: Final[dict[type[UserModel], str]] = {
    Access: "SWITCHED",
    Trunk: "SWITCHED",
    Routed: "ROUTED",
}
_MODES: Final = {"SWITCHED": ("access", "trunk"), "ROUTED": ("routed",)}


class ModelSettings(UserModel):
    """Settings for one device family."""

    interfaces: dict[str, Interface]
    """Every wired and SFP port of the model, by port name, such as GE1 or SFP1."""


class GroupRef(UserModel):
    """An address group, by name."""

    address_group: Annotated[Name, Ref("AddressGroup")]
    """An address group, by name."""


type Destination = IPv4Network | GroupRef


class FirewallMatch(UserModel):
    """The traffic a firewall rule matches."""

    destination: Destination | None = None
    """A prefix or an address group; absent matches any destination."""


class FirewallRule(UserModel):
    """A firewall rule."""

    name: Name
    """The rule's name; unique within the firewall rules."""
    match: FirewallMatch
    """The traffic the rule applies to."""
    action: Literal["allow", "deny"]
    """allow or deny the matched traffic."""


class PolicyMatch(UserModel):
    """The traffic a business policy rule matches; give at least one field."""

    application: str | None = None
    """An application, by the name the VCO shows, such as Salesforce."""
    destination: Destination | None = None
    """A prefix or an address group."""

    @model_validator(mode="after")
    def _matches_something(self) -> Self:
        if self.application is None and self.destination is None:
            raise ValueError("match: give an application, a destination or both")
        return self


class PolicyAction(UserModel):
    """What a business policy rule does to matched traffic."""

    priority: Literal["high", "normal", "low"]
    """The priority the matched traffic gets: high, normal or low."""


class BusinessPolicyRule(UserModel):
    """A business policy rule."""

    name: Name
    """The rule's name; unique within the business policy."""
    match: PolicyMatch
    """The traffic the rule applies to."""
    action: PolicyAction
    """What the matched traffic gets."""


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


class Profile(UserModel):
    """A configuration profile shared by its Edges."""

    kind: Literal["Profile"]
    """Always Profile."""
    version: Literal[1] = 1
    """The file format version; always 1."""
    name: Name
    """The profile's name, which Edges use to refer to it."""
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
        refuse(problems)
        return self

    def _vlan_id_problems(self) -> list[str]:
        ids = Counter(v.vlan_id for v in self.vlans.values())
        problems: list[str] = []
        for vlan_id, count in sorted(ids.items()):
            if count > 1:
                users = [n for n, v in self.vlans.items() if v.vlan_id == vlan_id]
                problems.append(
                    f"vlans: VLAN ID {vlan_id} is used by {', '.join(users)};"
                    " give each VLAN its own ID"
                )
        return problems

    def _interface_problems(self, family: str, settings: ModelSettings) -> list[str]:
        path = ("models", family, "interfaces")
        problems = port_problems(path, family, settings.interfaces)
        known = lan_ports(family)
        for port, interface in settings.interfaces.items():
            at = render_path((*path, port))
            needed = _NEEDS.get(type(interface))
            if port in known and needed and needed not in known[port].mode_options:
                modes = [m for o in known[port].mode_options for m in _MODES[o]]
                problems.append(
                    f"{at}: {port} cannot be {needed.lower()}; use mode"
                    f" {', '.join(modes)} or disabled"
                )
            match interface:
                case Access(vlan=vlan):
                    problems += self._unknown_vlans(f"{at}.vlan", (vlan,))
                case Trunk(vlans=vlans, untagged=untagged):
                    problems += self._unknown_vlans(f"{at}.vlans", vlans)
                    if untagged != "drop" and untagged not in vlans:
                        problems.append(
                            f"{at}.untagged: {untagged!r} is not one of the trunk's"
                            f" vlans; write drop or one of {', '.join(vlans)}"
                        )
                case _:
                    pass
        return problems

    def _unknown_vlans(self, at: str, names: tuple[str, ...]) -> list[str]:
        unknown = [n for n in names if n not in self.vlans]
        if not unknown:
            return []
        return [
            (
                f"{at}: unknown VLAN {', '.join(unknown)}; name one of the"
                f" profile's vlans: {names_of(self.vlans)}"
            )
        ]
