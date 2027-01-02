"""An Edge's own port values, and the ports and VLANs it takes over."""

from collections.abc import Iterable, Mapping
from ipaddress import IPv4Address, IPv4Interface
from typing import Annotated, Final, Self

from pydantic import Field, model_validator

from pyvelo.manage.flatten import FieldPath, entry_of
from pyvelo.manage.model.common import (
    FieldProblem,
    SortedSet,
    UserModel,
    VlanId,
    refuse,
)
from pyvelo.manage.model.edge_vlans import VlanOverride
from pyvelo.manage.model.profile import (
    Access,
    Disabled,
    Interface,
    Routed,
    RoutedLan,
    RoutedPort,
    RoutedWan,
    Trunk,
)
from pyvelo.manage.model.vlan import VLANS_FIELD
from pyvelo.manage.ownership import KeysOf, Tagged, TakesOver

_MODE: Final = "mode"
_MOST_MEMBERS: Final = 8
OWN_PORTS: Final[FieldPath] = ("interfaces",)
OVERRIDES: Final[FieldPath] = ("overrides",)
PORT_OVERRIDES: Final[FieldPath] = (*OVERRIDES, "interfaces")
LAGS: Final[FieldPath] = ("lags",)
VLAN_OVERRIDES: Final[FieldPath] = (*OVERRIDES, "vlans")
LOCAL_VLANS: Final[FieldPath] = ("local_vlans",)
VLAN_MAPS: Final = (VLANS_FIELD, VLAN_OVERRIDES, LOCAL_VLANS)
"""Each map of VLANs in an Edge's file, by its path; a Profile has only the first."""


def vlan_override_at(vlan_id: int) -> FieldPath:
    """Where an Edge's file takes the profile's VLAN *vlan_id* over."""
    return (*VLAN_OVERRIDES, str(vlan_id))


def vlan_entry_of(path: FieldPath) -> str | None:
    """The VLAN ID that *path* lies in, in any map of VLANs, as its key."""
    return next((n for at in VLAN_MAPS if (n := entry_of(path, at))), None)


PORTS_TAKEN_OVER: Final = (PORT_OVERRIDES, LAGS)
"""Each map of the ports an Edge takes over, by its path."""
PORTS_STATED: Final[tuple[FieldPath, ...]] = (*PORTS_TAKEN_OVER, OWN_PORTS)
"""Each map of an Edge's file that states ports, by its path."""
UNITS_TAKEN_OVER: Final = (*PORTS_TAKEN_OVER, VLAN_OVERRIDES, LOCAL_VLANS)
"""Each map of what an Edge states whole for itself, by its path."""


class EdgeInterface(UserModel):
    """The Edge's own settings for a port."""

    address: IPv4Interface | None = None
    """A static address and prefix length for the port, such as 192.0.2.2/30."""
    gateway: IPv4Address | None = None
    """The next hop for the port; needs an address and lies in its network."""


def gateway_problems(at: FieldPath, interface: EdgeInterface) -> list[FieldProblem]:
    """What is wrong with the gateway of the port at *at*."""
    if interface.gateway is None:
        return []
    if interface.address is None:
        return [
            (
                (*at, "gateway"),
                "a gateway needs an address; add address or drop gateway",
            )
        ]
    if interface.gateway not in interface.address.network:
        return [
            (
                (*at, "gateway"),
                (
                    f"{interface.gateway} is outside {interface.address.network};"
                    " write a gateway in the address's network"
                ),
            )
        ]
    return []


class RoutedOverride(EdgeInterface, Routed):
    """What a routed port the Edge takes over states on either side."""

    @model_validator(mode="after")
    def _addressed(self) -> Self:
        if self.addressing == "dhcp":
            stated = {"address": self.address, "gateway": self.gateway}
            refuse(
                [
                    ((field,), f"a dhcp port takes its {field} from the link; drop it")
                    for field, value in stated.items()
                    if value is not None
                ]
            )
        elif self.address is None:
            refuse([(("address",), "a static port needs an address; state address")])
        refuse(gateway_problems((), self))
        return self


class RoutedWanOverride(RoutedOverride, RoutedWan):
    """A routed WAN port the Edge takes over from its profile, stated whole."""


class RoutedLanOverride(RoutedOverride, RoutedLan):
    """A routed LAN port the Edge takes over from its profile, stated whole."""


AnyRoutedOverride = RoutedWanOverride | RoutedLanOverride
SwitchedOverride = Access | Trunk | Disabled
type PortOverride = Annotated[
    AnyRoutedOverride | SwitchedOverride,
    Field(discriminator=_MODE),
    Tagged(_MODE),
]


class _Joining(UserModel):
    """What a LAG states besides its settings as a routed port."""

    members: Annotated[SortedSet[str], Field(max_length=_MOST_MEMBERS)] = ()
    """The wired and SFP ports it joins, each stated nowhere else; none when absent."""


class LagWan(RoutedWanOverride, _Joining):
    """A LAG on the WAN side, stated whole."""


class LagLan(RoutedLanOverride, _Joining):
    """A LAG on the LAN side, stated whole."""


type Lag = Annotated[
    LagWan | LagLan | Disabled, Field(discriminator=_MODE), Tagged(_MODE)
]


def members_of(lag: Lag) -> tuple[str, ...]:
    """The ports *lag* joins; a disabled one joins none."""
    return () if isinstance(lag, Disabled) else lag.members


class EdgeOverrides(UserModel):
    """What the Edge takes over from its profile; each unit stated whole."""

    interfaces: Annotated[dict[str, PortOverride], TakesOver(("interfaces",))] = Field(
        default_factory=dict[str, PortOverride]
    )
    """Ports taken over from the profile, by port name; each left out of interfaces."""
    vlans: Annotated[
        dict[VlanId, VlanOverride],
        KeysOf("profile", VLANS_FIELD, cascade=True),
        TakesOver(VLANS_FIELD),
    ] = Field(default_factory=dict[VlanId, VlanOverride])
    """Profile VLANs taken over, by VLAN ID; each left out of vlans."""


def ports_taken_over(overrides: EdgeOverrides | None) -> Mapping[str, PortOverride]:
    """The ports *overrides* takes over, by port name; empty when none."""
    return {} if overrides is None else overrides.interfaces


def vlans_taken_over(overrides: EdgeOverrides | None) -> Mapping[int, VlanOverride]:
    """The profile VLANs *overrides* takes over, by VLAN ID; empty when none."""
    return {} if overrides is None else overrides.vlans


def members_at(lag: str) -> FieldPath:
    """Where the members of LAG *lag* lie."""
    return (*LAGS, lag, "members")


def members_in(paths: Iterable[FieldPath]) -> dict[str, FieldPath]:
    """The ports that *paths* state as members of a LAG, each with its path."""
    return {
        path[-1]: path
        for path in paths
        if (lag := entry_of(path, LAGS)) and path[:-1] == members_at(lag)
    }


def effective_routed(
    inherited: Mapping[str, Interface],
    overrides: Mapping[str, PortOverride],
    lags: Mapping[str, Lag],
) -> dict[str, RoutedPort]:
    """The Edge's routed ports by name that carry traffic of their own.

    The profile's *inherited*, then *overrides*, then the *lags* with members; no
    member is one.
    """
    joining = {name: lag for name, lag in lags.items() if members_of(lag)}
    members = {port for lag in joining.values() for port in members_of(lag)}
    ports: dict[str, Interface | PortOverride | Lag] = {
        **{port: mode for port, mode in inherited.items() if port not in members},
        **overrides,
        **joining,
    }
    return {port: mode for port, mode in ports.items() if isinstance(mode, Routed)}
