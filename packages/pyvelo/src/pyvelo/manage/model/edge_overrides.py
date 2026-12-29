"""An Edge's own port values, and the ports and VLANs it takes over."""

from collections.abc import Mapping
from ipaddress import IPv4Address, IPv4Interface
from typing import Annotated, Final, Self

from pydantic import Field, model_validator

from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model.common import FieldProblem, Name, UserModel, refuse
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
from pyvelo.manage.ownership import KeysOf, Tagged, TakesOver

_MODE: Final = "mode"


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


type AnyRoutedOverride = RoutedWanOverride | RoutedLanOverride
SwitchedOverride = Access | Trunk | Disabled
type PortOverride = Annotated[
    RoutedWanOverride | RoutedLanOverride | SwitchedOverride,
    Field(discriminator=_MODE),
    Tagged(_MODE),
]


class EdgeOverrides(UserModel):
    """What the Edge takes over from its profile; each unit stated whole."""

    interfaces: Annotated[dict[str, PortOverride], TakesOver(("interfaces",))] = Field(
        default_factory=dict[str, PortOverride]
    )
    """Ports taken over from the profile, by port name; each left out of interfaces."""
    vlans: Annotated[
        dict[Name, VlanOverride],
        KeysOf("profile", ("vlans",), cascade=True),
        TakesOver(("vlans",)),
    ] = Field(default_factory=dict[Name, VlanOverride])
    """Profile VLANs taken over, by VLAN name; each left out of vlans."""


def ports_taken_over(overrides: EdgeOverrides | None) -> Mapping[str, PortOverride]:
    """The ports *overrides* takes over, by port name; empty when none."""
    return {} if overrides is None else overrides.interfaces


def vlans_taken_over(overrides: EdgeOverrides | None) -> Mapping[str, VlanOverride]:
    """The profile VLANs *overrides* takes over, by VLAN name; empty when none."""
    return {} if overrides is None else overrides.vlans


def effective_routed(
    inherited: Mapping[str, Interface], overrides: Mapping[str, PortOverride]
) -> dict[str, RoutedPort]:
    """The Edge's routed ports by name: the profile's *inherited*, then *overrides*."""
    ports: dict[str, Interface | PortOverride] = {**inherited, **overrides}
    return {port: mode for port, mode in ports.items() if isinstance(mode, Routed)}
