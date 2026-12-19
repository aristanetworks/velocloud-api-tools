"""An Edge's own VLAN values: addresses on profile VLANs, overrides and local VLANs."""

from collections.abc import Callable
from ipaddress import IPv4Address, IPv4Interface
from typing import Annotated, Final, NamedTuple, Self

from pydantic import Field, StringConstraints, model_validator

from pyvelo.config.model.common import (
    FieldProblem,
    UserModel,
    VlanId,
    refuse,
    repeated_problem,
)
from pyvelo.config.model.vlan import DhcpServer, VlanSettings
from pyvelo.core.base import MAC_ADDRESS

type _MacAddress = Annotated[str, StringConstraints(pattern=MAC_ADDRESS.pattern)]


class FixedIp(UserModel):
    """A device the Edge's DHCP server always gives the same address."""

    mac: _MacAddress
    """The device's MAC: six colon-separated hex octets, such as 00:00:5e:00:53:01."""
    address: IPv4Address
    """The address the device gets: in the VLAN's network, not the Edge's own."""
    description: str = ""
    """A note on the device."""


class Pool(UserModel):
    """The addresses the Edge's DHCP server hands out on a VLAN."""

    start: Annotated[int, Field(ge=1)]
    """The first address handed out, as its offset in the network, such as 13."""
    size: Annotated[int, Field(ge=1)]
    """How many addresses are handed out, from start on."""
    reserved: Annotated[int, Field(ge=0)] = 10
    """How many addresses at the start of the network the VCO keeps reserved."""


_LONGEST_POOLED: Final = 30


class _FixedKey(NamedTuple):
    label: str
    key: Callable[[FixedIp], str]


_FIXED_UNIQUE: Final[tuple[_FixedKey, ...]] = (
    _FixedKey("MACs", lambda fixed: fixed.mac.lower()),
    _FixedKey("addresses", lambda fixed: str(fixed.address)),
)


class EdgeVlan(UserModel):
    """The Edge's own address on a VLAN, its DHCP pool and its fixed IPs."""

    address: IPv4Interface
    """The Edge's address and prefix length on the VLAN, such as 10.1.10.1/24."""
    pool: Pool | None = None
    """The DHCP pool; absent takes the pool the prefix length gives."""
    fixed: tuple[FixedIp, ...] = ()
    """Devices given fixed addresses on the VLAN; each MAC and address once."""

    @model_validator(mode="after")
    def _fits(self) -> Self:
        refuse([*_pool_problems(self), *_fixed_problems(self)])
        return self


def default_pool(prefix_length: int) -> Pool | None:
    """The DHCP pool a VLAN of *prefix_length* takes unless stated; None if none."""
    if not 0 < prefix_length <= _LONGEST_POOLED:
        return None
    hosts = 2 ** (32 - prefix_length) - 2
    start = 1 + min(12, hosts // 2)
    return Pool(start=start, size=hosts - start + 1)


def _pool_problems(vlan: EdgeVlan) -> list[FieldProblem]:
    if vlan.pool is None:
        return []
    network = vlan.address.network
    last = vlan.pool.start + vlan.pool.size - 1
    if last > network.num_addresses - 2:
        why = f"the pool ends at offset {last}, past the last host of {network}"
        return [(("pool",), f"{why}; make it start lower or smaller")]
    if vlan.pool == default_pool(network.prefixlen):
        why = f"the pool is the one a /{network.prefixlen} takes"
        return [(("pool",), f"{why}; leave pool out")]
    return []


def _address_problem(address: IPv4Address, own: IPv4Interface) -> str | None:
    network = own.network
    if address not in network:
        return f"{address} is outside {network}; write an address in the network"
    taken = (
        (own.ip, "the edge's own address on the VLAN"),
        (network.network_address, f"the network address of {network}"),
        (network.broadcast_address, f"the broadcast address of {network}"),
    )
    held = next((what for used, what in taken if used == address), None)
    return None if held is None else f"{address} is {held}; write another address"


def _fixed_problems(vlan: EdgeVlan) -> list[FieldProblem]:
    problems: list[FieldProblem] = [
        (("fixed", str(index)), problem)
        for index, fixed in enumerate(vlan.fixed)
        if (problem := _address_problem(fixed.address, vlan.address)) is not None
    ]
    for label, key in _FIXED_UNIQUE:
        if problem := repeated_problem(
            (key(fixed) for fixed in vlan.fixed), what=label
        ):
            problems.append((("fixed",), problem))
    return problems


class VlanOverride(EdgeVlan, VlanSettings):
    """A profile VLAN the Edge takes over, stated whole with the Edge's address."""

    @model_validator(mode="after")
    def _served(self) -> Self:
        if self.fixed and not isinstance(self.dhcp, DhcpServer):
            refuse(
                [
                    (
                        ("fixed",),
                        (
                            f"DHCP is {self.dhcp.mode}; fixed IPs need the DHCP"
                            " server, so remove them"
                        ),
                    )
                ]
            )
        return self


class LocalVlan(VlanOverride):
    """A VLAN only the Edge has, not on its profile."""

    vlan_id: VlanId
    """The 802.1Q VLAN ID, 1 to 4094; no profile VLAN's and unique on the Edge."""
