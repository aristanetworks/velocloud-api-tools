"""The addresses one side of a rule, or a group, is limited to.

span = the addresses that agree with one address in the bits of a mask, which need not
be the leading ones; reach = all the spans together, and whether there may be more.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    collapse_addresses,
    ip_address,
    ip_network,
)
from typing import Final, Literal, NamedTuple, Self, get_args

from pyvelo.core.json import ABSENT, Absent, Json, is_dict, is_list
from pyvelo.core.narrowing import is_int
from pyvelo.manage.bindings.rules_get import ANY_HOST

type Network = IPv4Network | IPv6Network
RuleMatchType = Literal["prefix", "exact", "network", "netmask", "wildcard"]

WILDCARD: Final[RuleMatchType] = "wildcard"
MASK_TYPES: Final[tuple[RuleMatchType, ...]] = get_args(RuleMatchType)
ANY_MASKS: Final = ("any", ANY_HOST, str(IPv6Address(2**128 - 1)))


class Span(NamedTuple):
    """The addresses that agree with *address* in the bits of *mask*."""

    address: IPv4Address | IPv6Address
    mask: int

    @classmethod
    def of(cls, network: Network) -> Self:
        """The addresses of *network*."""
        return cls(network.network_address, int(network.netmask))

    @property
    def is_any(self) -> bool:
        """Whether every address is in it."""
        return self.mask == 0

    @property
    def cover(self) -> Network:
        """The smallest network all of it is in."""
        longest = self.address.max_prefixlen
        hosts = self.mask ^ (2**longest - 1)
        return ip_network(
            f"{self.address}/{longest - hosts.bit_length()}", strict=False
        )

    @property
    def wildcard(self) -> str:
        """The mask as a wildcard is typed: the bits that may differ."""
        ones = 2**self.address.max_prefixlen - 1
        return str(type(self.address)(self.mask ^ ones))

    @property
    def is_network(self) -> bool:
        """Whether it is all of its cover."""
        return int(self.cover.netmask) == self.mask

    def _differs(self, network: Network) -> int:
        return (int(self.address) ^ int(network.network_address)) & self.mask

    def holds(self, network: Network) -> bool:
        """Whether all of *network* is in it."""
        fixed = int(network.netmask)
        return (
            self.address.version == network.version
            and not self.mask & ~fixed
            and not self._differs(network)
        )

    def overlaps(self, network: Network) -> bool:
        """Whether some of *network* is in it."""
        return self.address.version == network.version and not (
            self._differs(network) & int(network.netmask)
        )


@dataclass(frozen=True)
class Reach:
    """The addresses something is limited to."""

    spans: tuple[Span, ...] = ()
    is_closed: bool = False
    """Whether there is certainly no address besides."""
    is_understood: bool = False
    """Whether nothing in it is left that is not understood."""


NOT_UNDERSTOOD: Final = Reach()


def _mask_bits(mask: Json | Absent, address: IPv4Address | IPv6Address) -> int | None:
    """*mask*, a prefix length or an address, as a number; None for anything else."""
    ones, longest = 2**address.max_prefixlen - 1, address.max_prefixlen
    if mask in ANY_MASKS:
        return ones
    if is_int(mask) or (isinstance(mask, str) and mask.isdecimal()):
        length = int(mask)
        return ones ^ (ones >> length) if 0 <= length <= longest else None
    try:
        found = ip_address(str(mask))
    except ValueError:
        return None
    return int(found) if found.version == address.version else None


def span_of(ip: str, mask: Json | Absent) -> Span | None:
    """The address *ip* with its mask as stored, a netmask for each mask type."""
    try:
        address = ip_address(ip)
    except ValueError:
        return None
    bits = _mask_bits(mask, address)
    return None if bits is None else Span(address, bits)


def is_certain(span: Span, kind: Json | Absent) -> bool:
    """Whether *span* is what its mask of type *kind* holds.

    The VCO's web UI stores a wildcard mask as a netmask; one that is no plain netmask
    may have been sent as typed.
    """
    return kind is ABSENT or (
        kind in MASK_TYPES and (kind != WILDCARD or span.is_network)
    )


def _merged(spans: Sequence[Span]) -> tuple[Span, ...]:
    """*spans*, those next to each other as one, so that halves hold the whole."""
    covers = [span.cover for span in spans if span.is_network]
    v4 = collapse_addresses(c for c in covers if isinstance(c, IPv4Network))
    v6 = collapse_addresses(c for c in covers if isinstance(c, IPv6Network))
    scattered = (span for span in spans if not span.is_network)
    return (*map(Span.of, v4), *map(Span.of, v6), *scattered)


def group_reach(row: Mapping[str, Json]) -> Reach:
    """The addresses of the address group in *row*."""
    rows = row.get("data")
    entries = rows if is_list(rows) else []
    spans: list[Span] = []
    has_domains, is_understood = False, bool(entries)
    for entry in entries:
        held = entry if is_dict(entry) else {}
        ip, domain, kind = held.get("ip"), held.get("domain"), held.get("rule_type")
        span = (
            span_of(ip, held.get("mask", ABSENT))
            if isinstance(ip, str) and domain is None and kind in MASK_TYPES
            else None
        )
        if span is not None and is_certain(span, kind):
            spans.append(span)
        elif ip is None and isinstance(domain, str):
            has_domains = True
        else:
            is_understood = False
    return Reach(_merged(spans), is_understood and not has_domains, is_understood)
