"""A named group of ports and ICMP types that rules can match."""

from collections.abc import Mapping
from typing import Annotated, Final, Literal, Self, get_args

from pydantic import Field, model_validator

from pyvelo.manage.model.common import (
    ANY_NUMBER,
    IP_PROTOCOL_NUMBERS,
    NumberOrRange,
    NumberRange,
    ObjectName,
    Ports,
    RenamedFrom,
    UserModel,
    number_bounds,
    number_text,
    refuse,
    sorted_entries,
)

type PortField = Literal["tcp", "udp"]
type IcmpField = Literal["icmp", "icmpv6"]
type EntryField = PortField | IcmpField
PORT_FIELDS: Final[tuple[PortField, ...]] = get_args(PortField.__value__)
ICMP_FIELDS: Final[tuple[IcmpField, ...]] = get_args(IcmpField.__value__)
PROTOCOLS: Final[Mapping[EntryField, int]] = {
    field: IP_PROTOCOL_NUMBERS[field] for field in (*PORT_FIELDS, *ICMP_FIELDS)
}
"""Each entry field's IP protocol number, in the order a write lists the rows."""
_MOST_ENTRIES: Final = 256

type IcmpNumber = Annotated[int, Field(strict=True, ge=0, le=254)]


class CodeRange(NumberRange):
    """A range of ICMP codes, such as {low: 0, high: 5}."""

    low: IcmpNumber
    """The lowest code, 0-254."""
    high: IcmpNumber
    """The highest code, 0-254; above low."""


class IcmpMatch(UserModel):
    """An ICMP type, with one code or a range of codes."""

    type: IcmpNumber
    """The ICMP type, 0-254, such as 8 for echo request."""
    code: NumberOrRange[IcmpNumber, CodeRange] | None = None
    """One code or a range of codes, 0-254; absent matches any code of the type."""

    @property
    def text(self) -> str:
        """The entry as a file writes it."""
        code = "" if self.code is None else f", code: {number_text(self.code)}"
        return f"{{type: {self.type}{code}}}"


def _icmp_key(entry: IcmpMatch) -> tuple[int, ...]:
    code = (ANY_NUMBER, ANY_NUMBER) if entry.code is None else number_bounds(entry.code)
    return (entry.type, *code)


type PortSet = Annotated[tuple[Ports, ...], sorted_entries(number_bounds, number_text)]
type IcmpSet = Annotated[
    tuple[IcmpMatch, ...], sorted_entries(_icmp_key, lambda entry: entry.text)
]


class ServiceGroup(UserModel):
    """A named group of ports and ICMP types; 1 to 256 entries in all."""

    kind: Literal["ServiceGroup"]
    """Always ServiceGroup."""
    version: Literal[1] = 1
    """The file format version; always 1."""
    name: ObjectName
    """The group's name, which rules use to refer to it; unique ignoring case."""
    renamed_from: RenamedFrom = None
    tcp: PortSet = ()
    """TCP ports and ranges, such as 443 or {low: 8000, high: 8100}; absent: none."""
    udp: PortSet = ()
    """UDP ports and ranges, such as 53 or {low: 5060, high: 5061}; absent: none."""
    icmp: IcmpSet = ()
    """ICMP types, each with an optional code or code range; absent: none."""
    icmpv6: IcmpSet = ()
    """ICMPv6 types, each with an optional code or code range; absent: none."""

    def ports(self, field: PortField) -> tuple[Ports, ...]:
        """The entries of port field *field*."""
        return self.tcp if field == "tcp" else self.udp

    def icmp_types(self, field: IcmpField) -> tuple[IcmpMatch, ...]:
        """The entries of ICMP field *field*."""
        return self.icmp if field == "icmp" else self.icmpv6

    @model_validator(mode="after")
    def _entries(self) -> Self:
        count = sum(len(self.ports(f)) for f in PORT_FIELDS) + sum(
            len(self.icmp_types(f)) for f in ICMP_FIELDS
        )
        if not count:
            refuse([((), "the group is empty; list tcp, udp, icmp or icmpv6 entries")])
        if count > _MOST_ENTRIES:
            message = f"the group lists {count} entries; at most {_MOST_ENTRIES}"
            refuse([((), message)])
        return self
