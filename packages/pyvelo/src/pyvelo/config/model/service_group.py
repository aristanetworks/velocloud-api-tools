"""A named group of ports and ICMP types that rules can match."""

from collections.abc import Callable
from typing import Annotated, Final, Literal, Self

from pydantic import AfterValidator, Field, model_validator

from pyvelo.config.model.common import (
    Name,
    NumberOrRange,
    NumberRange,
    Ports,
    RenamedFrom,
    UserModel,
    refuse,
    repeated_problem,
)

_MOST_ENTRIES: Final = 256
_ANY_CODE: Final = (-1, -1)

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
        code = "" if self.code is None else f", code: {_number_text(self.code)}"
        return f"{{type: {self.type}{code}}}"


def _number_bounds(value: int | NumberRange) -> tuple[int, int]:
    return (value, value) if isinstance(value, int) else (value.low, value.high)


def _number_text(value: int | NumberRange) -> str:
    return str(value) if isinstance(value, int) else value.text


def _icmp_key(entry: IcmpMatch) -> tuple[int, ...]:
    code = _ANY_CODE if entry.code is None else _number_bounds(entry.code)
    return (entry.type, *code)


def _sorted_entries[T](
    key: Callable[[T], tuple[int, ...]], text: Callable[[T], str]
) -> AfterValidator:
    def check(entries: tuple[T, ...]) -> tuple[T, ...]:
        if problem := repeated_problem(text(entry) for entry in entries):
            raise ValueError(problem)
        return tuple(sorted(entries, key=key))

    return AfterValidator(check)


type PortSet = Annotated[
    tuple[Ports, ...], _sorted_entries(_number_bounds, _number_text)
]
type IcmpSet = Annotated[
    tuple[IcmpMatch, ...], _sorted_entries(_icmp_key, lambda entry: entry.text)
]


class ServiceGroup(UserModel):
    """A named group of ports and ICMP types; 1 to 256 entries in all."""

    kind: Literal["ServiceGroup"]
    """Always ServiceGroup."""
    version: Literal[1] = 1
    """The file format version; always 1."""
    name: Name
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

    @model_validator(mode="after")
    def _entries(self) -> Self:
        count = len(self.tcp) + len(self.udp) + len(self.icmp) + len(self.icmpv6)
        if not count:
            refuse([((), "the group is empty; list tcp, udp, icmp or icmpv6 entries")])
        if count > _MOST_ENTRIES:
            message = f"the group lists {count} entries; at most {_MOST_ENTRIES}"
            refuse([((), message)])
        return self
