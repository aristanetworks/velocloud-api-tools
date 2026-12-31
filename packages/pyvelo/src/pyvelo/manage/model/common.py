"""Value types and checks shared by the user-model resources."""

import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv4Network
from typing import Annotated, ClassVar, Final, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Discriminator,
    Field,
    PlainSerializer,
    PlainValidator,
    StringConstraints,
    Tag,
    WithJsonSchema,
    model_validator,
)
from pydantic_core import PydanticCustomError

from pyvelo.manage.flatten import FieldPath, render_path
from pyvelo.manage.ownership import Kind, Set
from pyvelo.wire.families import (
    FAMILIES,
    SUPPORTED_FAMILIES,
    Port,
    PortType,
    also_stored,
    ignored,
    ports,
)

_NAME: Final = r"^[^<>\x00-\x1f\x7f-\x9f]+$"
_LONGEST_EDGE_NAME: Final = 50
_LONGEST_OBJECT_NAME: Final = 255
_SHOWN: Final = {"h": 3600, "m": 60, "s": 1}
_UNITS: Final = {"d": 86400, **_SHOWN}
_DURATION: Final = re.compile(r"([1-9][0-9]*)([smhd])")
_LAN_PORTS: Final = frozenset[PortType]({"wired", "sfp"})
_LAG_PORTS: Final = frozenset[PortType]({"lag"})
_STEERING_PORTS: Final = _LAN_PORTS | _LAG_PORTS
_DOMAIN_LABEL: Final = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_DOMAIN_LENGTH: Final = 253
_RANGE_TEXT: Final = re.compile(r"\s*([0-9]+)\s*-\s*([0-9]+)\s*")
_NUMBER_TAG: Final = "<number>"
_RANGE_TAG: Final = "<range>"
_WHOLE_TAG: Final = "<whole>"

GLOBAL_SEGMENT: Final = "Global Segment"
VLAN_IDS: Final = range(1, 4095)
VLAN_ID_PATTERN: Final = "^([1-9][0-9]{0,2}|[1-3][0-9]{3}|40[0-8][0-9]|409[0-4])$"
"""The digits of a VLAN ID, 1 to 4094, as a regular expression."""
PROBLEMS: Final = "config_problems"

type FieldProblem = tuple[FieldPath, str]
type IpProtocol = Literal["tcp", "udp", "gre", "icmp"]
type _NumberedProtocol = IpProtocol | Literal["icmpv6"]
IP_PROTOCOL_NUMBERS: Final[Mapping[_NumberedProtocol, int]] = {
    "tcp": 6,
    "udp": 17,
    "gre": 47,
    "icmp": 1,
    "icmpv6": 58,
}
"""The IP protocol number of each protocol a rule or a service group names."""
ANY_NUMBER: Final = -1
"""The number a rule or service group row stores for any protocol, port or code."""


def protocols_by_number[P: _NumberedProtocol](
    protocols: Iterable[P],
) -> Mapping[int, P]:
    """The protocol of each IP protocol number, for the *protocols* given."""
    return {IP_PROTOCOL_NUMBERS[protocol]: protocol for protocol in protocols}


class UserModel(BaseModel):
    """The base of every user-model type: strict, frozen, documented."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="forbid", frozen=True, use_attribute_docstrings=True
    )


def _family(value: str) -> str:
    if (reason := ignored(value)) is not None:
        raise ValueError(reason)
    if value not in SUPPORTED_FAMILIES:
        raise ValueError(
            f"unknown device family {value!r};"
            f" write one of {', '.join(sorted(SUPPORTED_FAMILIES))}"
        )
    return value


def _vlan_id_in(value: object) -> int | None:
    """The VLAN ID that *value* is: a whole number or its plain digits; else None."""
    if isinstance(value, str):
        return int(value) if re.fullmatch(VLAN_ID_PATTERN, value) else None
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value in VLAN_IDS else None


def _not_a_vlan_id(value: object, *, other: str | None = None) -> ValueError:
    """The refusal of *value* where a VLAN ID, or the word *other*, is written."""
    either = "" if other is None else f"{other} or "
    shown = str(value).lower() if isinstance(value, bool) else str(value)
    return ValueError(
        f"{shown} is not {either}a VLAN ID;"
        f" write {either}a number from {VLAN_IDS[0]} to {VLAN_IDS[-1]}"
    )


def _vlan_id(value: object) -> int:
    if (number := _vlan_id_in(value)) is None:
        raise _not_a_vlan_id(value)
    return number


def _untagged_vlan(value: object) -> int | Literal["drop"]:
    if value == "drop":
        return "drop"
    if (number := _vlan_id_in(value)) is None:
        raise _not_a_vlan_id(value, other="drop")
    return number


def _duration(value: object) -> timedelta:
    seconds: int | None = None
    if isinstance(value, timedelta) and value.total_seconds().is_integer():
        seconds = int(value.total_seconds())
    elif isinstance(value, int) and not isinstance(value, bool):
        seconds = value
    elif isinstance(value, str) and (match := _DURATION.fullmatch(value)):
        seconds = int(match[1]) * _UNITS[match[2]]
    if seconds is None or seconds <= 0:
        raise ValueError(
            f"not a duration: {value!r}; write whole seconds above 0 or <n>s, <n>m,"
            " <n>h or <n>d, such as 24h"
        )
    return timedelta(seconds=seconds)


def render_duration(value: timedelta) -> str:
    """*value* as a file writes it, in its largest whole unit, such as 24h."""
    seconds = int(value.total_seconds())
    unit, size = next((u, s) for u, s in _SHOWN.items() if seconds % s == 0)
    return f"{seconds // size}{unit}"


def repeated[T: (str, int)](values: Iterable[T]) -> list[T]:
    """The values *values* holds more than once, sorted, each once."""
    return sorted(value for value, count in Counter(values).items() if count > 1)


def repeated_problem[T: (str, int)](
    values: Iterable[T], *, what: str = ""
) -> str | None:
    """Why *values* is refused if it holds a value more than once, else None."""
    if not (listed := repeated(values)):
        return None
    subject = f"{what} " if what else ""
    return (
        f"{subject}listed more than once: {', '.join(map(str, listed))}; list each once"
    )


def is_domain_name(value: str) -> bool:
    """*value* is labels of letters, digits and inner hyphens joined by dots."""
    labels = value.split(".")
    return len(value) <= _DOMAIN_LENGTH and all(map(_DOMAIN_LABEL.fullmatch, labels))


class SortedEntries(AfterValidator):
    """Marks a list whose order does not count; it sorts it and refuses repeats."""


def sorted_entries[T, K: (str, int, IPv4Network, tuple[int, ...])](
    key: Callable[[T], K], text: Callable[[T], str]
) -> SortedEntries:
    """A check that sorts a tuple by *key* and refuses an entry listed twice."""

    def check(entries: tuple[T, ...]) -> tuple[T, ...]:
        if problem := repeated_problem(text(entry) for entry in entries):
            raise ValueError(problem)
        return tuple(sorted(entries, key=key))

    return SortedEntries(check)


type Name = Annotated[str, StringConstraints(pattern=_NAME)]
"""A name as the VCO shows it, outer spaces kept; assumed to have no longest length."""
type EdgeName = Annotated[Name, StringConstraints(max_length=_LONGEST_EDGE_NAME)]
type ObjectName = Annotated[Name, StringConstraints(max_length=_LONGEST_OBJECT_NAME)]
"""The name of a profile, an address group or a service group."""
RenamedFrom = Annotated[
    Name | None,
    Field(
        exclude=True,
        description=(
            "The name this resource had before; the run renames it in the VCO."
        ),
    ),
]
"""A resource's `renamed_from` field, kept out of what it dumps."""
type SegmentName = Name
type Family = Annotated[
    str,
    AfterValidator(_family),
    WithJsonSchema({"type": "string", "enum": sorted(SUPPORTED_FAMILIES)}),
]
type Asn = Annotated[int, Field(ge=1, le=4294967295)]
type VlanId = Annotated[
    int, Field(ge=VLAN_IDS[0], le=VLAN_IDS[-1]), BeforeValidator(_vlan_id)
]
"""An 802.1Q VLAN ID, as a number or its plain digits."""
type UntaggedVlan = Annotated[Literal["drop"] | VlanId, BeforeValidator(_untagged_vlan)]
"""The VLAN that a trunk's untagged frames belong to, or drop."""
type Duration = Annotated[
    timedelta,
    PlainValidator(_duration),
    PlainSerializer(render_duration, return_type=str),
    WithJsonSchema(
        {
            "anyOf": [
                {"type": "integer", "minimum": 1},
                {"type": "string", "pattern": f"^{_DURATION.pattern}$"},
            ]
        }
    ),
]
type SortedSet[T: (str, int, IPv4Network)] = Annotated[
    tuple[T, ...], sorted_entries(lambda member: member, str), Set()
]


def _range_text(low: int, high: int) -> str:
    return f"{{low: {low}, high: {high}}}"


class NumberRange(UserModel):
    """Whole numbers from low to high; a single value is written alone."""

    low: int
    """The lowest value in the range."""
    high: int
    """The highest value in the range; above low."""

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.low > self.high:
            swapped = _range_text(self.high, self.low)
            raise ValueError(f"low is above high; write {swapped}")
        if self.low == self.high:
            raise ValueError(f"a range of one value; write {self.low}")
        return self

    @property
    def text(self) -> str:
        """The range as a file writes it."""
        return _range_text(self.low, self.high)


def is_union_tag(part: str | int) -> bool:
    """Whether *part* of an error location names a union branch, not a field."""
    return isinstance(part, str) and part.startswith("<") and part.endswith(">")


def tag_by_shape[M: str, O: str](
    model: type[BaseModel], *, mapping: M, other: O
) -> Callable[[object], M | O]:
    """A union's discriminator: *mapping* for a mapping or a *model*, else *other*."""

    def tag(value: object) -> M | O:
        return mapping if isinstance(value, (Mapping, model)) else other

    return tag


def _number_tag(value: object) -> Literal["<whole>", "<number>"]:
    if isinstance(value, str):
        return _WHOLE_TAG if value.strip().isdecimal() else _NUMBER_TAG
    return _WHOLE_TAG if isinstance(value, int) else _NUMBER_TAG


type Number = Annotated[
    Annotated[int, Tag(_WHOLE_TAG)] | Annotated[float, Tag(_NUMBER_TAG)],
    Discriminator(_number_tag),
    WithJsonSchema({"type": "number"}),
]
"""A whole number or a fraction, kept as it is stated: 10 stays 10, not 10.0."""


def _not_range_text(value: object) -> object:
    if isinstance(value, str) and (match := _RANGE_TEXT.fullmatch(value)):
        written = _range_text(int(match[1]), int(match[2]))
        raise ValueError(f"a range is a mapping; write {written}")
    return value


type NumberOrRange[N: int, R: NumberRange] = Annotated[
    Annotated[N, Tag(_NUMBER_TAG)] | Annotated[R, Tag(_RANGE_TAG)],
    Discriminator(tag_by_shape(NumberRange, mapping=_RANGE_TAG, other=_NUMBER_TAG)),
    BeforeValidator(_not_range_text),
]
"""One value or a range of values."""
type PortNumber = Annotated[int, Field(strict=True, ge=0, le=65535)]


class PortRange(NumberRange):
    """A range of ports, such as {low: 8000, high: 8100}."""

    low: PortNumber
    """The lowest port, 0-65535."""
    high: PortNumber
    """The highest port, 0-65535; above low."""


type Ports = NumberOrRange[PortNumber, PortRange]
"""One port, such as 443, or a range of ports, such as {low: 8000, high: 8100}."""


def number_bounds(value: int | NumberRange) -> tuple[int, int]:
    """The lowest and highest value of *value*; a single number is both."""
    return (value, value) if isinstance(value, int) else (value.low, value.high)


def number_or_range[R](
    low: int, high: int, make_range: Callable[[int, int], R]
) -> int | R:
    """*low* when it equals *high*, else the range *make_range* builds."""
    return low if low == high else make_range(low, high)


def number_text(value: int | NumberRange) -> str:
    """*value* as a file writes it."""
    return str(value) if isinstance(value, int) else value.text


@dataclass(frozen=True)
class ResourceKey:
    """A resource's identity: its kind and name."""

    kind: Kind
    name: str

    @property
    def label(self) -> str:
        """Kind and name, as text names the resource."""
        return f"{self.kind} {self.name}"


NAME: Final[FieldPath] = ("name",)
"""The path of every resource's name in its flat."""
RENAMED_FROM: Final[FieldPath] = ("renamed_from",)
"""The path of a resource's `renamed_from` in its file."""


def lan_ports(family: str) -> dict[str, Port]:
    """The wired and SFP ports of *family* by name."""
    return {p.name: p for p in ports(family) if p.type in _LAN_PORTS}


def _ports_of(family: str, types: frozenset[PortType]) -> frozenset[str]:
    return frozenset(p.name for p in ports(family) if p.type in types)


def lag_ports(family: str) -> frozenset[str]:
    """The LAGs of *family*: ports that join other ports, stated by an edge alone."""
    return _ports_of(family, _LAG_PORTS)


LAG_NAMES: Final = frozenset[str]().union(*map(lag_ports, FAMILIES))
"""The LAGs of any family."""


def steering_ports(family: str) -> frozenset[str]:
    """The ports of *family* that a business policy rule may steer to."""
    return _ports_of(family, _STEERING_PORTS)


def ports_not_listed(family: str) -> frozenset[str]:
    """The ports the VCO stores for *family* that a file's `interfaces` leave out."""
    stored = {p.name for p in ports(family)} | set(also_stored(family))
    return frozenset(stored - lan_ports(family).keys())


PORTS_NOT_LISTED: Final = frozenset[str]().union(*map(ports_not_listed, FAMILIES))
"""The ports that `interfaces` leave out, of any family; no family lists one."""


def port_problems(
    path: FieldPath, family: str, names: Iterable[str]
) -> list[FieldProblem]:
    """What is wrong with *names* as the full list of *family*'s ports."""
    expected = lan_ports(family)
    missing = sorted(expected.keys() - set(names))
    unknown = sorted(set(names) - expected.keys())
    if not missing and not unknown:
        return []
    wrong = [f"missing {', '.join(missing)}"] if missing else []
    wrong += [f"unknown {', '.join(unknown)}"] if unknown else []
    return [
        (
            path,
            (
                f"{'; '.join(wrong)}; list exactly the {family}"
                f" wired and SFP ports: {', '.join(expected)}"
            ),
        )
    ]


def repeated_names(path: FieldPath, names: Iterable[str]) -> list[FieldProblem]:
    """A problem for each name listed more than once at *path*."""
    return [
        (path, f"name {n!r} is used more than once; give each its own")
        for n in repeated(names)
    ]


def refuse(problems: Sequence[FieldProblem]) -> None:
    """Raise one error carrying *problems*, if any."""
    if problems:
        text = "\n".join(
            f"{render_path(path)}: {message}" if path else message
            for path, message in problems
        )
        raise PydanticCustomError(
            PROBLEMS, "{text}", {"text": text, "problems": tuple(problems)}
        )


def names_of(names: Iterable[str]) -> str:
    """*names* as a comma-separated list, or (none) if there are none."""
    return ", ".join(names) or "(none)"


def _listed(names: Iterable[str]) -> str:
    """*names*, sorted, as "both A and B" or "A, B and C"."""
    *rest, last = sorted(names)
    return (
        f"both {rest[0]} and {last}"
        if len(rest) == 1
        else f"{', '.join(rest)} and {last}"
    )


def rename_message(
    new: str, old: str, *, stated_in: str | None, renamed_to: Sequence[str]
) -> str | None:
    """What is wrong with *new* being renamed from *old*, or None if nothing is."""
    if old == new:
        return "renamed_from is the resource's own name; drop renamed_from"
    if stated_in is not None:
        return f"{stated_in} still states {old}; remove it or drop renamed_from"
    if len(renamed_to) > 1:
        return f"{old} is renamed to {_listed(renamed_to)}"
    return None
