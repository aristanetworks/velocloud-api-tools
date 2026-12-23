"""A service group's stored rows: one per entry, read into its fields and written."""

from collections.abc import Callable, Mapping
from typing import Final, TypedDict

from pydantic import ConfigDict, TypeAdapter, ValidationError, with_config

from pyvelo.config.bindings.base import Binding, Read, Unrepresentable
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.helpers import group_label, group_rows, refusal, typed
from pyvelo.config.bindings.resources_get import by_row
from pyvelo.config.flatten import render_value
from pyvelo.config.model.common import (
    Ports,
    number_bounds,
    number_or_range,
    protocols_by_number,
)
from pyvelo.config.model.service_group import (
    ICMP_FIELDS,
    PORT_FIELDS,
    PROTOCOLS,
    EntryField,
    IcmpField,
    IcmpMatch,
    IcmpSet,
    PortField,
    PortSet,
    ServiceGroup,
)
from pyvelo.core.json import Json, copy_json, is_dict

_PORT_KEYS: Final = frozenset({"port_low", "port_high"})
_ICMP_KEYS: Final = frozenset({"type", "code_low", "code_high"})
_FIELDS: Final = protocols_by_number(PROTOCOLS)
_KIND: Final = "ServiceGroup"
_PORT_SET: Final = TypeAdapter[PortSet](PortSet)
_ICMP_SET: Final = TypeAdapter[IcmpSet](IcmpSet)


@with_config(ConfigDict(extra="forbid"))
class _PortRow(TypedDict):
    proto: int
    port_low: int
    port_high: int


@with_config(ConfigDict(extra="forbid"))
class _IcmpRow(TypedDict):
    proto: int
    type: int | None
    code_low: int | None
    code_high: int | None


def _range_row(low: int, high: int) -> Json:
    return {"low": low, "high": high}


def _port_entry(at: str, value: dict[str, Json]) -> Read[Json]:
    if _ICMP_KEYS & value.keys():
        return Unrepresentable(f"{at}: a port row with ICMP keys")
    row = typed(at, value, _PortRow)
    if isinstance(row, Unrepresentable):
        return row
    return number_or_range(row["port_low"], row["port_high"], _range_row)


def _icmp_entry(at: str, value: dict[str, Json]) -> Read[Json]:
    if _PORT_KEYS & value.keys():
        return Unrepresentable(f"{at}: an ICMP row with port keys")
    row = typed(at, value, _IcmpRow)
    if isinstance(row, Unrepresentable):
        return row
    low, high = row["code_low"], row["code_high"]
    if low is None and high is None:
        return {"type": row["type"]}
    if low is None or high is None:
        return Unrepresentable(f"{at}: one end of the code range is blank")
    return {"type": row["type"], "code": number_or_range(low, high, _range_row)}


type _Grouped = dict[EntryField, list[dict[str, Json]]]
type _FieldValue = PortSet | IcmpSet


def _grouped(row: Mapping[str, Json]) -> Read[_Grouped]:
    data = group_rows(_KIND, row)
    if isinstance(data, Unrepresentable):
        return data
    found: _Grouped = {field: [] for field in PROTOCOLS}
    for value in data:
        at = f"{group_label(_KIND, row)} row {render_value(value)}"
        if not is_dict(value):
            return Unrepresentable(f"{at}: not an object")
        proto = value.get("proto")
        field = _FIELDS.get(proto) if type(proto) is int else None
        if field is None:
            return Unrepresentable(
                f"{at}: protocol {proto} is not TCP, UDP, ICMP or ICMPv6"
            )
        found[field].append(value)
    return found


def _parsed[V](
    row: Mapping[str, Json],
    field: EntryField,
    stored: list[dict[str, Json]],
    read: Callable[[str, dict[str, Json]], Read[Json]],
    adapter: TypeAdapter[V],
) -> Read[V]:
    label = group_label(_KIND, row)
    entries: list[Json] = []
    for value in stored:
        entry = read(f"{label} row {render_value(value)}", value)
        if isinstance(entry, Unrepresentable):
            return entry
        entries.append(entry)
    try:
        return adapter.validate_python(tuple(entries))
    except ValidationError as error:
        return Unrepresentable(f"{label} {field}: {refusal(error)}")


def _ports(
    row: Mapping[str, Json], field: PortField, stored: list[dict[str, Json]]
) -> Read[tuple[Ports, ...]]:
    return _parsed(row, field, stored, _port_entry, _PORT_SET)


def _icmp_types(
    row: Mapping[str, Json], field: IcmpField, stored: list[dict[str, Json]]
) -> Read[tuple[IcmpMatch, ...]]:
    return _parsed(row, field, stored, _icmp_entry, _ICMP_SET)


def service_group_fields(row: dict[str, Json]) -> Mapping[str, Read[_FieldValue]]:
    """Each entry field of service group *row*, its rows parsed once."""
    grouped = _grouped(row)
    if isinstance(grouped, Unrepresentable):
        return dict.fromkeys(PROTOCOLS, grouped)
    ports = {field: _ports(row, field, grouped[field]) for field in PORT_FIELDS}
    icmp = {field: _icmp_types(row, field, grouped[field]) for field in ICMP_FIELDS}
    return {**ports, **icmp}


def _binding(field: EntryField) -> Binding[dict[str, Json], _FieldValue]:
    return Binding(
        field, by_row(lambda row: service_group_fields(row)[field]), "object"
    )


SERVICE_GROUP_BINDINGS: Final = {field: _binding(field) for field in PROTOCOLS}
"""Each entry field's binding, in the order a write lists the rows."""


def _port_rows(field: PortField, entries: tuple[Ports, ...]) -> list[dict[str, Json]]:
    return [
        {"proto": PROTOCOLS[field], "port_low": low, "port_high": high}
        for low, high in map(number_bounds, entries)
    ]


def _icmp_row(protocol: int, entry: IcmpMatch) -> dict[str, Json]:
    low, high = (None, None) if entry.code is None else number_bounds(entry.code)
    return {"proto": protocol, "type": entry.type, "code_low": low, "code_high": high}


def _icmp_rows(
    field: IcmpField, entries: tuple[IcmpMatch, ...]
) -> list[dict[str, Json]]:
    return [_icmp_row(PROTOCOLS[field], entry) for entry in entries]


def _with_field[F: EntryField, V](
    row: dict[str, Json],
    field: F,
    value: V,
    read: Callable[[Mapping[str, Json], F, list[dict[str, Json]]], Read[V]],
    rows: Callable[[F, V], list[dict[str, Json]]],
) -> dict[str, Json]:
    grouped = _grouped(row)
    if isinstance(grouped, Unrepresentable):
        raise PutError(grouped.reason)
    written = copy_json(row)
    if read(row, field, grouped[field]) != value:
        by_field = {**grouped, field: rows(field, value)}
        written["data"] = [copy_json(r) for f in PROTOCOLS for r in by_field[f]]
    return written


def with_ports(
    row: dict[str, Json], field: PortField, entries: tuple[Ports, ...]
) -> dict[str, Json]:
    """A copy of group *row* holding *entries* as its *field* rows; other rows kept.

    The rows are written TCP, UDP, ICMP, then ICMPv6.
    """
    return _with_field(row, field, entries, _ports, _port_rows)


def with_icmp_types(
    row: dict[str, Json], field: IcmpField, entries: tuple[IcmpMatch, ...]
) -> dict[str, Json]:
    """A copy of group *row* holding *entries* as its *field* rows; other rows kept.

    The rows are written TCP, UDP, ICMP, then ICMPv6.
    """
    return _with_field(row, field, entries, _icmp_types, _icmp_rows)


def with_service_group(row: dict[str, Json], group: ServiceGroup) -> dict[str, Json]:
    """A copy of group *row* holding every entry field of *group*."""
    for field in PORT_FIELDS:
        row = with_ports(row, field, group.ports(field))
    for field in ICMP_FIELDS:
        row = with_icmp_types(row, field, group.icmp_types(field))
    return row


def field_put[F: EntryField, V](
    write: Callable[[dict[str, Json], F, V], dict[str, Json]], field: F
) -> Callable[[dict[str, Json], V, Desired], dict[str, Json]]:
    """The put of service group entry field *field*, written by *write*."""

    def put(row: dict[str, Json], value: V, ctx: Desired) -> dict[str, Json]:
        del ctx
        return write(row, field, value)

    return put
