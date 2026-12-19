"""A service group's stored rows: one per entry, read into its fields and written."""

from collections.abc import Callable, Mapping
from typing import Final, TypedDict, get_args

from pydantic import ConfigDict, TypeAdapter, ValidationError, with_config

from pyvelo.config.bindings.base import Binding, Read, Unrepresentable
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.helpers import group_label, group_rows, refusal, typed
from pyvelo.config.bindings.resources_get import by_row
from pyvelo.config.flatten import render_value
from pyvelo.config.model.common import number_bounds
from pyvelo.config.model.service_group import (
    PROTOCOLS,
    Entry,
    EntryField,
    IcmpMatch,
    IcmpSet,
    PortField,
    PortSet,
)
from pyvelo.core.json import Json, copy_json, is_dict

_PORT_KEYS: Final = frozenset({"port_low", "port_high"})
_ICMP_KEYS: Final = frozenset({"type", "code_low", "code_high"})
_FIELDS: Final[Mapping[int, EntryField]] = {n: f for f, n in PROTOCOLS.items()}
_PORT_FIELDS: Final[frozenset[str]] = frozenset(get_args(PortField.__value__))
_KIND: Final = "ServiceGroup"
_ADAPTERS: Final[Mapping[EntryField, TypeAdapter[PortSet] | TypeAdapter[IcmpSet]]] = {
    "tcp": TypeAdapter[PortSet](PortSet),
    "udp": TypeAdapter[PortSet](PortSet),
    "icmp": TypeAdapter[IcmpSet](IcmpSet),
    "icmpv6": TypeAdapter[IcmpSet](IcmpSet),
}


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


def _number_or_range(low: int, high: int) -> Json:
    return low if low == high else {"low": low, "high": high}


def _port_entry(at: str, value: dict[str, Json]) -> Read[Json]:
    if _ICMP_KEYS & value.keys():
        return Unrepresentable(f"{at}: a port row with ICMP keys")
    row = typed(at, value, _PortRow)
    if isinstance(row, Unrepresentable):
        return row
    return _number_or_range(row["port_low"], row["port_high"])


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
    return {"type": row["type"], "code": _number_or_range(low, high)}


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


def _field_value(
    row: Mapping[str, Json], field: EntryField, stored: list[dict[str, Json]]
) -> Read[_FieldValue]:
    label = group_label(_KIND, row)
    read = _port_entry if field in _PORT_FIELDS else _icmp_entry
    entries: list[Json] = []
    for value in stored:
        entry = read(f"{label} row {render_value(value)}", value)
        if isinstance(entry, Unrepresentable):
            return entry
        entries.append(entry)
    try:
        return _ADAPTERS[field].validate_python(tuple(entries))
    except ValidationError as error:
        return Unrepresentable(f"{label} {field}: {refusal(error)}")


def service_group_fields(row: dict[str, Json]) -> Mapping[str, Read[_FieldValue]]:
    """Each entry field of service group *row*, its rows parsed once."""
    grouped = _grouped(row)
    if isinstance(grouped, Unrepresentable):
        return dict.fromkeys(PROTOCOLS, grouped)
    return {field: _field_value(row, field, rows) for field, rows in grouped.items()}


def _binding(field: EntryField) -> Binding[dict[str, Json], _FieldValue]:
    return Binding(
        field, by_row(lambda row: service_group_fields(row)[field]), "object"
    )


SERVICE_GROUP_BINDINGS: Final = {field: _binding(field) for field in PROTOCOLS}
"""Each entry field's binding, in the order a write lists the rows."""


def _row(protocol: int, entry: Entry) -> dict[str, Json]:
    if isinstance(entry, IcmpMatch):
        low, high = (None, None) if entry.code is None else number_bounds(entry.code)
        return {
            "proto": protocol,
            "type": entry.type,
            "code_low": low,
            "code_high": high,
        }
    low, high = number_bounds(entry)
    return {"proto": protocol, "port_low": low, "port_high": high}


def service_group_rows(
    row: dict[str, Json], values: Mapping[EntryField, tuple[Entry, ...]]
) -> dict[str, Json]:
    """A copy of group *row* stating *values*; rows of other or equal fields kept.

    The rows are written TCP, UDP, ICMP, then ICMPv6.
    """
    grouped = _grouped(row)
    if isinstance(grouped, Unrepresentable):
        raise PutError(grouped.reason)
    changed = {
        field: [_row(PROTOCOLS[field], entry) for entry in value]
        for field, value in values.items()
        if _field_value(row, field, grouped[field]) != value
    }
    written = copy_json(row)
    if changed:
        by_field = {**grouped, **changed}
        written["data"] = [copy_json(r) for f in PROTOCOLS for r in by_field[f]]
    return written


def put_service_group(
    field: EntryField,
) -> Callable[[dict[str, Json], tuple[Entry, ...], Desired], dict[str, Json]]:
    """The put of service group entry field *field*."""

    def put(
        row: dict[str, Json], value: tuple[Entry, ...], ctx: Desired
    ) -> dict[str, Json]:
        del ctx
        return service_group_rows(row, {field: value})

    return put
