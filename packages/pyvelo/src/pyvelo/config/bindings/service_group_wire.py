"""A service group's stored rows: one per entry, read into its fields and written."""

from collections.abc import Callable, Mapping
from typing import Final, TypedDict

from pydantic import ConfigDict, TypeAdapter, ValidationError, with_config

from pyvelo.config.bindings.base import Binding, Names, Read, Unrepresentable
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.helpers import refusal, typed
from pyvelo.config.flatten import render_value
from pyvelo.config.model.common import number_bounds
from pyvelo.config.model.service_group import (
    PROTOCOLS,
    Entry,
    EntryField,
    IcmpMatch,
    IcmpSet,
    PortSet,
)
from pyvelo.core.json import Json, copy_json, is_dict, is_list

_PORT_KEYS: Final = frozenset({"port_low", "port_high"})
_ICMP_KEYS: Final = frozenset({"type", "code_low", "code_high"})
_FIELDS: Final[Mapping[int, EntryField]] = {n: f for f, n in PROTOCOLS.items()}
_PORT_FIELDS: Final[frozenset[EntryField]] = frozenset({"tcp", "udp"})
_PORTS: Final = TypeAdapter[PortSet](PortSet)
_ICMP: Final = TypeAdapter[IcmpSet](IcmpSet)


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


def _label(row: Mapping[str, Json]) -> str:
    return f"service group {row['name']!r}"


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


def _entry(label: str, value: Json) -> Read[tuple[EntryField, Json]]:
    at = f"{label} row {render_value(value)}"
    if not is_dict(value):
        return Unrepresentable(f"{at}: not an object")
    proto = value.get("proto")
    field = _FIELDS.get(proto) if type(proto) is int else None
    if field is None:
        return Unrepresentable(
            f"{at}: protocol {proto} is not TCP, UDP, ICMP or ICMPv6"
        )
    read = _port_entry if field in _PORT_FIELDS else _icmp_entry
    entry = read(at, value)
    return entry if isinstance(entry, Unrepresentable) else (field, entry)


def _stored(row: Mapping[str, Json]) -> Read[dict[EntryField, list[Json]]]:
    data = row.get("data")
    if not is_list(data):
        return Unrepresentable(f"{_label(row)}: data is {data!r}, not a list of rows")
    found: dict[EntryField, list[Json]] = {field: [] for field in PROTOCOLS}
    for value in data:
        entry = _entry(_label(row), value)
        if isinstance(entry, Unrepresentable):
            return entry
        field, stated = entry
        found[field].append(stated)
    return found


def _entries[T](
    row: dict[str, Json], field: EntryField, adapter: TypeAdapter[T]
) -> Read[T]:
    stored = _stored(row)
    if isinstance(stored, Unrepresentable):
        return stored
    try:
        return adapter.validate_python(tuple(stored[field]))
    except ValidationError as error:
        return Unrepresentable(f"{_label(row)} {field}: {refusal(error)}")


def _binding[T](
    field: EntryField, adapter: TypeAdapter[T]
) -> Binding[dict[str, Json], T]:
    def get(row: dict[str, Json], names: Names) -> Read[T]:
        del names
        return _entries(row, field, adapter)

    return Binding(field, get, "object")


SERVICE_GROUP_TCP: Final = _binding("tcp", _PORTS)
SERVICE_GROUP_UDP: Final = _binding("udp", _PORTS)
SERVICE_GROUP_ICMP: Final = _binding("icmp", _ICMP)
SERVICE_GROUP_ICMPV6: Final = _binding("icmpv6", _ICMP)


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
    row: dict[str, Json], field: EntryField, value: tuple[Entry, ...]
) -> dict[str, Json]:
    """A copy of group *row* whose *field* rows state *value*, its other rows kept.

    The rows are written TCP, UDP, ICMP, then ICMPv6.
    """
    written = copy_json(row)
    data = written.get("data")
    if not is_list(data):
        raise PutError(f"{_label(row)}: data is {data!r}, not a list of rows")
    by_field: dict[EntryField, list[Json]] = {f: [] for f in PROTOCOLS}
    for stored in data:
        proto = stored.get("proto") if is_dict(stored) else None
        kept = _FIELDS.get(proto) if type(proto) is int else None
        if kept is None:
            raise PutError(f"{_label(row)} row {render_value(stored)}: not writable")
        by_field[kept].append(stored)
    by_field[field] = [_row(PROTOCOLS[field], entry) for entry in value]
    written["data"] = [stored for rows in by_field.values() for stored in rows]
    return written


def _put[T: tuple[Entry, ...]](
    field: EntryField, adapter: TypeAdapter[T]
) -> Callable[[dict[str, Json], T, Desired], dict[str, Json]]:
    def put(row: dict[str, Json], value: T, ctx: Desired) -> dict[str, Json]:
        del ctx
        if _entries(row, field, adapter) == value:
            return copy_json(row)
        return service_group_rows(row, field, value)

    return put


put_service_group_tcp: Final = _put("tcp", _PORTS)
put_service_group_udp: Final = _put("udp", _PORTS)
put_service_group_icmp: Final = _put("icmp", _ICMP)
put_service_group_icmpv6: Final = _put("icmpv6", _ICMP)
