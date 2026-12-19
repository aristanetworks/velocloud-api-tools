"""IDs and rows an operation's call names, resolved from the latest snapshot."""

from typing import assert_never

from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.config.bindings.address_group_put import (
    put_address_group_domains,
    put_address_group_prefixes,
)
from pyvelo.config.bindings.desired import Desired
from pyvelo.config.bindings.service_group_wire import service_group_rows
from pyvelo.config.identity import Wire, ids_by_name, wire_of
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations.change import (
    UpdateAddressGroupDomains,
    UpdateAddressGroupPrefixes,
    UpdateServiceGroupEntries,
)
from pyvelo.config.operations.create import CreateAddressGroup, CreateServiceGroup
from pyvelo.config.ownership import is_object_group
from pyvelo.config.snapshot import OBJECT_GROUP_TYPES, Snapshot
from pyvelo.core.json import Json, is_dict


class OperationError(Exception):
    """An ID the snapshot cannot resolve, named."""


def enterprise_of(snapshot: Snapshot) -> int:
    """The enterprise ID *snapshot* was read from."""
    if snapshot.enterprise_id is None:
        raise OperationError("the snapshot was not read from a VCO")
    return snapshot.enterprise_id


def _missing(key: ResourceKey) -> OperationError:
    return OperationError(f"no {key.kind} named {key.name!r} in the VCO")


def id_of(snapshot: Snapshot, key: ResourceKey) -> int:
    """The VCO ID of *key*, by its name."""
    found = ids_by_name(key.kind, snapshot).get(key.name)
    if found is None:
        raise _missing(key)
    return found


def wire_named(snapshot: Snapshot, key: ResourceKey) -> Wire:
    """The wire of *key*, by its name."""
    try:
        return wire_of(snapshot, key)
    except KeyError as error:
        raise _missing(key) from error


def as_group_row(wire: Wire, key: ResourceKey) -> dict[str, Json]:
    """*wire*, read for *key*, as an object group's row."""
    if not is_dict(wire):
        raise OperationError(f"{key.label} is not an object group")
    return wire


def group_row(snapshot: Snapshot, key: ResourceKey) -> dict[str, Json]:
    """The address group *key*'s row."""
    return as_group_row(wire_named(snapshot, key), key)


def group_type(key: ResourceKey) -> ObjectGroupType:
    """The VCO object group type of *key*'s kind."""
    if not is_object_group(key.kind):
        raise OperationError(f"{key.label} is not an object group")
    return OBJECT_GROUP_TYPES[key.kind]


def _data_rows(data: Json) -> list[dict[str, Json]]:
    if not isinstance(data, list):
        raise OperationError("an object group's data is not a list")
    rows = [r for r in data if isinstance(r, dict)]
    if len(rows) != len(data):
        raise OperationError("an object group's data holds a row that is not an object")
    return rows


def group_entries(row: dict[str, Json]) -> list[dict[str, Json]]:
    """The data rows the object group *row* holds, as read."""
    return _data_rows(row.get("data"))


def group_data(
    row: dict[str, Json],
    op: CreateAddressGroup
    | UpdateAddressGroupPrefixes
    | UpdateAddressGroupDomains
    | CreateServiceGroup
    | UpdateServiceGroupEntries,
    ctx: Desired,
) -> list[dict[str, Json]]:
    """The data rows the object group *row* is written with for *op*."""
    match op:
        case CreateAddressGroup():
            with_prefixes = put_address_group_prefixes(row, op.prefixes, ctx)
            written = put_address_group_domains(with_prefixes, op.domains, ctx)
        case UpdateAddressGroupPrefixes():
            written = put_address_group_prefixes(row, op.prefixes, ctx)
        case UpdateAddressGroupDomains():
            written = put_address_group_domains(row, op.domains, ctx)
        case CreateServiceGroup():
            written = row
            for field, entries in op.entries:
                written = service_group_rows(written, field, entries)
        case UpdateServiceGroupEntries():
            written = service_group_rows(row, op.field, op.entries)
        case _:
            assert_never(op)
    return group_entries(written)
