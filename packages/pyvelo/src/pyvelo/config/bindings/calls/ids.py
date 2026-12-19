"""IDs and rows an operation's call names, resolved from the latest snapshot."""

from ipaddress import IPv4Network
from typing import assert_never

from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.config.bindings.address_group_put import (
    put_address_group_domains,
    put_address_group_prefixes,
)
from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.desired import Desired
from pyvelo.config.bindings.helpers import group_label, group_rows
from pyvelo.config.bindings.service_group_wire import service_group_rows
from pyvelo.config.identity import Wire, ids_by_name, wire_of
from pyvelo.config.model import (
    KIND_NOUNS,
    AddressGroup,
    Resource,
    ResourceKey,
    ServiceGroup,
)
from pyvelo.config.operations import Operation
from pyvelo.config.operations.change import (
    UpdateAddressGroupDomains,
    UpdateAddressGroupPrefixes,
    UpdateServiceGroupEntries,
    UpdateServiceGroupIcmpTypes,
    UpdateServiceGroupPorts,
)
from pyvelo.config.operations.create import CreateAddressGroup, CreateServiceGroup
from pyvelo.config.ownership import ObjectGroupKind, is_object_group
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


def _noun(key: ResourceKey) -> str:
    return KIND_NOUNS[key.kind][0]


def as_group_row(wire: Wire, key: ResourceKey) -> dict[str, Json]:
    """*wire*, read for *key*, as an object group's row."""
    if not is_dict(wire):
        raise OperationError(f"{key.label} is not read as one {_noun(key)} row")
    return wire


def group_row(snapshot: Snapshot, key: ResourceKey) -> dict[str, Json]:
    """The object group *key*'s row."""
    return as_group_row(wire_named(snapshot, key), key)


def _group_kind(key: ResourceKey) -> ObjectGroupKind:
    if not is_object_group(key.kind):
        raise OperationError(f"{key.label} is not an object group")
    return key.kind


def group_type(key: ResourceKey) -> ObjectGroupType:
    """The VCO object group type of *key*'s kind."""
    return OBJECT_GROUP_TYPES[_group_kind(key)]


def group_entries(row: dict[str, Json], key: ResourceKey) -> list[dict[str, Json]]:
    """The data rows the object group *key*'s *row* holds, as read."""
    kind = _group_kind(key)
    data = group_rows(kind, row)
    if isinstance(data, Unrepresentable):
        raise OperationError(data.reason)
    rows = [r for r in data if is_dict(r)]
    if len(rows) != len(data):
        label = group_label(kind, row)
        raise OperationError(f"{label}: data holds a row that is not an object")
    return rows


def _in_files[G: (AddressGroup, ServiceGroup)](
    kind: type[G], desired: Resource | None, key: ResourceKey
) -> G:
    if not isinstance(desired, kind):
        raise OperationError(f"the files state no {_noun(key)} {key.name!r}")
    return desired


def _address_group(
    row: dict[str, Json],
    prefixes: tuple[IPv4Network, ...],
    domains: tuple[str, ...],
    ctx: Desired,
) -> dict[str, Json]:
    with_prefixes = put_address_group_prefixes(row, prefixes, ctx)
    return put_address_group_domains(with_prefixes, domains, ctx)


def group_data(
    row: dict[str, Json],
    op: CreateAddressGroup
    | UpdateAddressGroupPrefixes
    | UpdateAddressGroupDomains
    | CreateServiceGroup
    | UpdateServiceGroupEntries,
    ctx: Desired,
    desired: Resource | None,
) -> list[dict[str, Json]]:
    """The data rows the object group *row* is written with for *op*.

    An update also writes the group's other fields as *desired*, the files' group,
    states them, so the first update a run sends leaves the later ones nothing to send.
    """
    match op:
        case CreateAddressGroup():
            written = _address_group(row, op.prefixes, op.domains, ctx)
        case UpdateAddressGroupPrefixes():
            group = _in_files(AddressGroup, desired, op.resource)
            written = _address_group(row, op.prefixes, group.domains, ctx)
        case UpdateAddressGroupDomains():
            group = _in_files(AddressGroup, desired, op.resource)
            written = _address_group(row, group.prefixes, op.domains, ctx)
        case CreateServiceGroup():
            written = service_group_rows(row, dict(op.entries))
        case UpdateServiceGroupPorts() | UpdateServiceGroupIcmpTypes():
            group = _in_files(ServiceGroup, desired, op.resource)
            values = dict((*group.entries(), (op.field, op.entries)))
            written = service_group_rows(row, values)
        case _:
            assert_never(op)
    return group_entries(written, op.resource)


def unchanged(
    op: Operation, snapshot: Snapshot, ctx: Desired, desired: Resource | None
) -> bool:
    """Whether *op* would write an object group's rows as the VCO already holds them."""
    match op:
        case (
            UpdateAddressGroupPrefixes()
            | UpdateAddressGroupDomains()
            | UpdateServiceGroupPorts()
            | UpdateServiceGroupIcmpTypes()
        ):
            row = group_row(snapshot, op.resource)
            return group_data(row, op, ctx, desired) == group_entries(row, op.resource)
        case _:
            return False
