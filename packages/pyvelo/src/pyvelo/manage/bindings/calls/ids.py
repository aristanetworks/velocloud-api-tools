"""IDs and rows an operation's call names, resolved from the latest snapshot."""

from collections.abc import Sequence
from typing import assert_never

from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.address_group_put import (
    put_address_group_domains,
    put_address_group_prefixes,
)
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.desired import Desired
from pyvelo.manage.bindings.helpers import as_object, group_label, group_rows
from pyvelo.manage.bindings.service_group_wire import (
    with_icmp_types,
    with_ports,
    with_service_group,
)
from pyvelo.manage.identity import Wire, ids_by_name, wire_of
from pyvelo.manage.model import ResourceKey, kind_noun
from pyvelo.manage.operations.change import (
    GroupUpdate,
    UpdateAddressGroupDomains,
    UpdateAddressGroupPrefixes,
    UpdateServiceGroupIcmpTypes,
    UpdateServiceGroupPorts,
)
from pyvelo.manage.operations.create import CreateAddressGroup, CreateServiceGroup
from pyvelo.manage.ownership import ObjectGroupKind, is_object_group
from pyvelo.manage.snapshot import OBJECT_GROUP_TYPES, Snapshot


class OperationError(Exception):
    """An ID the snapshot cannot resolve, named."""


class CallRefusedError(Exception):
    """A call that the VCO refused, with the reason in pyvelo's words."""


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


def hub_id(snapshot: Snapshot, hub: ResourceKey) -> int:
    """The VCO ID of the edge *hub*, from its hub objects when the edge is not read."""
    if hub.name in snapshot.edges:
        return id_of(snapshot, hub)
    for row in snapshot.services:
        edge = snapshot.edge_names.get(str(as_object(row.get("data")).get("logicalId")))
        number = row.get("edgeId")
        if row.get("type") == "edgeHub" and edge == hub.name and type(number) is int:
            return number
    raise _missing(hub)


def wire_named(snapshot: Snapshot, key: ResourceKey) -> Wire:
    """The wire of *key*, by its name."""
    try:
        return wire_of(snapshot, key)
    except KeyError as error:
        raise _missing(key) from error


def as_group_row(wire: Wire, key: ResourceKey) -> dict[str, Json]:
    """*wire*, read for *key*, as an object group's row."""
    if not is_dict(wire):
        raise OperationError(
            f"{key.label} is not read as one {kind_noun(key.kind)} row"
        )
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


def created_data(
    row: dict[str, Json], op: CreateAddressGroup | CreateServiceGroup, ctx: Desired
) -> list[dict[str, Json]]:
    """The data rows a new object group, *row*, is written with for *op*."""
    match op:
        case CreateAddressGroup():
            with_prefixes = put_address_group_prefixes(row, op.prefixes, ctx)
            written = put_address_group_domains(with_prefixes, op.domains, ctx)
        case CreateServiceGroup():
            written = with_service_group(row, op.group)
        case _:
            assert_never(op)
    return group_entries(written, op.resource)


def _updated(row: dict[str, Json], op: GroupUpdate, ctx: Desired) -> dict[str, Json]:
    match op:
        case UpdateAddressGroupPrefixes():
            return put_address_group_prefixes(row, op.prefixes, ctx)
        case UpdateAddressGroupDomains():
            return put_address_group_domains(row, op.domains, ctx)
        case UpdateServiceGroupPorts():
            return with_ports(row, op.field, op.entries)
        case UpdateServiceGroupIcmpTypes():
            return with_icmp_types(row, op.field, op.entries)
        case _:
            assert_never(op)


def updated_data(
    row: dict[str, Json],
    op: GroupUpdate,
    ctx: Desired,
    *,
    also: Sequence[GroupUpdate],
) -> list[dict[str, Json]]:
    """The data rows object group *row* is written with for *op* and *also*.

    *also* is the run's later updates of the same group, sent in this one call; every
    other field keeps its rows as read.
    """
    written = row
    for update in (op, *also):
        written = _updated(written, update, ctx)
    return group_entries(written, op.resource)


def unchanged(
    op: GroupUpdate, snapshot: Snapshot, ctx: Desired, *, also: Sequence[GroupUpdate]
) -> bool:
    """Whether *op* and *also* would write the rows the VCO already holds."""
    row = group_row(snapshot, op.resource)
    return updated_data(row, op, ctx, also=also) == group_entries(row, op.resource)
