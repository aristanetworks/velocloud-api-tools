"""One authorized address group delta."""

from dataclasses import dataclass, field
from ipaddress import IPv4Network

from pydantic import MISSING

from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.schemas.enterprise import InsertObjectGroup, UpdateObjectGroup
from pyvelo.config.bindings.address_group_put import (
    edit_domains,
    edit_prefixes,
    new_entry,
)
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.compiler.envelopes import EntryWitness, GroupWitness, same_entries
from pyvelo.config.compiler.keys import Tenant
from pyvelo.config.compiler.publish import NoChange
from pyvelo.config.compiler.resolver_view import check_tenant
from pyvelo.config.compiler.values import Absent
from pyvelo.core.json import Json, is_dict, is_list, same_json, whole


@dataclass(frozen=True, slots=True)
class GroupBase:
    """The observed record or proof of absence in the creation scope."""

    tenant: Tenant
    row: dict[str, Json] | Absent = field(repr=False)


@dataclass(frozen=True, slots=True, repr=False)
class GroupEdit:
    """Only the memberships and label selected for this occurrence."""

    name: str | None = None
    addresses: frozenset[IPv4Network] | None = None
    domains: frozenset[str] | None = None


def edit_group(
    edit: GroupEdit, base: GroupBase
) -> InsertObjectGroup | UpdateObjectGroup | NoChange[GroupBase]:
    """Preserve unclaimed fields and refuse an empty or unreadable result."""
    row: dict[str, Json] = {"data": []} if isinstance(base.row, Absent) else base.row
    check_tenant(base.tenant, row)
    name = edit.name if edit.name is not None else row.get("name")
    if not isinstance(name, str) or not name.strip():
        raise PutError("Missing group label")
    written = row
    if edit.addresses is not None:
        written = edit_prefixes(written, tuple(edit.addresses), retain=True)
    if edit.domains is not None:
        written = edit_domains(written, tuple(edit.domains), retain=True)
    entries = written.get("data")
    if not is_list(entries) or not entries:
        raise PutError("Missing group entries")
    data = [entry for entry in entries if is_dict(entry)]
    if len(data) != len(entries):
        raise PutError("Unreadable group entries")
    tenant = base.tenant.enterprise_id
    if isinstance(base.row, Absent):
        return InsertObjectGroup(
            enterprise_id=tenant,
            name=name,
            data=data,
            type_=ObjectGroupType.ADDRESS_GROUP,
        )
    number = whole(row.get("id"))
    if (
        number is None
        or number < 1
        or row.get("type") != ObjectGroupType.ADDRESS_GROUP
        or not isinstance(row.get("name"), str)
    ):
        raise PutError("Invalid address group")
    if name == row["name"] and same_json(entries, row.get("data")):
        return NoChange(base)
    return UpdateObjectGroup(
        id_=number,
        enterprise_id=tenant,
        name=name if name != row["name"] else MISSING,
        data=data,
    )


def matches_delta(before: GroupWitness, after: GroupWitness, *, network: bool) -> bool:
    """Prove preservation when a membership update already converged elsewhere."""
    old, new = before.entries, after.entries
    if old is None or new is None:
        return False
    base = {entry.key for entry in old}
    wanted = {entry.key for entry in new}
    if any(entry.opaque and entry.key not in wanted for entry in old):
        return False
    predicted = old
    if base != wanted:
        kept = [entry for entry in old if entry.key in wanted]
        added = wanted - base
        additions = [
            EntryWitness.capture(new_entry(key))
            for key in (
                *sorted(k for k in added if isinstance(k, IPv4Network)),
                *sorted(k for k in added if isinstance(k, str)),
            )
        ]
        ordered = [*kept, *additions]
        predicted = tuple(
            sorted(ordered, key=lambda member: isinstance(member.key, str))
        )
    return same_entries(predicted, new, network=network)
