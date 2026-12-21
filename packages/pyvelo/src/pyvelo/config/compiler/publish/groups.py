"""One authorized address group delta."""

from dataclasses import dataclass, field, replace
from ipaddress import IPv4Network

from pydantic import MISSING

from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.schemas.enterprise import InsertObjectGroup, UpdateObjectGroup
from pyvelo.config.bindings.address_group_put import (
    edit_domains,
    edit_prefixes,
    entry_key,
    new_entry,
)
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.compiler.actions import Bind, Condition, Occurrence, Set
from pyvelo.config.compiler.baseline import Binding
from pyvelo.config.compiler.changes import ChangeSet
from pyvelo.config.compiler.claims import Equals
from pyvelo.config.compiler.coverage import ReadScope
from pyvelo.config.compiler.envelopes import (
    EntryWitness,
    GroupWitness,
    Reading,
    entry_witnesses,
    same_entries,
)
from pyvelo.config.compiler.features.groups import canonical_domains
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.keys import (
    Entity,
    External,
    Facet,
    Field,
    Layer,
    Slot,
    Tenant,
)
from pyvelo.config.compiler.publish import NoChange, Output, VerifiedBindings
from pyvelo.config.compiler.publish.contract import (
    Answer,
    Divergent,
    GroupImage,
    Publisher,
    Rendered,
    Uncertain,
    Visit,
)
from pyvelo.config.compiler.resolver_view import check_tenant
from pyvelo.config.compiler.values import Absent, Known
from pyvelo.core.identity import AddressGroupId
from pyvelo.core.json import Json, copy_json, is_dict, is_list, same_json, whole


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


def _group_edit(step: Occurrence) -> GroupEdit:
    edit = GroupEdit()
    for effect in step.candidate.effects:
        if isinstance(effect, Bind):
            continue
        if (
            not isinstance(effect, Set)
            or not isinstance(effect.slot, Slot)
            or effect.slot.owner != step.candidate.operation.entity
        ):
            raise PutError("Unsupported group effect")
        value = effect.value.value
        match effect.slot.path, value:
            case (), True:
                continue
            case (Field("name"),), str() as name:
                edit = replace(edit, name=name)
            case (Field("addresses"),), frozenset() as entries if all(
                isinstance(x, IPv4Network) for x in entries
            ):
                edit = replace(
                    edit,
                    addresses=frozenset(
                        x for x in entries if isinstance(x, IPv4Network)
                    ),
                )
            case (Field("domains"),), frozenset() as entries if all(
                isinstance(x, str) for x in entries
            ):
                edit = replace(
                    edit, domains=frozenset(x for x in entries if isinstance(x, str))
                )
            case _:
                raise PutError("Unsupported membership")
    return edit


def _render(
    step: Occurrence, reading: Reading, bindings: VerifiedBindings, changes: ChangeSet
) -> Rendered:
    owner = step.candidate.operation.entity
    edit = _group_edit(step)
    identity = None
    if step.candidate.operation.variant == "allocate_group":
        absence = changes.before.facts.get(
            Slot(owner, Layer.ENTERPRISE, (), Facet.EXISTS)
        )
        if owner not in changes.ledger_edits.allocations or not isinstance(
            absence, Absent
        ):
            raise PutError("Unproven creation scope")
        base = GroupBase(owner.tenant, absence)
    else:
        identity = bindings.address(owner)
        if identity is None:
            raise PutError("Missing group identity")
        (row,) = (
            r
            for r in reading.inventory.rows("address_groups")
            if whole(r.get("id")) == identity.id
        )
        base = GroupBase(owner.tenant, row)
    result = edit_group(edit, base)
    if isinstance(result, NoChange):
        if isinstance(base.row, Absent):
            raise PutError("Missing record")
        entries = base.row.get("data")
        name = base.row.get("name")
    else:
        entries = result.data
        name = (
            result.name
            if isinstance(result.name, str)
            else identity.name
            if identity
            else None
        )
    if not is_list(entries) or not isinstance(name, str):
        raise PutError("Missing contents")
    keys = frozenset(entry_key(e) for e in entries)
    if (
        keys != (edit.addresses or frozenset()) | (edit.domains or frozenset())
        or name != edit.name
    ):
        raise PutError("Unexpected group postimage")
    image = GroupImage(name, copy_json(entries), identity)
    return Rendered(image, None if isinstance(result, NoChange) else result)


def _readback(
    expected: Visit, answer: Answer, reading: Reading
) -> Output | Divergent | Uncertain | None:
    scope = expected.footprint
    image = expected.image
    if not isinstance(image, GroupImage):
        raise PutError("Expected a group")
    number = whole(answer.created_id) if image.identity is None else image.identity.id
    if not number or number < 1 or not reading.identities:
        return Uncertain("unverified", scope)
    identity = reading.identities.address_groups.lookup_key(AddressGroupId(number))
    (row,) = (
        r
        for r in reading.inventory.rows("address_groups")
        if whole(r.get("id")) == number
    )
    data = row.get("data")
    if (
        identity.name != image.name
        or not is_list(data)
        or (image.identity and image.identity.logical_id != identity.logical_id)
    ):
        return Divergent("postcondition", scope)
    network = "network" in reading.capabilities.transforms
    actual, wanted = entry_witnesses(data), entry_witnesses(image.data)
    if not same_entries(actual, wanted, network=network):
        return Divergent("outside_edit", scope)
    owner = expected.step.candidate.operation.entity
    if image.identity is not None:
        return None
    if any(
        isinstance(s.owner, External) and s.owner.resolver_identity == identity
        for s in expected.before.facts
    ):
        return Divergent("outside_edit", scope)
    return Output(
        expected.step.ordinal,
        Binding(owner, External(owner.tenant, identity), custody=True),
    )


def _matches(claims: frozenset[Condition], graph: Graph, owner: Entity) -> bool:
    for claim in claims:
        slot = claim.slot
        if (
            not isinstance(slot, Slot)
            or slot.owner != owner
            or not isinstance(claim.predicate, Equals)
        ):
            return False
        actual = graph.facts.get(slot)
        if actual is None or canonical_domains(slot, actual) != Known(
            claim.predicate.value
        ):
            return False
    return True


GROUP_PUBLISHER = Publisher(_render, _readback, _matches, requires_exclusive=True)
ALLOCATION_PUBLISHER = Publisher(
    _render, _readback, _matches, lambda _candidate: ReadScope()
)
