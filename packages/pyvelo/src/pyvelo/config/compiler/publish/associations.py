"""Reconcile complete association families against all surviving rule uses."""

from dataclasses import dataclass, replace

from pyvelo.config.bindings.desired import PutError
from pyvelo.config.bindings.helpers import module_refs
from pyvelo.config.bindings.put_helpers import put_refs, ref_row
from pyvelo.config.bindings.rules_get import (
    ADDRESS_GROUP_REF,
    GROUP_REFS,
    SERVICE_GROUP_REF,
)
from pyvelo.config.compiler.coverage import Need, covers
from pyvelo.config.compiler.envelopes import Module, Reading
from pyvelo.config.compiler.features.firewall import PolicyReader
from pyvelo.config.compiler.graph import Observations
from pyvelo.config.compiler.keys import External, Layer
from pyvelo.config.compiler.publish import Hold, VerifiedBindings
from pyvelo.config.compiler.publish.contract import Postimage
from pyvelo.config.compiler.resolver_view import Inventory, check_tenant
from pyvelo.core.identity import (
    AddressGroupIdentity,
    ProfileId,
    ResolutionError,
    SegmentObjectId,
    ServiceGroupIdentity,
)
from pyvelo.core.json import Json, copy_json, is_dict, is_list, whole

type Rows = dict[str, Json]


@dataclass(frozen=True, slots=True)
class ModuleBase:
    """A complete stored profile module and release-certified ordinary families."""

    module: Module
    inventory: Inventory
    ordinary: frozenset[tuple[str, str]] = frozenset()

    @classmethod
    def for_write(cls, module: Module, reading: Reading) -> "ModuleBase":
        """Only an explicitly expanded, certified null may stand for an empty set."""
        row = module.row
        if (
            "refs" in row
            and row["refs"] is None
            and reading.capabilities.refs_known(row)
        ):
            module = replace(module, row={**row, "refs": {}})
        return cls(module, reading.inventory, reading.capabilities.ordinary)

    @property
    def complete(self) -> bool:
        """Require actual replacement inputs even on reads permitting omitted refs."""
        m = self.module
        row = m.row
        return (
            isinstance(m.owner, ProfileId)
            and m.unit.tenant == self.inventory.tenant
            and m.owner.value
            == m.unit.configuration_id
            == whole(row.get("configurationId"))
            and whole(row.get("id")) == m.unit.module_id
            and row.get("name") == "firewall"
            and is_dict(row.get("data"))
            and is_dict(row.get("refs"))
            and covers(
                m.coverage,
                Need(
                    self.inventory.tenant,
                    "modules",
                    m.owner,
                    fields=frozenset({"modules", "refs"}),
                    families=frozenset({"firewall"}),
                    purpose="uses",
                ),
            )
        )


def _scope(item: dict[str, Json], bindings: VerifiedBindings) -> None:
    logical = item.get("segmentLogicalId")
    if item.get("segmentObjectId") is None and logical is None:
        return
    number = whole(item.get("segmentObjectId"))
    if number is None or number < 1:
        raise PutError("Invalid segment")
    segment = bindings.view.segments.lookup_key(SegmentObjectId(number))
    if logical != str(segment.logical_id):
        raise PutError("Invalid segment identity")


def validate_refs(base: ModuleBase, bindings: VerifiedBindings) -> None:
    """Require consistent owners and segment keys on submit and readback."""
    unit = base.module.unit
    row = base.module.row
    check_tenant(unit.tenant, row)
    refs = row.get("refs")
    if not is_dict(refs):
        raise PutError("Missing associations")
    for family, value in refs.items():
        for item in value if is_list(value) else [value]:
            if (
                not is_dict(item)
                or item.get("ref") != family
                or whole(item.get("configurationId")) != unit.configuration_id
                or whole(item.get("moduleId")) != unit.module_id
                or (whole(item.get("enterpriseObjectId")) or 0) <= 0
                or "segmentObjectId" not in item
            ):
                raise PutError("Mismatched association owner")
            if (
                family not in GROUP_REFS
                and (family, str(item.get("type"))) not in base.ordinary
            ):
                raise PutError("Unverified association family")
            _scope(item, bindings)
            check_tenant(unit.tenant, item)


def _uses(
    base: ModuleBase, proposed: Postimage, bindings: VerifiedBindings
) -> dict[str, dict[int, External]]:
    module = base.module
    if not isinstance(module.owner, ProfileId):
        raise PutError("Unsupported owner")
    view = bindings.view
    profile = External(view.tenant, view.profiles.lookup_key(module.owner))
    observed = Observations(0, "")
    PolicyReader(observed, view, profile, Layer.PROFILE, module, "firewall").read()
    if observed.issues:
        raise PutError("Unverified base")
    after = Observations(0, "")
    updated = replace(module, row={**module.row, "data": proposed.data})
    PolicyReader(after, view, profile, Layer.PROFILE, updated, "firewall").read_data()
    if after.issues:
        raise PutError("Unverified rule use")
    uses: dict[str, dict[int, External]] = {family: {} for family in GROUP_REFS}
    for relation in after.relations:
        target = relation.target
        if not isinstance(target, External) or not isinstance(
            identity := target.resolver_identity,
            (AddressGroupIdentity, ServiceGroupIdentity),
        ):
            raise PutError("Unresolved rule")
        family = (
            ADDRESS_GROUP_REF
            if isinstance(identity, AddressGroupIdentity)
            else SERVICE_GROUP_REF
        )
        uses[family][identity.id] = target
    return uses


def associations(
    base: ModuleBase, proposed: Postimage, bindings: VerifiedBindings
) -> Rows | Hold:
    """Keep verified ordinary rows and one association per used group."""
    if not base.complete or base.inventory.revision != bindings.view.inventory_revision:
        return Hold("coverage")
    try:
        validate_refs(base, bindings)
        module = copy_json(base.module.row)
        for family, targets in _uses(base, proposed, bindings).items():
            existing = module_refs(module, family)
            kept = [
                r for r in existing if whole(r.get("enterpriseObjectId")) in targets
            ]
            held = {whole(r.get("enterpriseObjectId")) for r in kept}
            for number in targets:
                if number in held:
                    continue
                population = (
                    "address_groups"
                    if family == ADDRESS_GROUP_REF
                    else "service_groups"
                )
                (row,) = (
                    r
                    for r in base.inventory.rows(population)
                    if whole(r.get("id")) == number
                )
                kept.append(ref_row(row, family, None, module))
            if kept != existing:
                put_refs(module, family, kept)
    except (PutError, ResolutionError, ValueError):
        return Hold("association")
    refs = module.get("refs")
    return refs if is_dict(refs) else {}
