"""Lower one reviewed occurrence against a fresh stored reading."""

from collections import defaultdict
from dataclasses import dataclass, replace
from ipaddress import IPv4Network

from pyvelo.client.schemas.configuration import (
    ConfigurationModuleUpdate,
    UpdateConfigurationModule,
)
from pyvelo.client.schemas.enterprise import InsertObjectGroup, UpdateObjectGroup
from pyvelo.config.bindings.address_group_put import entry_key
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.compiler.actions import (
    Bind,
    Condition,
    Footprint,
    Occurrence,
    Remove,
    Set,
)
from pyvelo.config.compiler.baseline import Binding
from pyvelo.config.compiler.binding import align, bound_graph
from pyvelo.config.compiler.changes import ChangeSet
from pyvelo.config.compiler.claims import Equals, Missing
from pyvelo.config.compiler.compare import satisfies
from pyvelo.config.compiler.coverage import Unit
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import Reading
from pyvelo.config.compiler.features.firewall import (
    outbound,
    outbound_path,
    rule_collection,
)
from pyvelo.config.compiler.features.groups import canonical_domains
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.keys import (
    Entity,
    Facet,
    Field,
    Layer,
    Member,
    Slot,
    Variant,
)
from pyvelo.config.compiler.projection import project
from pyvelo.config.compiler.publish import Hold, NoChange, Output, VerifiedBindings
from pyvelo.config.compiler.publish.associations import ModuleBase, Postimage
from pyvelo.config.compiler.publish.firewall import (
    OutboundEdit,
    RuleEdit,
    edit_firewall,
)
from pyvelo.config.compiler.publish.groups import (
    GroupBase,
    GroupEdit,
    edit_group,
    matches_delta,
)
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.review import EvidenceSet, Progress, Review, check_inputs
from pyvelo.config.compiler.values import Absent, Known, Value
from pyvelo.core.identity import AddressGroupId, AddressGroupIdentity, ResolutionError
from pyvelo.core.json import Json, copy_json, is_list, same_json, whole

type Request = InsertObjectGroup | UpdateObjectGroup | UpdateConfigurationModule


@dataclass(frozen=True, slots=True, repr=False)
class Contract:
    """Release and verification requirements pinned by the symbolic review."""

    plan: Review
    verified: tuple[Progress, ...] = ()

    @property
    def current(self) -> EvidenceSet:
        """Require the latest independently verified witnesses."""
        return self.verified[-1].after if self.verified else self.plan.evidence


@dataclass(frozen=True, slots=True, repr=False)
class GroupImage:
    """The expected contents independent of a create response."""

    name: str
    data: list[Json]
    identity: AddressGroupIdentity | None


@dataclass(frozen=True, slots=True, repr=False)
class Expected:
    """Semantic obligations and transient protected fragments for one visit."""

    step: Occurrence
    contract: Contract
    pins: tuple[Binding, ...]
    before: Graph
    image: GroupImage | Postimage
    skipped: bool

    @property
    def footprint(self) -> Footprint:
        """Include downstream consumers even for conflict responses."""
        return self.step.candidate.footprint

    @property
    def claims(self) -> frozenset[Condition]:
        """Check both direct effects and independently declared remote conditions."""
        return self.step.projected_after.union(self.step.candidate.verification)


@dataclass(frozen=True, slots=True, repr=False)
class Prepared:
    """A transient request for exactly one guarded dispatch."""

    request: Request
    expected: Expected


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


def _object(
    step: Occurrence, reading: Reading, bindings: VerifiedBindings, changes: ChangeSet
) -> tuple[GroupImage, InsertObjectGroup | UpdateObjectGroup | None]:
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
    return image, None if isinstance(result, NoChange) else result


def _change(rule: RuleEdit, slot: Slot, value: Value) -> RuleEdit:
    match slot.path[5:], value:
        case (), True:
            return rule
        case (Field("name"),), str() as label:
            return replace(rule, name=label)
        case (Field("action"),), ("allow" | "drop") as action:
            return replace(rule, action=action)
        case (Field("match"), Field("family")), "ipv4":
            return replace(rule, family="ipv4")
        case (
            Field("match"),
            Field("destination"),
            Field("address_group"),
        ), Entity() as target:
            return replace(rule, destination=target)
        case _:
            raise PutError("Unsupported rule change")


def outbound_edits(step: Occurrence) -> tuple[OutboundEdit, ...]:
    """Keep matched keys and placements local to each segment of one module."""
    groups: dict[Member, list[tuple[Slot, Set | Remove]]] = defaultdict(list)
    for effect in step.candidate.effects:
        if (
            isinstance(effect, (Set, Remove))
            and isinstance(slot := effect.slot, Slot)
            and outbound(slot)
            and isinstance(segment := slot.path[1], Member)
        ):
            groups[segment].append((slot, effect))
    return tuple(_outbound(segment, entries) for segment, entries in groups.items())


def _outbound(
    segment: Member, entries: list[tuple[Slot, Set | Remove]]
) -> OutboundEdit:
    rules: dict[Member, RuleEdit] = {}
    removed: set[Member] = set()
    order = None
    for slot, effect in entries:
        if rule_collection(slot):
            if (
                slot.facet == Facet.ORDER
                and isinstance(effect, Set)
                and isinstance(effect.value.value, tuple)
            ):
                order = tuple(m for m in effect.value.value if isinstance(m, Member))
        elif isinstance(key := slot.path[4], Member):
            if isinstance(effect, Remove):
                if slot.path == (*outbound_path(segment), key):
                    removed.add(key)
            else:
                rules[key] = _change(
                    rules.get(key, RuleEdit(key)), slot, effect.value.value
                )
    return OutboundEdit(segment, order, tuple(rules.values()), frozenset(removed))


def _removed(graph: Graph, slot: Slot) -> bool:
    if Field("associations") in slot.path:
        return True
    path = slot.path
    if slot.layer == Layer.EFFECTIVE and path[:1] == (Variant(Layer.PROFILE),):
        path = path[1:]
    match path:
        case (_, Member() as segment, _, _, Member() as key, *_):
            order = Slot(slot.owner, slot.layer, outbound_path(segment), Facet.ORDER)
            return order in graph.collections and all(
                row.path[-1] != key for row in graph.collections[order]
            )
        case _:
            return False


type Matches = dict[Member, dict[Member, Member]]


def _matches(graph: Graph, condition: Condition, matched: Matches) -> bool:
    slot = condition.slot
    if not isinstance(slot, Slot):
        return False
    path = slot.path
    if path[:2] == (Field("firewall"), Field("associations")) and isinstance(
        condition.predicate, Equals
    ):
        return any(
            r.role == "association"
            and r.source.path[:2] == path[:2]
            and r.target == condition.predicate.value
            for r in graph.outgoing(slot.owner)
        )
    if rule_collection(slot):
        slot = replace(slot, facet=Facet.ORDER)
    offset = int(isinstance(path[0], Variant)) if path else 0
    labels = (
        matched.get(segment, {})
        if len(path) > offset + 1 and isinstance(segment := path[offset + 1], Member)
        else {}
    )
    if (
        labels
        and len(path) > offset + 4
        and isinstance(key := path[offset + 4], Member)
        and key in labels
    ):
        slot = replace(
            slot, path=(*path[: offset + 4], labels[key], *path[offset + 5 :])
        )
    fact = graph.facts.get(slot)
    if fact is None:
        return isinstance(condition.predicate, Missing) and _removed(graph, slot)
    if (
        slot.facet == Facet.ORDER
        and isinstance(fact, Known)
        and isinstance(fact.value, tuple)
    ):
        reverse = {v: k for k, v in labels.items()}
        fact = Known(
            tuple(reverse.get(k, k) if isinstance(k, Member) else k for k in fact.value)
        )
    fact = canonical_domains(slot, fact)
    return isinstance(fact, (Known, Absent)) and satisfies(condition.predicate, fact)


def _rule_matches(expected: Expected, current: Graph, owner: Entity) -> Matches:
    names: dict[tuple[Member, Known], list[Member]] = defaultdict(list)
    for row in current.slots(owner):
        if not outbound(row):
            continue
        match row.path, current.facts[row]:
            case (
                _,
                Member() as segment,
                _,
                _,
                Member() as key,
                Field("name"),
            ), Known() as name:
                names[segment, name].append(key)
            case _:
                continue
    matched: Matches = {}
    for claim in expected.claims:
        slot = claim.slot
        if (
            not isinstance(slot, Slot)
            or not outbound(slot)
            or not isinstance(claim.predicate, Equals)
        ):
            continue
        match slot.path:
            case (_, Member() as segment, _, _, Member() as key, Field("name")):
                keys = names[segment, Known(claim.predicate.value)]
                if len(keys) == 1:
                    matched.setdefault(segment, {})[key] = keys[0]
            case _:
                continue
    return matched


def settled(expected: Expected, graph: Graph, pins: tuple[Binding, ...]) -> bool:
    """Check the independent stored and effective interpretation against the phase."""
    plan = expected.contract.plan
    resolved = align(plan.intent, graph, replace(plan.baseline, bindings=pins))
    if any(i.blocking for i in resolved.issues):
        return False
    owner = expected.step.candidate.operation.entity
    current = project(bound_graph(graph, resolved), frozenset({owner}))
    matched = (
        _rule_matches(expected, current, owner)
        if isinstance(expected.image, Postimage)
        else {}
    )
    return all(_matches(current, c, matched) for c in expected.claims)


def _base(step: Occurrence, reading: Reading) -> ModuleBase | Hold:
    if not isinstance(step.unit, Unit) or not reading.capabilities.conditional_version:
        return Hold("unsupported")
    modules = [m for m in reading.modules if m.unit == step.unit]
    if len(modules) != 1:
        return Hold("coverage")
    module = modules[0]
    base = ModuleBase(module, reading.inventory, reading.capabilities.ordinary)
    return base if base.complete else Hold("coverage")


def _module(
    step: Occurrence,
    reading: Reading,
    bindings: VerifiedBindings,
    contract: Contract,
    graph: Graph,
) -> Prepared | NoChange[Expected] | Hold:
    base = _base(step, reading)
    if isinstance(base, Hold):
        return base
    module = base.module
    version = module.row.get("version")
    if not isinstance(version, str) or not version:
        return Hold("version")
    image = edit_firewall(base, outbound_edits(step), bindings)
    if isinstance(image, Hold):
        return image
    skipped = same_json(image.data, module.row.get("data")) and same_json(
        image.refs, module.row.get("refs")
    )
    expected = Expected(
        step,
        contract,
        bindings.bindings,
        graph,
        image,
        skipped,
    )
    projected = replace(
        module, row={**module.row, "data": image.data, "refs": image.refs}
    )
    after = replace(
        reading, modules=tuple(projected if m is module else m for m in reading.modules)
    )
    if not settled(expected, decode(after, bindings.view), bindings.bindings):
        return Hold("invalid")
    if skipped:
        return NoChange(expected)
    request = UpdateConfigurationModule(
        configuration_module_id=module.unit.module_id,
        enterprise_id=module.unit.tenant.enterprise_id,
        version=version,
        return_data=False,
        update=ConfigurationModuleUpdate(
            data=copy_json(image.data), refs=copy_json(image.refs)
        ),
    )
    return Prepared(request, expected)


def _guard(
    step: Occurrence, reading: Reading, bindings: VerifiedBindings, contract: Contract
) -> Hold | None:
    plan = contract.plan
    if (
        plan.dag.nodes.get(step.ordinal) != step
        or plan.changes.blocked
        or not step.candidate.verification
    ):
        return Hold("invalid")
    if (
        reading.capabilities != plan.evidence.contracts
        or reading.inventory.tenant != plan.baseline.tenant
    ):
        return Hold("stale")
    if (
        not reading.coverage_complete
        or bindings.view.inventory_revision != reading.inventory.revision
    ):
        return Hold("coverage")
    if bindings.existing != (
        *plan.baseline.bindings,
        *plan.changes.ledger_edits.bindings,
    ) or any(bindings.address(b.entity) is None for b in step.conditional_inputs):
        return Hold("unbound")
    completed = {item.step.ordinal for item in contract.verified}
    if (
        step.ordinal in completed
        or not completed.issuperset(step.deps)
        or bindings.outputs
        != tuple(
            Output(r.step.ordinal, r.output) for r in contract.verified if r.output
        )
    ):
        return Hold("unbound")
    return None


def _prepare(
    step: Occurrence,
    reading: Reading,
    bindings: VerifiedBindings,
    contract: Contract,
    changes: ChangeSet,
) -> Prepared | NoChange[Expected] | Hold:
    graph = changes.observed
    if step.candidate.operation.variant == "publish_firewall":
        result = _module(step, reading, bindings, contract, graph)
    elif step.candidate.operation.variant in ("allocate_group", "edit_group"):
        image, request = _object(step, reading, bindings, changes)
        expected = Expected(
            step, contract, bindings.bindings, graph, image, request is None
        )
        result = (
            Prepared(request, expected) if request is not None else NoChange(expected)
        )
    else:
        return Hold("unsupported")
    return result


def _admitted(
    expected: Expected, changes: ChangeSet, bindings: VerifiedBindings
) -> bool:
    contract = expected.contract
    graph = changes.observed
    if check_inputs(contract.plan, contract.current.refresh(graph), contract.verified):
        return False
    candidate = expected.step.candidate
    if candidate.operation.variant == "allocate_group":
        discharged = {
            Slot(o.binding.entity, Layer.ENTERPRISE, (), Facet.EXISTS)
            for o in bindings.outputs
        }
        fp = candidate.footprint
        candidate = replace(
            candidate,
            footprint=replace(fp, verify_scopes=fp.verify_scopes - discharged),
        )
    return (
        candidate in ground(changes, graph, contract.plan.evidence.contracts).candidates
    )


def _skippable(expected: Expected, graph: Graph) -> bool:
    contract = expected.contract
    old = contract.current
    if check_inputs(contract.plan, old, contract.verified):
        return False
    fresh = old.refresh(graph)
    image = expected.image
    if old != fresh:
        if not isinstance(image, GroupImage) or image.identity is None:
            return False
        key = AddressGroupId(image.identity.id)
        if not old.permits_group(fresh, key, create=False):
            return False
        (before,) = (w for w in old.groups if w.key == key)
        (after,) = (w for w in fresh.groups if w.key == key)
        if not matches_delta(
            before, after, network="network" in old.contracts.transforms
        ):
            return False
    return settled(expected, graph, expected.pins)


def materialize(
    step: Occurrence, reading: Reading, bindings: VerifiedBindings, contract: Contract
) -> Prepared | NoChange[Expected] | Hold:
    """Revalidate the selected visit and decode its proposed result before use."""
    if held := _guard(step, reading, bindings, contract):
        return held
    plan = contract.plan
    try:
        graph = decode(reading, bindings.view)
        baseline = replace(plan.baseline, bindings=bindings.bindings)
        changes = reconcile(plan.intent, graph, baseline)
        if changes.blocked or not all(graph.covers(n) for n in graph.sources):
            return Hold("coverage")
        result = _prepare(step, reading, bindings, contract, changes)
        if isinstance(result, Hold) or not reading.witnesses_match:
            return result if isinstance(result, Hold) else Hold("stale")
        if isinstance(result, NoChange):
            return result if _skippable(result.expected, graph) else Hold("stale")
        return (
            result if _admitted(result.expected, changes, bindings) else Hold("stale")
        )
    except (PutError, ResolutionError, ValueError):
        return Hold("invalid")
