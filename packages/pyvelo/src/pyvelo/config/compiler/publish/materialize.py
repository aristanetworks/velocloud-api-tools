"""Lower one reviewed occurrence against a fresh stored reading."""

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
from pyvelo.config.compiler.publish import Hold, NoChange, VerifiedBindings
from pyvelo.config.compiler.publish.associations import ModuleBase, Postimage
from pyvelo.config.compiler.publish.firewall import (
    OutboundEdit,
    RuleEdit,
    edit_firewall,
)
from pyvelo.config.compiler.publish.groups import GroupBase, GroupEdit, edit_group
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.review import Review
from pyvelo.config.compiler.values import Absent, Known, Value
from pyvelo.core.identity import AddressGroupIdentity, ResolutionError
from pyvelo.core.json import Json, copy_json, is_list, same_json, whole

type Request = InsertObjectGroup | UpdateObjectGroup | UpdateConfigurationModule


@dataclass(frozen=True, slots=True, repr=False)
class Contract:
    """Release and verification requirements pinned by the symbolic review."""

    plan: Review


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


def _outbound(step: Occurrence) -> OutboundEdit:
    rules: dict[Member, RuleEdit] = {}
    removed: set[Member] = set()
    segments: set[Member] = set()
    order = None
    for effect in step.candidate.effects:
        if (
            not isinstance(effect, (Set, Remove))
            or not isinstance(slot := effect.slot, Slot)
            or not outbound(slot)
        ):
            continue
        segment = slot.path[1]
        if not isinstance(segment, Member):
            raise PutError("Missing segment")
        segments.add(segment)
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
    (segment,) = segments
    return OutboundEdit(segment, order, tuple(rules.values()), frozenset(removed))


def _matches(graph: Graph, condition: Condition, labels: dict[Member, Member]) -> bool:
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
    if labels:
        offset = int(isinstance(path[0], Variant)) if path else 0
        if (
            len(path) > offset + 4
            and isinstance(key := path[offset + 4], Member)
            and key in labels
        ):
            slot = replace(
                slot, path=(*path[: offset + 4], labels[key], *path[offset + 5 :])
            )
    fact = graph.facts.get(slot)
    if fact is None:
        return isinstance(condition.predicate, Missing) and (
            outbound(slot) or Field("associations") in path
        )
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


def settled(expected: Expected, graph: Graph, pins: tuple[Binding, ...]) -> bool:
    """Check the independent stored and effective interpretation against the phase."""
    plan = expected.contract.plan
    resolved = align(plan.intent, graph, replace(plan.baseline, bindings=pins))
    if any(i.blocking for i in resolved.issues):
        return False
    owner = expected.step.candidate.operation.entity
    current = project(bound_graph(graph, resolved), frozenset({owner}))
    labels: dict[Member, Member] = {}
    if isinstance(expected.image, Postimage):
        edit = _outbound(expected.step)
        order = Slot(owner, Layer.PROFILE, outbound_path(edit.segment), Facet.ORDER)
        for rule in edit.rules:
            if rule.name is not None:
                matches = [
                    s.path[-1]
                    for s in current.collections.get(order, ())
                    if current.facts.get(
                        replace(s, path=(*s.path, Field("name")), facet=Facet.VALUE)
                    )
                    == Known(rule.name)
                ]
                if len(matches) != 1 or not isinstance(matches[0], Member):
                    return False
                labels[rule.key] = matches[0]
    return all(_matches(current, c, labels) for c in expected.claims)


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
    image = edit_firewall(base, _outbound(step), bindings)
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
    if bindings.existing != plan.baseline.bindings or any(
        bindings.address(b.entity) is None for b in step.conditional_inputs
    ):
        return Hold("unbound")
    for output in bindings.outputs:
        producer = plan.dag.nodes.get(output.ordinal)
        if (
            producer is None
            or output.ordinal >= step.ordinal
            or Bind(output.binding.entity, "numeric_id")
            not in producer.candidate.produces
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
        result = _prepare(step, reading, bindings, contract, changes)
        if isinstance(result, Hold):
            return result
        if changes.blocked or not all(graph.covers(n) for n in graph.sources):
            return Hold("coverage")
        if isinstance(result, NoChange):
            return (
                result
                if settled(result.expected, graph, bindings.bindings)
                else Hold("stale")
            )
        candidates = ground(changes, graph, reading.capabilities).candidates
        return result if step.candidate in candidates else Hold("stale")
    except (PutError, ResolutionError, ValueError):
        return Hold("invalid")
