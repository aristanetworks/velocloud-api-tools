"""Positioned edits to stored profile rules."""

from collections import defaultdict
from dataclasses import dataclass, replace
from typing import Literal
from uuid import UUID

from pyvelo.client.schemas.configuration import (
    ConfigurationModuleUpdate,
    UpdateConfigurationModule,
)
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.bindings.firewall_put import stamp_rule
from pyvelo.config.bindings.helpers import rows_at
from pyvelo.config.bindings.rules_get import (
    ANY_HOST,
    PROTOCOL_KEY,
    SIDE_KEYS,
    GroupKind,
)
from pyvelo.config.compiler.actions import (
    Candidate,
    Condition,
    Occurrence,
    Physical,
    Remove,
    Set,
)
from pyvelo.config.compiler.baseline import Binding, BoundClaim, ChildBinding
from pyvelo.config.compiler.changes import ChangeSet
from pyvelo.config.compiler.claims import Equals, Missing
from pyvelo.config.compiler.coverage import ReadScope, Unit
from pyvelo.config.compiler.envelopes import Reading, association_ids
from pyvelo.config.compiler.features.firewall import (
    outbound,
    outbound_path,
    rule_collection,
    rule_member,
)
from pyvelo.config.compiler.features.groups import logical_id
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.keys import (
    Entity,
    Facet,
    Field,
    Layer,
    Member,
    Slot,
    Variant,
)
from pyvelo.config.compiler.publish import Hold, VerifiedBindings
from pyvelo.config.compiler.publish.associations import (
    ModuleBase,
    associations,
    validate_refs,
)
from pyvelo.config.compiler.publish.contract import (
    Answer,
    Divergent,
    Postimage,
    Publisher,
    Rendered,
    Uncertain,
    Visit,
)
from pyvelo.config.compiler.values import Absent, Known, Value
from pyvelo.config.model.common import ANY_NUMBER
from pyvelo.config.model.profile import FirewallMatch, FirewallRule
from pyvelo.config.model.rule_match import GroupRef
from pyvelo.core.identity import (
    AddressGroupIdentity,
    ProfileId,
    ResolutionError,
    SegmentLogicalId,
)
from pyvelo.core.json import Json, copy_json, dig, is_dict, is_list, same_json, whole


@dataclass(frozen=True, slots=True, repr=False)
class RuleEdit:
    """An authored subset of an existing rule or a complete insertion."""

    key: Member
    name: str | None = None
    action: Literal["allow", "drop"] | None = None
    family: Literal["ipv4"] | None = None
    destination: Entity | None = None


@dataclass(frozen=True, slots=True)
class OutboundEdit:
    """The reviewed placement among matched keys in one segment."""

    segment: Member
    order: tuple[Member, ...] | None
    rules: tuple[RuleEdit, ...]
    removed: frozenset[Member] = frozenset()


def _rule(
    edit: RuleEdit, row: dict[str, Json] | None, bindings: VerifiedBindings
) -> dict[str, Json]:
    target = bindings.address(edit.destination) if edit.destination else None
    if edit.destination and target is None:
        raise PutError("Missing group binding")
    if row is None:
        action = "deny" if edit.action == "drop" else "allow"
        if edit.name is None or edit.action is None or edit.family != "ipv4":
            raise PutError("Incomplete rule")

        def lookup(kind: GroupKind, name: str) -> str:
            if target is None or kind.kind != "AddressGroup" or name != target.name:
                raise PutError("Unverified group")
            return str(target.logical_id)

        dest = GroupRef(address_group=target.name) if target else None
        rule = FirewallRule(
            name=edit.name, match=FirewallMatch(destination=dest), action=action
        )
        return stamp_rule(rule, lookup, ipv4=True)
    return _patch(edit, row, target)


def _patch(
    edit: RuleEdit, row: dict[str, Json], target: AddressGroupIdentity | None
) -> dict[str, Json]:
    if edit.name is not None:
        row["name"] = edit.name
    if edit.action is not None:
        verdict = row.get("action")
        if not is_dict(verdict) or verdict.get("allow_or_deny") not in (
            "allow",
            "deny",
        ):
            raise PutError("Opaque action")
        verdict["allow_or_deny"] = "deny" if edit.action == "drop" else "allow"
    if target or edit.family:
        match = row.get("match")
        if not is_dict(match) or match.get("ipVersion") != "IPv4":
            raise PutError("Unsupported match")
        if target:
            side = SIDE_KEYS["destination"]
            key = side.address_group
            if (
                not logical_id(match.get(key))
                or match.get(side.ip) != "any"
                or match.get(side.mask) not in ("any", ANY_HOST)
                or any(
                    whole(match.get(key)) != ANY_NUMBER
                    for key in (side.port_low, side.port_high, PROTOCOL_KEY)
                )
            ):
                raise PutError("Unverified destination change")
            match[key] = str(target.logical_id)
    return row


def _apply(
    data: dict[str, Json], edit: OutboundEdit, bindings: VerifiedBindings
) -> None:
    segment = bindings.view.segments.lookup_key(
        SegmentLogicalId(UUID(edit.segment.key))
    )
    (entry,) = (
        s
        for s in rows_at(data, "segments")
        if whole(dig(s, "segment", "segmentId")) == segment.segment_id
    )
    rows = entry.get("outbound")
    if not is_list(rows):
        raise PutError("Incomplete list")
    by_key: dict[Member, dict[str, Json]] = {}
    for row in rows:
        if not is_dict(row) or not isinstance(row.get("name"), str):
            raise PutError("Unreadable rule")
        key = rule_member(row)
        if key is None or key in by_key:
            raise PutError("Ambiguous rule")
        by_key[key] = row
    if not edit.removed <= by_key.keys() or any(
        e.key in edit.removed for e in edit.rules
    ):
        raise PutError("Unverified removal")
    for key in edit.removed:
        del by_key[key]
    old = tuple(by_key)
    if len({e.key for e in edit.rules}) != len(edit.rules):
        raise PutError("Conflicting edits")
    for e in edit.rules:
        by_key[e.key] = _rule(e, by_key.get(e.key), bindings)
    order = edit.order if edit.order is not None else old
    if (
        len(order) != len(by_key)
        or set(order) != by_key.keys()
        or len({str(r["name"]) for r in by_key.values()}) != len(order)
    ):
        raise PutError("Invalid placement")
    entry["outbound"] = [by_key[k] for k in order]


def edit_firewall(
    base: ModuleBase,
    edit: OutboundEdit | tuple[OutboundEdit, ...],
    bindings: VerifiedBindings,
) -> Postimage | Hold:
    """Edit a deep copy and reconcile all surviving uses exactly once."""
    data = base.module.row.get("data")
    if not base.complete or not is_dict(data):
        return Hold("coverage")
    proposed = Postimage(copy_json(data))
    try:
        edits = (edit,) if isinstance(edit, OutboundEdit) else edit
        if not edits or len({e.segment for e in edits}) != len(edits):
            return Hold("invalid")
        for segment in edits:
            _apply(proposed.data, segment, bindings)
    except (PutError, ValueError, ResolutionError):
        return Hold("invalid")
    refs = associations(base, proposed, bindings)
    return refs if isinstance(refs, Hold) else replace(proposed, refs=refs)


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
    if isinstance(condition.predicate, Missing):
        return isinstance(fact, Absent)
    return fact == Known(condition.predicate.value)


def _rule_matches(
    claims: frozenset[Condition], current: Graph, owner: Entity
) -> Matches:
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
    for claim in claims:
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


def _settled(claims: frozenset[Condition], current: Graph, owner: Entity) -> bool:
    matched = _rule_matches(claims, current, owner)
    return all(_matches(current, c, matched) for c in claims)


def _base(step: Occurrence, reading: Reading) -> ModuleBase | Hold:
    if not isinstance(step.unit, Unit) or not reading.capabilities.conditional_version:
        return Hold("unsupported")
    modules = [m for m in reading.modules if m.unit == step.unit]
    if len(modules) != 1:
        return Hold("coverage")
    module = modules[0]
    base = ModuleBase.for_write(module, reading)
    return base if base.complete else Hold("coverage")


def _render(
    step: Occurrence,
    reading: Reading,
    bindings: VerifiedBindings,
    changes: ChangeSet,
) -> Rendered | Hold:
    if changes.blocked:
        return Hold("invalid")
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
    projected = replace(
        module, row={**module.row, "data": image.data, "refs": image.refs}
    )
    after = replace(
        reading,
        modules=tuple(
            projected if m.unit == module.unit else m for m in reading.modules
        ),
    )
    if skipped:
        return Rendered(image, None, after)
    request = UpdateConfigurationModule(
        configuration_module_id=module.unit.module_id,
        enterprise_id=module.unit.tenant.enterprise_id,
        version=version,
        return_data=False,
        update=ConfigurationModuleUpdate(
            data=copy_json(image.data), refs=copy_json(image.refs)
        ),
    )
    return Rendered(image, request, after)


def _same_rules(
    wanted: dict[str, Json], actual: dict[str, Json], *, assign_ids: bool
) -> bool:
    """Only unkeyed rules can acquire new IDs on a save."""
    same = same_json(wanted, actual)
    if not assign_ids or same:
        return same
    normalized = stored_rules(actual, unkeyed_rules(wanted))
    return normalized is not None and same_json(wanted, normalized)


def unkeyed_rules(data: dict[str, Json]) -> tuple[tuple[bool, ...], ...]:
    """Remember the positions allowed to receive new rule IDs."""
    return tuple(
        tuple("ruleLogicalId" not in r for r in rows_at(seg, "outbound"))
        for seg in rows_at(data, "segments")
    )


def stored_rules(
    actual: dict[str, Json], unkeyed: tuple[tuple[bool, ...], ...]
) -> dict[str, Json] | None:
    """Compare generated IDs only where the submitted rule already had one."""
    data = copy_json(actual)
    for before, after in zip(unkeyed, rows_at(data, "segments"), strict=False):
        seen: set[UUID] = set()
        names: set[str] = set()
        for assign, saved in zip(before, rows_at(after, "outbound"), strict=False):
            name = saved.get("name")
            if not isinstance(name, str) or name in names:
                return None
            names.add(name)
            if "ruleLogicalId" in saved:
                key = logical_id(saved["ruleLogicalId"])
                if key is None:
                    if assign:
                        return None
                    continue
                if key in seen:
                    return None
                seen.add(key)
                if assign:
                    del saved["ruleLogicalId"]
    return data


def _readback(
    expected: Visit, answer: Answer, reading: Reading
) -> Divergent | Uncertain | None:
    scope = expected.footprint
    image = expected.image
    if not isinstance(image, Postimage) or answer.created_id is not None:
        return Uncertain("unverified", scope)
    observed = stored_module(reading, expected.step.unit, expected.pins)
    if observed is None:
        return Uncertain("unverified", scope)
    data, refs = observed.data, observed.refs
    churn = "ref_id" in reading.capabilities.transforms
    if association_ids(image.refs, churn=churn) != association_ids(refs, churn=churn):
        return Divergent("association_lost", scope)
    churn = "rule_id" in reading.capabilities.transforms
    if not _same_rules(image.data, data, assign_ids=churn and not expected.skipped):
        return Divergent("outside_edit", scope)
    return None


def _scope(step: Candidate) -> ReadScope | None:
    if isinstance(step.unit, Unit) and not any(
        isinstance(e, Remove) for e in step.effects
    ):
        return ReadScope(frozenset({ProfileId(step.unit.configuration_id)}))
    return None


def stored_module(
    reading: Reading, unit: Physical, pins: tuple[Binding, ...]
) -> Postimage | None:
    """Validate the complete module and its independent associations."""
    (module,) = (m for m in reading.modules if m.unit == unit)
    data = module.row.get("data")
    refs = module.row.get("refs")
    if not is_dict(refs) and reading.capabilities.refs_known(module.row):
        refs = {}
        module = replace(module, row={**module.row, "refs": refs})
    if not is_dict(data) or not is_dict(refs) or not reading.identities:
        return None
    validate_refs(
        ModuleBase(module, reading.inventory, reading.capabilities.ordinary),
        VerifiedBindings(reading.identities, pins),
    )
    return Postimage(data, refs)


def verified_children(
    claims: tuple[BoundClaim, ...], graph: Graph, owner: Entity
) -> tuple[ChildBinding, ...]:
    """Retain verified rule keys after matching a complete publication."""
    names = tuple(
        c
        for c in claims
        if c.slot.owner == owner
        and outbound(c.slot)
        and c.slot.path[-1:] == (Field("name"),)
        and isinstance(c.claim.predicate, Equals)
    )
    matches = _rule_matches(
        frozenset(
            Condition(c.slot, c.claim.predicate)
            for c in names
            if isinstance(c.claim.predicate, Equals)
        ),
        graph,
        owner,
    )
    children: list[ChildBinding] = []
    for c in names:
        match c.slot.path:
            case (_, Member() as segment, _, _, Member() as key, Field("name")):
                stored = matches.get(segment, {}).get(key)
                if stored is not None:
                    children.append(
                        ChildBinding(
                            owner,
                            c.claim.address.path[:-1],
                            (*outbound_path(segment), stored),
                        )
                    )
            case _:
                continue
    return tuple(children)


FIREWALL_PUBLISHER = Publisher(_render, _readback, _settled, _scope, verified_children)
