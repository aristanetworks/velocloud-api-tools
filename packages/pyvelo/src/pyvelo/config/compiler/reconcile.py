"""Construct a proposed graph by overlaying accepted claims on verified facts."""

from collections import defaultdict
from dataclasses import dataclass, field, replace

from pyvelo.config.compiler.authority import expand_authority
from pyvelo.config.compiler.baseline import Baseline, BoundClaim
from pyvelo.config.compiler.binding import Alignment, align, bound_graph
from pyvelo.config.compiler.changes import Assessment, ChangeSet, LedgerEdits
from pyvelo.config.compiler.claims import (
    Claim,
    Contains,
    Equals,
    ExactMembers,
    Excludes,
    Missing,
)
from pyvelo.config.compiler.compare import compare
from pyvelo.config.compiler.compose import Intent, conflicts, merge_claims
from pyvelo.config.compiler.features.firewall import (
    new_rule_valid,
    rule_collection,
    rule_names_valid,
    rule_relations,
)
from pyvelo.config.compiler.features.groups import (
    canonical_domains,
    group_valid,
    within_budget,
)
from pyvelo.config.compiler.features.lan import removed_vlans, vlan_cascades
from pyvelo.config.compiler.graph import Graph, Unresolved
from pyvelo.config.compiler.impact import impact
from pyvelo.config.compiler.issues import Issue, IssueCode, ProofId
from pyvelo.config.compiler.keys import (
    Entity,
    Facet,
    Field,
    Layer,
    Member,
    Slot,
    Subject,
)
from pyvelo.config.compiler.losses import authorize_losses
from pyvelo.config.compiler.order import OrderConflict, order
from pyvelo.config.compiler.projection import project
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.values import Absent, Fact, Known
from pyvelo.core.identity import SegmentIdentity


def _evidence(graph: Graph, alignment: Alignment, absence: Absent) -> Graph:
    facts = {s: canonical_domains(s, v) for s, v in graph.facts.items()}
    for entity in alignment.allocations:
        if entity.key.kind == "AddressGroup":
            for symbol in (Field("addresses"), Field("domains")):
                facts[Slot(entity, Layer.ENTERPRISE, (symbol,), Facet.MEMBER)] = Known(
                    frozenset()
                )
    for slot in graph.collections:
        if rule_collection(slot) and isinstance(graph.facts.get(slot), Known):
            facts[replace(slot, facet=Facet.MEMBER)] = graph.facts[slot]
    for bound in alignment.claims:
        slot = bound.slot
        if slot.owner in alignment.allocations or _new_field(graph, slot):
            facts.setdefault(slot, absence)
        if slot.path == (Field("segments"),) and slot.facet == Facet.MEMBER:
            segments = frozenset(
                entity.key
                for ext, entity in alignment.aliases.items()
                if isinstance(ext.resolver_identity, SegmentIdentity)
                and Slot(
                    slot.owner,
                    slot.layer,
                    (
                        *slot.path,
                        Member(str(ext.resolver_identity.logical_id)),
                        Field("firewall"),
                        Field("outbound"),
                    ),
                    Facet.ORDER,
                )
                in graph.collections
            )
            if segments:
                facts[slot] = Known(segments)
    return replace(graph, facts=facts)


def _new_field(graph: Graph, slot: Slot) -> bool:
    match slot.path:
        case (
            Field("segments"),
            Member(),
            Field("firewall"),
            Field("outbound"),
            Member() as key,
            *_,
        ):
            parent = replace(slot, path=slot.path[:4], facet=Facet.ORDER)
            value = graph.facts.get(parent)
            return (
                parent in graph.collections
                and isinstance(value, Known)
                and isinstance(value.value, tuple)
                and key not in value.value
            )
        case _:
            return False


def _issue(code: IssueCode, claims: tuple[Claim, ...] = ()) -> Issue:
    return Issue(
        code,
        tuple(c.address for c in claims),
        (),
        tuple(o for c in claims for o in c.origins),
    )


@dataclass(slots=True)
class _Overlay:
    before: Graph
    absence: Absent
    facts: dict[Slot, Fact] = field(init=False)
    collections: dict[Slot, tuple[Slot, ...]] = field(init=False)
    issues: list[Issue] = field(default_factory=list)
    goals: list[BoundClaim] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.facts = dict(self.before.facts)
        self.collections = dict(self.before.collections)

    def apply(self, decisions: tuple[Assessment, ...]) -> None:
        lists: dict[Slot, list[Claim]] = defaultdict(list)
        blocked: set[Slot] = set()
        for decision in decisions:
            slot, d = decision.slot, decision.decision
            if not d.wanted:
                continue
            if rule_collection(slot):
                collection = replace(slot, facet=Facet.ORDER)
                lists[collection].append(d.wanted)
                if d.blocked:
                    blocked.add(collection)
            if d.outcome in ("apply", "acquire"):
                self.goals.append(BoundClaim(slot, d.wanted))
                if not rule_collection(slot):
                    self._set(slot, d.wanted)
        for collection, constraints in lists.items():
            if collection not in blocked:
                self._order(collection, tuple(constraints))

    def _set(self, slot: Slot, claim: Claim) -> None:
        old = self.facts[slot]
        match claim.predicate:
            case Equals(value):
                self.facts[slot] = Known(value)
            case Missing():
                self.facts[slot] = self.absence
                if slot.facet == Facet.EXISTS:
                    self.issues.append(_issue("unsupported_change", (claim,)))
            case ExactMembers(items):
                self.facts[slot] = Known(frozenset(items))
            case Contains(item) | Excludes(item) if isinstance(
                old, Known
            ) and isinstance(old.value, frozenset):
                self.facts[slot] = Known(
                    old.value | {item}
                    if isinstance(claim.predicate, Contains)
                    else old.value - {item}
                )
            case _:
                self.issues.append(_issue("unsupported_change", (claim,)))

    def _order(self, slot: Slot, claims: tuple[Claim, ...]) -> None:
        old = self.before.facts.get(slot)
        if (
            slot not in self.collections
            or not isinstance(old, Known)
            or not isinstance(old.value, tuple)
        ):
            self.issues.append(_issue("incomplete_coverage", claims))
            return
        existing = tuple(m for m in old.value if isinstance(m, Member))
        ordered = order(existing, claims)
        if isinstance(ordered, OrderConflict) or len(existing) != len(old.value):
            self.issues.append(_issue("position_conflict", claims))
            return
        rows = tuple(
            replace(slot, path=(*slot.path, key), facet=Facet.MEMBER)
            for key in ordered.keys
        )
        original = set(self.collections[slot])
        renamed = any(
            g.slot.owner == slot.owner
            and g.slot.path[: len(slot.path)] == slot.path
            and g.slot.path[-1:] == (Field("name"),)
            for g in self.goals
        )
        if (renamed or set(rows) - original) and not rule_names_valid(self.facts, rows):
            self.issues.append(_issue("name_collision", claims))
        for row in set(rows) - original:
            if not new_rule_valid(self.facts, row):
                self.issues.append(_issue("invalid_constructor", claims))
            self.facts[row] = Known(value=True)
        removed = {row.path for row in original - set(rows)}
        if removed:
            for key in self.facts:
                if (
                    key.owner == slot.owner
                    and key.layer == slot.layer
                    and key.path[: len(slot.path) + 1] in removed
                ):
                    self.facts[key] = self.absence
        self.facts[slot] = self.facts[replace(slot, facet=Facet.MEMBER)] = Known(
            ordered.keys
        )
        self.collections[slot] = rows

    def finish(self) -> Graph:
        after = replace(self.before, facts=self.facts, collections=self.collections)
        removed, _ = removed_vlans(self.before, after)
        if removed:
            causes, _, mirrors = vlan_cascades(self.before, removed)
            rows = {(s.owner, s.layer, s.path) for s in removed}
            rows.update(
                (s.owner, s.layer, s.path[:-1]) for s in causes.keys() | mirrors
            )
            for slot in self.facts:
                if (slot.owner, slot.layer, slot.path) in rows or (
                    slot.owner,
                    slot.layer,
                    slot.path[:-1],
                ) in rows:
                    self.facts[slot] = self.absence
            self.goals = [g for g in self.goals if g.slot not in causes]
        changed = frozenset(
            s for s, v in self.facts.items() if v != self.before.facts.get(s)
        )
        relations = rule_relations(self.before, self.facts, changed, self.absence)
        target = replace(after, facts=self.facts, relations=relations)
        return (
            project(target, frozenset(s.owner for s in changed)) if changed else target
        )


def _validate(
    graph: Graph, changed: frozenset[Slot], consumers: frozenset[Subject]
) -> tuple[Issue, ...]:
    issues = [
        _issue("invalid_constructor")
        for owner in {s.owner for s in changed}
        if (
            isinstance(owner, Entity)
            and owner.key.kind == "AddressGroup"
            and not group_valid(graph, owner)
        )
    ]
    for relation in graph.relations:
        target = relation.target
        if isinstance(target, Unresolved) or (
            relation.role in ("rule", "association", "effective")
            and graph.facts.get(Slot(target, Layer.ENTERPRISE, (), Facet.EXISTS))
            != Known(value=True)
        ):
            issues.append(_issue("unresolved_reference"))
    for slot, value in graph.facts.items():
        if (
            slot.owner in consumers
            and slot.layer == Layer.EFFECTIVE
            and (not slot.path or Field("firewall") in slot.path)
            and not isinstance(value, (Known, Absent))
        ):
            issues.append(_issue("missing_projection"))
    return tuple(issues)


def reconcile(intent: Intent, observed: Graph, baseline: Baseline) -> ChangeSet:
    """Explain goals, protected facts, downstream impact and missing permissions."""
    expanded = expand_authority(intent, 2)
    alignment = align(expanded, observed, baseline)
    absence = Absent(ProofId(observed.revision, len(observed.evidence)))
    requests = (*alignment.claims, *baseline.obligations)
    graph = bound_graph(observed, alignment)
    scope = frozenset(c.slot.owner for c in requests)
    before = _evidence(project(graph, scope) if scope else graph, alignment, absence)
    issues = [*alignment.issues, *conflicts(merge_claims(c.claim for c in requests))]
    decisions = (
        () if any(i.blocking for i in issues) else compare(requests, before, baseline)
    )
    overlay = _Overlay(before, absence)
    overlay.apply(decisions)
    target = overlay.finish()
    changed = frozenset(g.slot for g in overlay.goals)
    effects = impact(before, target, changed)
    losses = authorize_losses(before, target, intent.claims)
    issues.extend(overlay.issues)
    if not losses.allowed:
        issues.append(_issue("unsafe_loss"))
    missing = ()
    if changed:
        needs = tuple(dict.fromkeys((*inventory_needs(before.tenant), *before.sources)))
        missing = tuple(n for n in needs if not before.covers(n))
        if not before.sources or missing:
            issues.append(_issue("incomplete_coverage"))
        issues.extend(_validate(target, changed, effects.consumers))
        if not within_budget(before, target, effects.consumers):
            issues.append(_issue("group_budget"))
    ledger_edits = LedgerEdits(
        tuple(edit for r in decisions if (edit := r.owner_edit)),
        alignment.proposals,
        alignment.allocations,
    )
    protected = frozenset(
        s
        for s, v in before.facts.items()
        if s.layer not in (Layer.EFFECTIVE, Layer.GENERATED)
        and s not in changed
        and target.facts.get(s) == v
    )
    return ChangeSet(
        target,
        decisions,
        tuple(overlay.goals),
        protected,
        losses,
        effects,
        ledger_edits,
        tuple(issues),
        missing,
        observed,
        before,
    )
