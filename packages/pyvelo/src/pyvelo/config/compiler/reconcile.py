"""Construct a proposed graph by overlaying accepted claims on verified facts."""

from collections import defaultdict
from dataclasses import dataclass, field, replace

from pyvelo.config.compiler import registry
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
from pyvelo.config.compiler.graph import Graph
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
from pyvelo.config.compiler.losses import authorize_losses, loss_features
from pyvelo.config.compiler.order import OrderConflict, order
from pyvelo.config.compiler.projection import project
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.registry import SCHEMA_REVISION, OrderedCollection
from pyvelo.config.compiler.values import Absent, Fact, Known


def _evidence(graph: Graph, alignment: Alignment, absence: Absent) -> Graph:
    facts = dict(graph.facts)
    allocated = frozenset(alignment.allocations)
    claimed = tuple(bound.slot for bound in alignment.claims)
    for feature in registry.FEATURES:
        if feature.initialize:
            feature.initialize(
                facts,
                tuple(e for e in alignment.allocations if e.key.kind == feature.kind),
            )
        if feature.normalize:
            feature.normalize(graph, facts, claimed, alignment.aliases, absence)
    for slot in claimed:
        if slot.owner in allocated:
            facts.setdefault(slot, absence)
    return replace(graph, facts=facts)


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
            ordered = registry.FEATURES.ordered(slot)
            if ordered:
                collection = replace(slot, facet=Facet.ORDER)
                lists[collection].append(d.wanted)
                if d.blocked:
                    blocked.add(collection)
            if d.outcome in ("apply", "acquire"):
                self.goals.append(BoundClaim(slot, d.wanted))
                if not ordered:
                    self._set(slot, d.wanted)
        for collection, constraints in lists.items():
            if collection not in blocked and (
                contract := registry.FEATURES.ordered(collection)
            ):
                self._order(collection, tuple(constraints), contract)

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

    def _order(
        self, slot: Slot, claims: tuple[Claim, ...], contract: OrderedCollection
    ) -> None:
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
        if (renamed or set(rows) - original) and not contract.valid_names(
            self.facts, rows
        ):
            self.issues.append(_issue("name_collision", claims))
        for row in set(rows) - original:
            if not contract.valid_new(self.facts, row):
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
        for feature in loss_features():
            cascade = feature.analyze(self.before, after)
            if not cascade.removed:
                continue
            causes, mirrors, removed = cascade.causes, cascade.mirrors, cascade.removed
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
        target = after
        for declaration in registry.FEATURES:
            if declaration.relations:
                relations = declaration.relations(
                    target, self.facts, changed, self.absence
                )
                target = replace(target, relations=relations)
        target = replace(target, facts=self.facts)
        return (
            project(target, frozenset(s.owner for s in changed)) if changed else target
        )


def _validate(
    before: Graph, graph: Graph, changed: frozenset[Slot], consumers: frozenset[Subject]
) -> tuple[Issue, ...]:
    issues = [
        _issue("invalid_constructor")
        for owner in {s.owner for s in changed}
        if isinstance(owner, Entity)
        and (feature := registry.FEATURES.by_kind.get(owner.key.kind))
        and feature.constructor
        and not feature.constructor(graph, owner)
    ]
    for declaration in registry.FEATURES:
        if declaration.validate:
            issues.extend(declaration.validate(graph, consumers))
        if declaration.capacity:
            issues.extend(declaration.capacity(before, graph, consumers))
    return tuple(issues)


def reconcile(intent: Intent, observed: Graph, baseline: Baseline) -> ChangeSet:
    """Explain goals, protected facts, downstream impact and missing permissions."""
    expanded = expand_authority(intent, SCHEMA_REVISION)
    alignment = align(expanded, observed, baseline)
    absence = Absent(ProofId(observed.revision, len(observed.evidence)))
    # A restoration can also be a current contribution. Only the manifest
    # confers ownership, even when both require exactly the same value.
    declared = {(c.slot, c.claim.predicate) for c in alignment.claims}
    cleanup = {
        (c.slot, c.claim.predicate): c
        for c in baseline.obligations
        if (c.slot, c.claim.predicate) not in declared
    }
    requests = (*alignment.claims, *cleanup.values())
    graph = bound_graph(observed, alignment)
    scope = frozenset(c.slot.owner for c in requests)
    before = _evidence(project(graph, scope) if scope else graph, alignment, absence)
    issues = [*alignment.issues, *conflicts(merge_claims(c.claim for c in requests))]
    decisions = (
        () if any(i.blocking for i in issues) else compare(requests, before, baseline)
    )
    if cleanup:
        decisions = tuple(
            replace(item, restoration_only=True)
            if item.decision.wanted
            and (item.slot, item.decision.wanted.predicate) in cleanup
            else item
            for item in decisions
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
        allocations = frozenset(alignment.allocations)
        scope_needed = (
            before.scope if all(s.owner in allocations for s in changed) else None
        )
        needs = tuple(
            dict.fromkeys(
                (*inventory_needs(before.tenant, scope_needed), *before.sources)
            )
        )
        missing = tuple(n for n in needs if not before.covers(n))
        if not before.sources or missing:
            issues.append(_issue("incomplete_coverage"))
        issues.extend(_validate(before, target, changed, effects.consumers))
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
