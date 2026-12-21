"""Lower one reviewed occurrence against a fresh stored reading."""

from dataclasses import dataclass, replace

from pyvelo.config.bindings.desired import PutError
from pyvelo.config.compiler import registry
from pyvelo.config.compiler.actions import (
    Bind,
    Occurrence,
)
from pyvelo.config.compiler.baseline import Binding
from pyvelo.config.compiler.binding import align, bound_graph
from pyvelo.config.compiler.changes import ChangeSet
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import Reading
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.keys import (
    Facet,
    Layer,
    Slot,
)
from pyvelo.config.compiler.projection import project
from pyvelo.config.compiler.publish import Hold, NoChange, Output, VerifiedBindings
from pyvelo.config.compiler.publish.contract import GroupImage, Request, Visit
from pyvelo.config.compiler.publish.groups import (
    matches_delta,
)
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.review import EvidenceSet, Progress, Review, check_inputs
from pyvelo.core.identity import AddressGroupId, ResolutionError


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
class Expected(Visit):
    """Verification requirements pinned to the review that produced this visit."""

    contract: Contract


@dataclass(frozen=True, slots=True, repr=False)
class Prepared:
    """A transient request for exactly one guarded dispatch."""

    request: Request
    expected: Expected


def settled(expected: Expected, graph: Graph, pins: tuple[Binding, ...]) -> bool:
    """Check the independent stored and effective interpretation against the phase."""
    plan = expected.contract.plan
    resolved = align(plan.intent, graph, replace(plan.baseline, bindings=pins))
    if any(i.blocking for i in resolved.issues):
        return False
    owner = expected.step.candidate.operation.entity
    current = project(bound_graph(graph, resolved), frozenset({owner}))
    return registry.FEATURES.publisher(expected.step.candidate.operation).matches(
        expected.claims, current, owner
    )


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
    publisher = registry.FEATURES.publisher(step.candidate.operation)
    rendered = publisher.editor(step, reading, bindings, changes)
    if isinstance(rendered, Hold):
        return rendered
    expected = Expected(
        step,
        bindings.bindings,
        changes.observed,
        rendered.image,
        rendered.request is None,
        contract,
    )
    if rendered.projected and not settled(
        expected, decode(rendered.projected, bindings.view), bindings.bindings
    ):
        return Hold("invalid")
    return (
        NoChange(expected)
        if rendered.request is None
        else Prepared(rendered.request, expected)
    )


def _admitted(
    expected: Expected, changes: ChangeSet, bindings: VerifiedBindings
) -> bool:
    contract = expected.contract
    graph = changes.observed
    if check_inputs(contract.plan, contract.current.refresh(graph), contract.verified):
        return False
    candidate = expected.step.candidate
    if any(isinstance(effect, Bind) for effect in candidate.effects):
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
