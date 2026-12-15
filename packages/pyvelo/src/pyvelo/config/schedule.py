"""A plan as ordered steps, checked offline for dangling references.

Build: a resource's build steps follow those of the resources its desired value names.
Remove: a resource's remove steps precede those of what its observed value names.
Cycle: resources whose references loop; their creates and creation steps go first.
Cascade: a write that removes `KeysOf` keys covers the referrers' removals of them;
    any other change to the map, or to the referrer's via, rewrites the referrer.
"""

import heapq
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from pyvelo.config import supported
from pyvelo.config.bindings.resources_ops import CREATION_CALLS
from pyvelo.config.compare import Action, FieldChange, FieldOutcome, ResourceComparison
from pyvelo.config.defaults import with_defaults
from pyvelo.config.flatten import FieldPath, render_path
from pyvelo.config.load import Documents
from pyvelo.config.markers import marker_sites
from pyvelo.config.model import Resource, ResourceKey
from pyvelo.config.operations import needs
from pyvelo.config.ownership import Ref
from pyvelo.config.plan import Plan, holds_refusals, resource_order
from pyvelo.config.read import observed_flat
from pyvelo.config.safety import ScheduleRefused, check_steps
from pyvelo.config.schedule_cascade import (
    Found,
    Seen,
    covered,
    named,
    rerender,
    seen_value,
)
from pyvelo.config.steps import (
    Call,
    ResourceSteps,
    Step,
    Write,
    steps_for,
)

type _Graph = Mapping[ResourceKey, set[ResourceKey]]
type _Wanted = Mapping[ResourceKey, Resource]


@dataclass(frozen=True)
class Schedule:
    """The steps in order, the changes held, and dangling references the VCO has."""

    steps: tuple[Step, ...]
    held: tuple[tuple[ResourceKey, FieldChange], ...]
    reported: tuple[str, ...]


def _refuse(problems: Iterable[str]) -> None:
    if found := tuple(problems):
        raise ScheduleRefused("refused", found)


def _components(
    nodes: Iterable[ResourceKey], edges: _Graph
) -> list[tuple[ResourceKey, ...]]:
    index: dict[ResourceKey, int] = {}
    low: dict[ResourceKey, int] = {}
    stack: list[ResourceKey] = []
    found: list[tuple[ResourceKey, ...]] = []

    def visit(node: ResourceKey) -> None:
        index[node] = low[node] = len(index)
        stack.append(node)
        for other in sorted(edges.get(node, ()), key=resource_order):
            if other not in index:
                visit(other)
                low[node] = min(low[node], low[other])
            elif other in stack:
                low[node] = min(low[node], index[other])
        if low[node] == index[node]:
            members = stack[stack.index(node) :]
            del stack[stack.index(node) :]
            found.append(tuple(sorted(members, key=resource_order)))

    for node in sorted(nodes, key=resource_order):
        if node not in index:
            visit(node)
    return found


def _ordered(
    nodes: Iterable[ResourceKey], after: _Graph
) -> list[tuple[ResourceKey, ...]]:
    """The components of *nodes*, each after those its members come *after*."""
    components = _components(nodes, after)
    of = {m: i for i, members in enumerate(components) for m in members}
    waits = [
        {of[d] for m in members for d in after.get(m, ())} - {i}
        for i, members in enumerate(components)
    ]
    ready = [
        (resource_order(c[0]), i) for i, c in enumerate(components) if not waits[i]
    ]
    heapq.heapify(ready)
    order: list[tuple[ResourceKey, ...]] = []
    while ready:
        i = heapq.heappop(ready)[1]
        order.append(components[i])
        for j, waiting in enumerate(waits):
            if i in waiting:
                waiting.discard(i)
                if not waiting:
                    heapq.heappush(ready, (resource_order(components[j][0]), j))
    return order


def _refs(value: Resource | None, among: set[ResourceKey]) -> set[ResourceKey]:
    return {
        key
        for site in (marker_sites(value) if value is not None else ())
        if isinstance(site.marker, Ref)
        and isinstance(site.value, str)
        and (key := ResourceKey(site.marker.kind, site.value)) in among
    }


def _head(key: ResourceKey, steps: ResourceSteps, *, created: bool) -> int:
    """How many leading build steps are the create and its creation steps."""
    creation = [Call(make(key)) for make in CREATION_CALLS.get(key.kind, ())]
    count = int(created)
    for step in steps.build[count:]:
        if step not in creation and not (isinstance(step, Write) and step.creation):
            break
        count += 1
    return count


def _needs(step: Step) -> frozenset[ResourceKey]:
    return needs(step.operation) if isinstance(step, Call) else frozenset()


def _build(found: Found, created: set[ResourceKey], wanted: _Wanted) -> list[Step]:
    nodes = {key for key, steps in found.items() if steps.build}
    refs = {key: _refs(wanted.get(key), nodes) for key in nodes}
    steps: list[Step] = []
    for members in _ordered(nodes, refs):
        if len(members) == 1 and members[0] not in refs[members[0]]:
            steps += found[members[0]].build
            continue
        heads = {m: _head(m, found[m], created=m in created) for m in members}
        creates = {
            m: set(members) & {n for s in found[m].build[: heads[m]] for n in _needs(s)}
            for m in members
        }
        for (first,) in _ordered(members, creates):
            steps += found[first].build[: heads[first]]
        steps += [s for m in members for s in found[m].build[heads[m] :]]
    return steps


def _remove(found: Found, observed: Seen) -> list[Step]:
    nodes = {key for key, steps in found.items() if steps.remove}
    referrers: dict[ResourceKey, set[ResourceKey]] = {key: set() for key in nodes}
    for key in nodes:
        for target in _refs(seen_value(observed, key), nodes):
            referrers[target].add(key)
    ordered = _ordered(nodes, referrers)
    return [s for members in ordered for m in members for s in found[m].remove]


def _plan_problems(plan: Plan) -> Iterable[str]:
    for c in plan.resources:
        if c.action is Action.REFUSE:
            yield f"{named(c.key)}: {c.reason}"
    for c in plan.resources:
        for f in c.changes:
            if f.outcome is FieldOutcome.CONFLICT:
                where = f"{named(c.key)} {render_path(f.path)}"
                yield f"{where}: last applied, files and VCO all differ"


def schedule(
    plan: Plan,
    desired: Documents,
    observed: Seen,
    foreign: Mapping[ResourceKey, frozenset[ResourceKey]] | None = None,
) -> Schedule:
    """*plan* as ordered steps, checked offline; raises ScheduleRefused."""
    if holds_refusals(plan):
        _refuse(_plan_problems(plan))
    defaulted = with_defaults(
        desired, {k: observed_flat(o) for k, o in observed.items()}
    )
    wanted = dict(defaulted.resources())
    comparisons = {c.key: c for c in plan.resources}

    def steps(c: ResourceComparison, paths: Iterable[FieldPath] = ()) -> ResourceSteps:
        return steps_for(c, wanted.get(c.key), observed.get(c.key), set(paths))

    found: Found = {key: steps(c) for key, c in comparisons.items()}
    _refuse(
        f"{named(r.resource)}: {r.reason}" for s in found.values() for r in s.refused
    )
    _refuse(
        f"{named(key)}: {problem.message}"
        for key, c in comparisons.items()
        if c.changes and (value := wanted.get(key)) is not None
        for problem in supported.unsupported_changes(value, seen_value(observed, key))
    )
    for key, paths in covered(found, comparisons, wanted, observed).items():
        found[key] = steps(comparisons[key], paths)
    rewritten = rerender(found, comparisons, wanted, observed)
    created = {k for k, c in comparisons.items() if c.action is Action.CREATE}
    ordered = (*_build(found, created, wanted), *_remove(found, observed))
    reported = check_steps(ordered, plan, defaulted, observed, foreign or {})
    held = [(k, c) for k in sorted(found, key=resource_order) for c in found[k].held]
    return Schedule(ordered, (*held, *rewritten), reported)
