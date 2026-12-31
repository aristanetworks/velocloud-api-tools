"""A plan as ordered steps, checked offline for dangling references.

Build: after what the desired value names; remove: before what the observed names.
Cycle: references that loop; their creates go first. Cascade: see schedule_cascade.
"""

import heapq
from collections.abc import Collection, Iterable, Iterator, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, replace

from pyvelo.manage import supported
from pyvelo.manage.compare import Action, FieldOutcome, ResourceComparison
from pyvelo.manage.compliance import (
    Compliance,
    completing_steps,
    stateless_decisions,
)
from pyvelo.manage.defaults import with_defaults
from pyvelo.manage.flatten import FieldPath, entry_of, render_path
from pyvelo.manage.life import Life
from pyvelo.manage.load import Documents
from pyvelo.manage.markers import map_keys, references
from pyvelo.manage.model import Edge, Resource, ResourceKey, Wanted
from pyvelo.manage.model.edge_overrides import VLAN_MAPS
from pyvelo.manage.model.vlan import vlan_label
from pyvelo.manage.operations import needs
from pyvelo.manage.operations.roles import is_hub_role
from pyvelo.manage.plan import (
    Plan,
    holds_refusals,
    plan_offline,
    refuses_whole,
    resource_order,
)
from pyvelo.manage.read import Seen, held_in, observed_flats
from pyvelo.manage.referrers import Foreign
from pyvelo.manage.safety import ScheduleRefused, check_steps, schedule_inputs
from pyvelo.manage.schedule_cascade import (
    Found,
    add_rewrites,
    covered,
    kept_with_others,
    seen_value,
)
from pyvelo.manage.snapshot import NOTHING_READ
from pyvelo.manage.steps import (
    Call,
    Hold,
    ResourceSteps,
    Step,
    creation_steps,
    steps_for,
)
from pyvelo.manage.write_order import in_valid_order
from pyvelo.wire.fills import newest_fill

type _Graph = Mapping[ResourceKey, AbstractSet[ResourceKey]]


@dataclass(frozen=True)
class Schedule:
    """The steps in order, the changes held, and dangling references the VCO has."""

    steps: tuple[Step, ...]
    held: tuple[Hold, ...]
    reported: tuple[str, ...]
    compliance: Compliance | None = None
    """Set by a run; None when the VCO was not read or before a run sets it."""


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
    unblocks: list[list[int]] = [[] for _ in components]
    for j, waiting in enumerate(waits):
        for i in waiting:
            unblocks[i].append(j)
    ready = [
        (resource_order(c[0]), i) for i, c in enumerate(components) if not waits[i]
    ]
    heapq.heapify(ready)
    order: list[tuple[ResourceKey, ...]] = []
    while ready:
        i = heapq.heappop(ready)[1]
        order.append(components[i])
        for j in unblocks[i]:
            waits[j].discard(i)
            if not waits[j]:
                heapq.heappush(ready, (resource_order(components[j][0]), j))
    return order


def _head(key: ResourceKey, steps: ResourceSteps, *, created: bool) -> int:
    """How many leading build steps are the create and its creation steps."""
    creation = creation_steps(key)
    count = int(created)
    for step in steps.build[count:]:
        if step not in creation:
            break
        count += 1
    return count


def _needs(step: Step) -> frozenset[ResourceKey]:
    return needs(step.operation) if isinstance(step, Call) else frozenset()


def _build(found: Found, created: set[ResourceKey], wanted: Wanted) -> list[Step]:
    nodes = {key for key, steps in found.items() if steps.build}
    refs = {
        key: references(value) & nodes
        if (value := wanted.get(key)) is not None
        else frozenset[ResourceKey]()
        for key in nodes
    }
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
        for heads_cycle in _ordered(members, creates):
            first = heads_cycle[0]
            if len(heads_cycle) > 1:
                labels = ", ".join(key.label for key in heads_cycle)
                problem = f"{labels} each need another of them before their create"
                raise ScheduleRefused("refused", (problem,))
            steps += found[first].build[: heads[first]]
        steps += [s for m in members for s in found[m].build[heads[m] :]]
    return steps


def _remove(found: Found, observed: Seen) -> list[Step]:
    nodes = {key for key, steps in found.items() if steps.remove}
    referrers: dict[ResourceKey, set[ResourceKey]] = {key: set() for key in nodes}
    for key in nodes:
        value = seen_value(observed, key)
        for target in references(value) & nodes if value is not None else ():
            referrers[target].add(key)
        for hub in {k for s in found[key].remove for k in _needs(s)} & nodes:
            referrers[hub].add(key)
    ordered = _ordered(nodes, referrers)
    return [s for members in ordered for m in members for s in found[m].remove]


def _without_role_calls(steps: ResourceSteps) -> ResourceSteps:
    def kept(step: Step) -> bool:
        return not (isinstance(step, Call) and is_hub_role(step.operation))

    return replace(
        steps,
        build=tuple(filter(kept, steps.build)),
        remove=tuple(filter(kept, steps.remove)),
    )


def _states_vlan(files: Documents, value: Resource, vlan_id: str) -> bool:
    """Whether *value*, or the profile of an edge, has VLAN *vlan_id* in the files."""
    profile = files.profiles.get(value.profile) if isinstance(value, Edge) else None
    return any(vlan_id in map_keys(v, at) for v in (value, profile) for at in VLAN_MAPS)


def _way_out(files: Documents, key: ResourceKey, path: FieldPath) -> str:
    """How to settle a conflict in a VLAN that the files no longer have, or nothing."""
    vlan_id = next((v for at in VLAN_MAPS if (v := entry_of(path, at))), None)
    value = files.get(key)
    if vlan_id is None or value is None or _states_vlan(files, value, vlan_id):
        return ""
    return (
        f"; put {vlan_label(int(vlan_id))} back in the files, settle it with adopt or"
        " rollback, then remove it or change its ID"
    )


def _plan_problems(plan: Plan, files: Documents) -> Iterator[str]:
    for comparison in plan.resources:
        if refuses_whole(comparison):
            yield f"{comparison.key.label}: {comparison.reason}"
    for comparison in plan.resources:
        for change in comparison.changes:
            if change.outcome is FieldOutcome.CONFLICT:
                where = f"{comparison.key.label} {render_path(change.path)}"
                way_out = _way_out(files, comparison.key, change.path)
                yield f"{where}: last applied, files and VCO all differ{way_out}"


def _refuse_steps(found: Found) -> None:
    _refuse(
        f"{r.resource.label}: {r.reason}" for s in found.values() for r in s.refused
    )


def schedule(
    plan: Plan,
    desired: Documents,
    observed: Seen,
    foreign: Foreign | None = None,
    *,
    takes_roles: Collection[ResourceKey] | None = None,
) -> Schedule:
    """*plan* as ordered steps, checked offline; raises ScheduleRefused.

    Hub role calls are only for the profiles in *takes_roles*; None is every profile.
    """
    if holds_refusals(plan):
        _refuse(_plan_problems(plan, desired))
    defaulted = with_defaults(desired, observed_flats(observed))
    inputs = schedule_inputs(plan, defaulted)
    comparisons, wanted = inputs.comparisons, inputs.wanted
    kept = kept_with_others(comparisons, wanted, observed)
    inputs = inputs._replace(kept=kept)

    def steps(c: ResourceComparison, paths: Iterable[FieldPath] = ()) -> ResourceSteps:
        own = steps_for(
            c,
            wanted.get(c.key),
            observed.get(c.key),
            set(paths),
            kept.get(c.key, ()),
        )
        if takes_roles is None or c.key in takes_roles:
            return own
        return _without_role_calls(own)

    _refuse(
        f"{key.label}: {problem.message}"
        for key, c in comparisons.items()
        if any(ch.outcome is not FieldOutcome.HELD for ch in c.changes)
        and (value := wanted.get(key)) is not None
        for problem in supported.unsupported_changes(
            value,
            seen_value(observed, key),
            held=held_in(observed, key),
        )
    )
    found: Found = {key: steps(c) for key, c in comparisons.items()}
    for key in wanted.keys() - comparisons.keys():
        same = ResourceComparison(key, Action.NONE, (), Life.RECORDED)
        if (own := steps(same)) != ResourceSteps():
            found[key] = own
    _refuse_steps(found)
    for key, paths in covered(found, comparisons, wanted, observed).items():
        found[key] = steps(comparisons[key], paths)
    rewritten = add_rewrites(found, comparisons, wanted, observed)
    for key, own in found.items():
        seen = observed.get(key)
        if key.kind == "Profile" and seen is not None:
            found[key] = in_valid_order(key, own, seen)
    _refuse_steps(found)
    created = {k for k, c in comparisons.items() if c.action is Action.CREATE}
    ordered = (*_build(found, created, wanted), *_remove(found, observed))
    reported = check_steps(ordered, inputs, observed, foreign or {})
    held = [h for k in sorted(found, key=resource_order) for h in found[k].held]
    return Schedule(ordered, (*held, *rewritten), reported)


def schedule_offline(desired: Documents) -> Schedule:
    """*desired* scheduled with nothing yet applied, completed with the newest fill."""
    found = schedule(plan_offline(desired), desired, {})
    fill = newest_fill()
    decided = stateless_decisions(
        NOTHING_READ, desired, found.steps, fill=fill, lacking={}
    )
    steps = completing_steps(
        found.steps, decided, fill, NOTHING_READ, put=lambda _write: None
    )
    return replace(found, steps=steps)
