"""The change list for a set of documents, and its text."""

from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from pyvelo.core.json import ABSENT
from pyvelo.manage.compare import (
    OUTSIDE,
    Action,
    FieldChange,
    FieldOutcome,
    ResourceComparison,
    compare_resource,
    reapplied,
)
from pyvelo.manage.defaults import with_defaults
from pyvelo.manage.flatten import (
    FieldPath,
    Flat,
    entry_of,
    flatten,
    path_order,
    render_path,
    render_value,
)
from pyvelo.manage.life import NOT_YET_RECORDED, Life
from pyvelo.manage.load import Documents
from pyvelo.manage.markers import keys_of_sites, via_name
from pyvelo.manage.model import RESOURCES, ResourceKey, Wanted


@dataclass(frozen=True)
class Plan:
    """The comparison of every resource that has something to do or is new."""

    resources: tuple[ResourceComparison, ...]


def applied_changes(plan: Plan) -> dict[ResourceKey, list[FieldChange]]:
    """What *plan* changes in the VCO, by resource."""
    return {
        found.key: [c for c in found.changes if c.outcome is FieldOutcome.APPLY]
        for found in plan.resources
    }


def removed_edges(plan: Plan) -> frozenset[str]:
    """The names of the edges that *plan* deletes."""
    return frozenset(
        found.key.name
        for found in plan.resources
        if found.key.kind == "Edge" and found.action is Action.REMOVE
    )


def resource_order(key: ResourceKey) -> tuple[int, str]:
    """The sort key that lists address groups, then profiles, then edges, by name."""
    return tuple(RESOURCES).index(key.kind), key.name


def _converged_entries(comparison: ResourceComparison, path: FieldPath) -> set[str]:
    return {
        entry
        for c in comparison.changes
        if c.outcome is FieldOutcome.CONVERGED
        and (entry := entry_of(c.path, path)) is not None
    }


def _dropped_by_converged(
    comparisons: Mapping[ResourceKey, ResourceComparison], models: Wanted
) -> dict[ResourceKey, set[FieldPath]]:
    """Per referrer, the values the VCO dropped under a converged entry."""
    found: dict[ResourceKey, set[FieldPath]] = {}
    for site in (s for s in keys_of_sites() if s.marker.cascade):
        path, marker = site.path, site.marker
        entries = {
            key.name: _converged_entries(comparison, marker.path)
            for key, comparison in comparisons.items()
            if key.kind == site.target
        }
        for referrer, comparison in comparisons.items():
            if referrer.kind != site.referrer:
                continue
            name = via_name(models.get(referrer), marker)
            if name is None:
                continue
            converged = entries.get(name, set())
            if paths := {
                c.path
                for c in comparison.changes
                if c.outcome in OUTSIDE
                and c.observed is ABSENT
                and entry_of(c.path, path) in converged
            }:
                found[referrer] = found.get(referrer, set()) | paths
    return found


def plan(  # noqa: PLR0913 (the files, three readings, the holds and the lives)
    desired: Documents,
    previous: Mapping[ResourceKey, Flat],
    observed: Mapping[ResourceKey, Flat],
    unfinished: Collection[ResourceKey],
    held: Mapping[ResourceKey, Mapping[FieldPath, str]] | None = None,
    *,
    lives: Mapping[ResourceKey, Life],
) -> Plan:
    """One comparison per resource in the files, previous or observed; no old no-ops."""
    models = dict(with_defaults(desired, observed).resources())
    wanted = {key: flatten(resource) for key, resource in models.items()}
    keys = sorted(wanted.keys() | previous.keys() | observed.keys(), key=resource_order)
    retired = desired.target.retire.keys()
    comparisons = {
        key: compare_resource(
            key,
            previous.get(key),
            wanted.get(key),
            observed.get(key),
            unfinished=key in unfinished,
            life=lives[key],
            held=(held or {}).get(key),
            retired=key in retired,
        )
        for key in keys
    }
    for key, paths in _dropped_by_converged(comparisons, models).items():
        comparisons[key] = reapplied(comparisons[key], paths)
    return Plan(
        tuple(
            c
            for c in comparisons.values()
            if c.action is not Action.NONE or c.life in NOT_YET_RECORDED
        )
    )


def plan_offline(desired: Documents) -> Plan:
    """The plan with nothing yet applied and nothing yet in the VCO."""
    lives = {key: Life.TO_CREATE for key, _ in desired.resources()}
    return plan(desired, {}, {}, (), lives=lives)


def refuses_whole(comparison: ResourceComparison) -> bool:
    """Whether *comparison* refuses its resource, not only a field of it."""
    return comparison.action in {Action.REFUSE, Action.MISSING}


def refuses(comparison: ResourceComparison) -> bool:
    """Whether *comparison* refuses its resource or holds a conflicting field."""
    return refuses_whole(comparison) or any(
        c.outcome is FieldOutcome.CONFLICT for c in comparison.changes
    )


def holds_refusals(plan: Plan) -> bool:
    """Whether *plan* refuses a resource or holds a conflicting field."""
    return any(refuses(comparison) for comparison in plan.resources)


def _line(change: FieldChange) -> str:  # noqa: PLR0911 (one return per outcome)
    path = render_path(change.path)
    previous, desired, observed = (
        render_value(v) for v in (change.previous, change.desired, change.observed)
    )
    match change.outcome:
        case FieldOutcome.APPLY:
            return (
                f"- {path} (was {observed})"
                if change.desired is ABSENT
                else f"+ {path} = {desired}"
            )
        case FieldOutcome.DRIFT:
            return f"~ {path}: files {desired}, VCO {observed} (held)"
        case FieldOutcome.CONVERGED:
            return f"= {path} = {desired}"
        case FieldOutcome.CONFLICT:
            return (
                f"! {path}: last applied {previous}, files {desired},"
                f" VCO {observed} (held)"
            )
        case FieldOutcome.REFUSED:
            return f"x {path}: {change.reason}"
        case FieldOutcome.HELD:
            return _held_line(change.path, change.reason)
        case FieldOutcome.RELEASED:
            return f"> {path}: no longer stated; the VCO keeps {observed}"
        case FieldOutcome.NOTHING:
            raise ValueError("a change is never NOTHING")


def _held_line(path: FieldPath, why: str | None) -> str:
    return f"? {render_path(path)}: {why} (held)"


def _lines(
    comparison: ResourceComparison, held: Mapping[FieldPath, str]
) -> Iterator[str]:
    key = comparison.key
    reason = f": {comparison.reason}" if comparison.reason else ""
    yield f"{comparison.action} {key.label}{reason}"
    for change in sorted(comparison.changes, key=lambda c: path_order(c.path)):
        why = held.get(change.path)
        yield f"  {_line(change) if why is None else _held_line(change.path, why)}"


_NOTHING_HELD: Final[Mapping[ResourceKey, Mapping[FieldPath, str]]] = MappingProxyType(
    {}
)


def render_plan(
    plan: Plan,
    *,
    held: Mapping[ResourceKey, Mapping[FieldPath, str]] = _NOTHING_HELD,
) -> str:
    """*plan* as text: a header per resource, then a line per change.

    A change that *held* has a reason for is shown as held, not as made.
    """
    return "".join(
        f"{line}\n"
        for comparison in plan.resources
        for line in _lines(comparison, held.get(comparison.key, {}))
    )
