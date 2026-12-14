"""The change list for a set of documents, and its text."""

import json
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass

from pyvelo.config.compare import (
    Action,
    FieldChange,
    FieldOutcome,
    ResourceComparison,
    compare_resource,
)
from pyvelo.config.flatten import Flat, flatten, render_path
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.core.json import ABSENT, Value

_KIND_ORDER = ("AddressGroup", "Profile", "Edge")


@dataclass(frozen=True)
class Plan:
    """The comparison of every resource that has something to do."""

    resources: tuple[ResourceComparison, ...]


def resource_order(key: ResourceKey) -> tuple[int, str]:
    """The sort key that lists address groups, then profiles, then edges, by name."""
    return _KIND_ORDER.index(key.kind), key.name


def plan(
    desired: Documents,
    previous: Mapping[ResourceKey, Flat],
    observed: Mapping[ResourceKey, Flat],
    engine_created: Collection[ResourceKey],
) -> Plan:
    """One comparison per resource in the files, previous or observed, minus no-ops."""
    wanted = {key: flatten(resource) for key, resource in desired.resources()}
    keys = sorted(wanted.keys() | previous.keys() | observed.keys(), key=resource_order)
    comparisons = (
        compare_resource(
            key,
            previous.get(key),
            wanted.get(key),
            observed.get(key),
            engine_created=key in engine_created,
        )
        for key in keys
    )
    return Plan(tuple(c for c in comparisons if c.action is not Action.NONE))


def plan_offline(desired: Documents) -> Plan:
    """The plan with nothing yet applied and nothing yet in the VCO."""
    return plan(desired, {}, {}, ())


def holds_refusals(plan: Plan) -> bool:
    """Whether *plan* refuses a resource or holds a conflicting field."""
    return any(
        comparison.action is Action.REFUSE
        or any(c.outcome is FieldOutcome.CONFLICT for c in comparison.changes)
        for comparison in plan.resources
    )


def render_value(value: Value) -> str:
    """*value* as compact JSON, or absent."""
    if value is ABSENT:
        return "absent"
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _line(change: FieldChange) -> str:
    path = render_path(change.path)
    previous, desired, observed = (
        render_value(v) for v in (change.previous, change.desired, change.observed)
    )
    match change.outcome:
        case FieldOutcome.APPLY if change.desired is ABSENT:
            return f"- {path} (was {observed})"
        case FieldOutcome.APPLY:
            return f"+ {path} = {desired}"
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
        case FieldOutcome.NOTHING:
            raise ValueError("a change is never NOTHING")


def _lines(comparison: ResourceComparison) -> Iterator[str]:
    key = comparison.key
    reason = f": {comparison.reason}" if comparison.reason else ""
    yield f"{comparison.action} {key.kind} {key.name}{reason}"
    for change in sorted(comparison.changes, key=lambda c: c.path):
        yield f"  {_line(change)}"


def render_plan(plan: Plan) -> str:
    """*plan* as text: a header per resource, then a line per change."""
    return "".join(
        f"{line}\n" for comparison in plan.resources for line in _lines(comparison)
    )
