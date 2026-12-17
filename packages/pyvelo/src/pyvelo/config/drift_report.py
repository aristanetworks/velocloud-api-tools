"""The drift report: a line per field changed outside the run, and per guarded resource.

drift = a field the VCO changed since the last apply that the files did not change;
conflict = a field the VCO and the files both changed, each differently.
"""

from collections.abc import Iterator, Mapping, Sequence
from pathlib import PurePosixPath
from typing import Final, NamedTuple

from pyvelo.config.compare import RENAMED_OUTSIDE, FieldChange, FieldOutcome
from pyvelo.config.flatten import render_path, render_value
from pyvelo.config.guard import Guarded
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.common import NAME
from pyvelo.config.plan import Plan
from pyvelo.config.steps import binding_field, source_of
from pyvelo.core.json import Value

OUTSIDE: Final = frozenset({FieldOutcome.DRIFT, FieldOutcome.CONFLICT})
"""The outcomes of a field changed outside the run: what adopt and roll back settle."""
_GUARDED: Final = (
    "changed outside the run since its last verified step: {}; not overwritten"
)
_WAITS: Final = "waits on {}, which changed outside the run"


def _shown(value: Value) -> str:
    """*value* as a drift line shows it: a string bare, anything else as JSON."""
    return value if isinstance(value, str) else render_value(value)


def guard_reason(guard: Guarded) -> str:
    """Why *guard*'s resource is held wholly: its outside edits, or what it waits on."""
    if guard.needs is not None:
        return _WAITS.format(guard.needs.label)
    paths = [render_path(p) for p in guard.paths if p != NAME]
    if guard.renamed_to is None:
        return _GUARDED.format(", ".join(paths))
    renamed = f"{RENAMED_OUTSIDE.format(guard.renamed_to)}; not overwritten"
    return renamed if not paths else f"{renamed}; {_GUARDED.format(', '.join(paths))}"


class _Drifted(NamedTuple):
    """A field changed outside the run, as drift or as a conflict."""

    key: ResourceKey
    change: FieldChange


def drifted(plan: Plan | None) -> tuple[_Drifted, ...]:
    """Every drifted or conflicting field in *plan*, in its order."""
    resources = () if plan is None else plan.resources
    return tuple(
        _Drifted(r.key, c) for r in resources for c in r.changes if c.outcome in OUTSIDE
    )


def _drift_line(drift: _Drifted, files: Mapping[ResourceKey, PurePosixPath]) -> str:
    """*drift* as its owning file (or resource), field, module and three values."""
    key, change = drift
    file = files.get(key)
    where = key.label if file is None else str(file)
    previous, desired, observed = (
        _shown(v) for v in (change.previous, change.desired, change.observed)
    )
    if change.outcome is FieldOutcome.DRIFT:
        if change.path == NAME:
            return (
                f"{where} name: renamed outside the run from {previous} to {observed}"
            )
        values = f"last applied and files {previous}, VCO {observed}"
    else:
        values = f"last applied {previous}, files {desired}, VCO {observed}"
    source = source_of(key.kind, binding_field(change.path))
    module = "" if source is None else f" ({source})"
    return f"{where} {render_path(change.path)}{module}: {values}"


def drift_lines(
    plan: Plan | None,
    guarded: Sequence[Guarded],
    files: Mapping[ResourceKey, PurePosixPath],
) -> Iterator[str]:
    """A line per guarded resource, then one per drifted or conflicting field."""
    yield from (f"{g.key.label}: {guard_reason(g)}" for g in guarded)
    yield from (_drift_line(d, files) for d in drifted(plan))
