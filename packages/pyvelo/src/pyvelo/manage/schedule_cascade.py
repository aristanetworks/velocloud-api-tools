"""Which referrer changes a removal covers, and which referrers a change rewrites.

Cascade: a write that removes `KeysOf` keys covers the referrers' removals of them;
    any other change to the map, or to the referrer's via, rewrites the referrer.
"""

from collections.abc import Mapping
from dataclasses import replace

from pyvelo.core.json import ABSENT, Json
from pyvelo.manage.bindings.base import Source, is_module
from pyvelo.manage.compare import FieldChange, FieldOutcome, ResourceComparison
from pyvelo.manage.flatten import FieldPath, flatten, starts_with, under
from pyvelo.manage.markers import keys_of_sites, via_name
from pyvelo.manage.model import Resource, ResourceKey, Wanted
from pyvelo.manage.read import Observation, Seen, observed_flat
from pyvelo.manage.safety import removed_keys
from pyvelo.manage.snapshot import Module
from pyvelo.manage.steps import (
    SOURCE_ORDER,
    Hold,
    HoldCause,
    ResourceSteps,
    Write,
    binding_field,
    holding,
    source_of,
)

type Found = dict[ResourceKey, ResourceSteps]
type _Compared = Mapping[ResourceKey, ResourceComparison]


def seen_value(observed: Seen, key: ResourceKey) -> Resource | None:
    """The observed value of *key*, or None."""
    seen = observed.get(key)
    return seen.value if seen is not None else None


def _applied(comparison: ResourceComparison | None) -> set[FieldPath]:
    changes = comparison.changes if comparison else ()
    return {c.path for c in changes if c.outcome is FieldOutcome.APPLY}


def _writes(steps: ResourceSteps, *, build_only: bool = False) -> list[Write]:
    found = steps.build if build_only else (*steps.build, *steps.remove)
    return [s for s in found if isinstance(s, Write)]


def covered(
    found: Found, comparisons: _Compared, wanted: Wanted, observed: Seen
) -> dict[ResourceKey, set[FieldPath]]:
    """The applied referrer changes a cascading removal already makes, per referrer."""
    covered_paths: dict[ResourceKey, set[FieldPath]] = {}
    for site in keys_of_sites():
        path, marker = site.path, site.marker
        gone = {
            key.name: {
                (*path, e)
                for w in _writes(s)
                for e in removed_keys(w, marker.path, comparisons.get(key))
            }
            for key, s in found.items()
            if marker.cascade and key.kind == site.target
        }
        for referrer, comparison in comparisons.items():
            name = via_name(wanted.get(referrer), marker)
            seen = via_name(seen_value(observed, referrer), marker)
            if referrer.kind != site.referrer or name is None or name != seen:
                continue
            entries = gone.get(name, set())
            if paths := {
                p for p in _applied(comparison) if p[: len(path) + 1] in entries
            }:
                covered_paths[referrer] = covered_paths.get(referrer, set()) | paths
    return covered_paths


def _reshapes(
    steps: ResourceSteps, path: FieldPath, planned: ResourceComparison | None
) -> bool:
    return any(
        {c.path[len(path) :][:1] for c in w.changes if starts_with(c.path, path)}
        - {(entry,) for entry in removed_keys(w, path, planned)}
        for w in _writes(steps, build_only=True)
    )


def _resent(
    wanted: Resource, seen: Observation | None, path: FieldPath
) -> dict[FieldPath, Json]:
    if seen is None:
        return {}
    entries = {p[: len(path) + 1] for p in under(flatten(wanted).leaves, (path,))}
    return {
        p: v
        for p, v in under(observed_flat(seen).leaves, (path,)).items()
        if p[: len(path) + 1] in entries
    }


def _with_write(
    steps: ResourceSteps,
    key: ResourceKey,
    source: Module,
    resent: Mapping[FieldPath, Json],
) -> ResourceSteps:
    built = next(
        (w for w in _writes(steps, build_only=True) if w.source == source), None
    )
    if built is not None:
        rewritten = replace(built, resent={**built.resent, **resent})
        return replace(
            steps, build=tuple(rewritten if s is built else s for s in steps.build)
        )
    merged = next((s for s in _writes(steps) if s.source == source), None)
    write = replace(
        merged or Write(key, source, (), "build"), phase="build", resent=resent
    )
    build = sorted(
        (*steps.build, write),
        key=lambda s: (
            SOURCE_ORDER.index(s.source) + 1
            if isinstance(s, Write) and not s.creation
            else 0
        ),
    )
    remove = tuple(s for s in steps.remove if s is not merged)
    return replace(steps, build=tuple(build), remove=remove)


def _hold(
    key: ResourceKey, observed: Seen, source: Source
) -> tuple[FieldPath, str] | None:
    seen = observed.get(key)
    held = seen.held if seen else {}
    path = holding(key.kind, held, source)
    return None if path is None else (path, held[path])


def add_rewrites(
    found: Found, comparisons: _Compared, wanted: Wanted, observed: Seen
) -> list[Hold]:
    """Add a write to each referrer a change rewrites; the held ones are returned."""
    held: list[Hold] = []
    for site in keys_of_sites():
        kind, path, marker = site.referrer, site.path, site.marker
        source = source_of(kind, binding_field(path))
        if not is_module(source):
            continue
        changed = {
            key.name
            for key, steps in found.items()
            if key.kind == site.target
            and _reshapes(steps, marker.path, comparisons.get(key))
        }
        for referrer, value in wanted.items():
            name = via_name(value, marker)
            if referrer.kind != kind or name is None:
                continue
            via = (marker.via,)
            moved = comparisons.get(referrer)
            if name not in changed and via not in _applied(moved):
                continue
            steps = found.get(referrer, ResourceSteps())
            if (hold := _hold(referrer, observed, source)) is None:
                resent = _resent(value, observed.get(referrer), path)
                found[referrer] = _with_write(steps, referrer, source, resent)
            elif all(
                source_of(kind, binding_field(h.change.path)) != source
                for h in steps.held
            ):
                change = FieldChange(
                    path, FieldOutcome.HELD, ABSENT, ABSENT, ABSENT, hold[1]
                )
                after = ResourceKey(site.target, name)
                held.append(
                    Hold(referrer, change, HoldCause.NOT_REWRITTEN, hold[0], after)
                )
    return held
