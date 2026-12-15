"""Which referrer changes a removal covers, and which referrers a change rewrites."""

from collections.abc import Mapping
from dataclasses import replace

from pyvelo.config.bindings.base import Source
from pyvelo.config.compare import FieldChange, FieldOutcome, ResourceComparison
from pyvelo.config.flatten import FieldPath, render_path
from pyvelo.config.markers import keys_of_sites
from pyvelo.config.model import Resource, ResourceKey
from pyvelo.config.ownership import KeysOf
from pyvelo.config.read import Observation
from pyvelo.config.safety import removed_keys
from pyvelo.config.steps import (
    SOURCE_ORDER,
    ResourceSteps,
    Write,
    binding_field,
    source_of,
)
from pyvelo.core.json import ABSENT

type Found = dict[ResourceKey, ResourceSteps]
type Seen = Mapping[ResourceKey, Observation]
type _Compared = Mapping[ResourceKey, ResourceComparison]
type _Wanted = Mapping[ResourceKey, Resource]


def seen_value(observed: Seen, key: ResourceKey) -> Resource | None:
    """The observed value of *key*, or None."""
    seen = observed.get(key)
    return seen.value if seen is not None else None


def named(key: ResourceKey) -> str:
    """*key* as kind and name."""
    return f"{key.kind} {key.name}"


def _via(resource: Resource | None, site: FieldPath, marker: KeysOf) -> str | None:
    holder: object = resource
    for name in (*site[:-1], marker.via):
        holder = getattr(holder, name, None)
    return holder if isinstance(holder, str) else None


def _applied(comparison: ResourceComparison | None) -> set[FieldPath]:
    changes = comparison.changes if comparison else ()
    return {c.path for c in changes if c.outcome is FieldOutcome.APPLY}


def _writes(steps: ResourceSteps, *, build_only: bool = False) -> list[Write]:
    found = steps.build if build_only else (*steps.build, *steps.remove)
    return [s for s in found if isinstance(s, Write)]


def covered(
    found: Found, comparisons: _Compared, wanted: _Wanted, observed: Seen
) -> dict[ResourceKey, set[FieldPath]]:
    """The applied referrer changes a cascading removal already makes, per referrer."""
    covered: dict[ResourceKey, set[FieldPath]] = {}
    for kind, site, marker, target in keys_of_sites():
        gone = {
            key.name: {
                (*site, e) for w in _writes(s) for e in removed_keys(w, marker.path)
            }
            for key, s in found.items()
            if marker.cascade and key.kind == target
        }
        for referrer, comparison in comparisons.items():
            name = _via(wanted.get(referrer), site, marker)
            seen = _via(seen_value(observed, referrer), site, marker)
            if referrer.kind != kind or name is None or name != seen:
                continue
            entries = gone.get(name, set())
            if paths := {
                p for p in _applied(comparison) if p[: len(site) + 1] in entries
            }:
                covered[referrer] = covered.get(referrer, set()) | paths
    return covered


def _reshapes(steps: ResourceSteps, path: FieldPath) -> bool:
    return any(
        {c.path[len(path) :][:1] for c in w.changes if c.path[: len(path)] == path}
        - {(entry,) for entry in removed_keys(w, path)}
        for w in _writes(steps, build_only=True)
    )


def _with_write(
    steps: ResourceSteps, key: ResourceKey, source: Source
) -> ResourceSteps:
    if any(w.source == source for w in _writes(steps, build_only=True)):
        return steps
    merged = next((s for s in _writes(steps) if s.source == source), None)
    write = replace(merged or Write(key, source, (), "build"), phase="build")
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
    for path, reason in (seen.held if seen else {}).items():
        if source_of(key.kind, binding_field(path)) in {None, source}:
            return path, reason
    return None


def rerender(
    found: Found, comparisons: _Compared, wanted: _Wanted, observed: Seen
) -> list[tuple[ResourceKey, FieldChange]]:
    """Add a write to each referrer a change rewrites; the held ones are returned."""
    held: list[tuple[ResourceKey, FieldChange]] = []
    for kind, site, marker, target in keys_of_sites():
        source = source_of(kind, binding_field(site))
        changed = {
            key.name
            for key, steps in found.items()
            if key.kind == target and _reshapes(steps, marker.path)
        }
        for referrer, value in wanted.items():
            name = _via(value, site, marker)
            if source is None or referrer.kind != kind or name is None:
                continue
            via = (*site[:-1], marker.via)
            moved = comparisons.get(referrer)
            if name not in changed and via not in _applied(moved):
                continue
            steps = found.get(referrer, ResourceSteps((), (), (), ()))
            if (hold := _hold(referrer, observed, source)) is None:
                found[referrer] = _with_write(steps, referrer, source)
            elif all(
                source_of(kind, binding_field(c.path)) != source for c in steps.held
            ):
                why = (
                    f"not rewritten after {named(ResourceKey(target, name))} changed:"
                    f" {render_path(hold[0])} is held: {hold[1]}"
                )
                change = FieldChange(
                    site, FieldOutcome.HELD, ABSENT, ABSENT, ABSENT, why
                )
                held.append((referrer, change))
    return held
