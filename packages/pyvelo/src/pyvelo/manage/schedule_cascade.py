"""Which referrer changes a removal covers, and which referrers a change rewrites.

Cascade: a write that removes `KeysOf` keys covers the referrers' removals of them;
    any other change to the map, or to the referrer's via, rewrites the referrer.
Kept key: a key whose removal is held; the referrers' removals of it are held with it.
"""

from collections.abc import Collection, Iterator, Mapping
from dataclasses import replace

from pyvelo.core.json import ABSENT, Json
from pyvelo.manage.bindings.base import Source, is_module
from pyvelo.manage.compare import (
    Action,
    FieldChange,
    FieldOutcome,
    ResourceComparison,
)
from pyvelo.manage.defaults import with_defaults
from pyvelo.manage.flatten import (
    FieldPath,
    Leaves,
    entry_of,
    flatten,
    starts_with,
    under,
)
from pyvelo.manage.life import Life
from pyvelo.manage.load import Documents
from pyvelo.manage.local_vlan_waits import KeptVlan, waiting_changes
from pyvelo.manage.markers import (
    KeysOfSite,
    keys_of_sites,
    map_keys,
    references,
    via_name,
)
from pyvelo.manage.model import Edge, Profile, Resource, ResourceKey, Wanted
from pyvelo.manage.model.edge_overrides import VLAN_OVERRIDES
from pyvelo.manage.plan import Plan, resource_order
from pyvelo.manage.read import (
    Observation,
    Seen,
    held_in,
    observed_flat,
    observed_flats,
)
from pyvelo.manage.safety import ScheduleInputs, removed_keys, schedule_inputs
from pyvelo.manage.snapshot import Module
from pyvelo.manage.steps import (
    SOURCE_ORDER,
    HeldVlan,
    Hold,
    HoldCause,
    KeptWith,
    ResourceSteps,
    Write,
    binding_field,
    holding,
    kept_changes,
    source_of,
    steps_for,
    written_changes,
)

type Found = dict[ResourceKey, ResourceSteps]
"""Each resource's steps in its own order, not yet those of the run."""
type _Compared = Mapping[ResourceKey, ResourceComparison]


def seen_value(observed: Seen, key: ResourceKey) -> Resource | None:
    """The observed value of *key*, or None."""
    seen = observed.get(key)
    return seen.value if seen is not None else None


def profile_write(edge: Edge, found: Found) -> Write | None:
    """The write of the device settings of *edge*'s profile, if the run has one."""
    steps = found.get(ResourceKey("Profile", edge.profile), ResourceSteps())
    return steps.settings_write


def users_of(key: ResourceKey, observed: Seen) -> list[ResourceKey]:
    """The resources that refer to *key* in the VCO."""
    return [
        other
        for other in sorted(observed, key=resource_order)
        if other != key
        and (value := seen_value(observed, other)) is not None
        and key in references(value)
    ]


def _applied(comparison: ResourceComparison | None) -> set[FieldPath]:
    changes = comparison.changes if comparison else ()
    return {c.path for c in changes if c.outcome is FieldOutcome.APPLY}


def _writes(steps: ResourceSteps, *, build_only: bool = False) -> list[Write]:
    found = steps.build if build_only else (*steps.build, *steps.remove)
    return [s for s in found if isinstance(s, Write)]


def _staying(
    site: KeysOfSite, comparisons: _Compared, wanted: Wanted, observed: Seen
) -> Iterator[tuple[str, ResourceComparison]]:
    """Each referrer of *site* that keeps its target, by the target's name.

    One whose target cannot be read counts: the run does not change it.
    """
    for referrer, comparison in comparisons.items():
        name = via_name(wanted.get(referrer), site.marker)
        seen = via_name(seen_value(observed, referrer), site.marker)
        if referrer.kind != site.referrer or name is None:
            continue
        if name == seen or (site.marker.via,) in held_in(observed, referrer):
            yield name, comparison


def _covered(
    found: Found, comparisons: _Compared, wanted: Wanted, observed: Seen
) -> dict[ResourceKey, set[FieldPath]]:
    """The applied referrer changes a cascading removal already makes, per referrer.

    The VCO keeps an edge's take-over of a removed VLAN, as a local VLAN of the edge.
    """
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
            if marker.cascade and key.kind == site.target and path != VLAN_OVERRIDES
        }
        for name, comparison in _staying(site, comparisons, wanted, observed):
            entries = gone.get(name, set())
            if paths := {
                p for p in _applied(comparison) if p[: len(path) + 1] in entries
            }:
                covered_paths.setdefault(comparison.key, set()).update(paths)
    return covered_paths


def _held_removals(
    comparison: ResourceComparison, wanted: Wanted, observed: Seen, path: FieldPath
) -> dict[str, KeptVlan]:
    """Each VLAN of the map at *path* whose removal from a profile is held, by key."""
    key = comparison.key
    value, before = wanted.get(key), seen_value(observed, key)
    if value is None or not isinstance(before, Profile):
        return {}
    removed = {*map_keys(before, path)} - {*map_keys(value, path)}
    return {
        entry: KeptVlan(HeldVlan.of(before, int(entry), "removal"), kept.field)
        for kept in kept_changes(comparison, held_in(observed, key))
        if (entry := entry_of(kept.change.path, path)) is not None and entry in removed
    }


def _kept_with_target(
    comparisons: _Compared, wanted: Wanted, observed: Seen
) -> dict[ResourceKey, list[Hold]]:
    """The referrers' removals of each key that a held removal keeps, by referrer."""
    found: dict[ResourceKey, list[Hold]] = {}
    for site in keys_of_sites():
        path, marker = site.path, site.marker
        keeping = {
            key.name: entries
            for key, comparison in comparisons.items()
            if key.kind == site.target
            and (entries := _held_removals(comparison, wanted, observed, marker.path))
        }
        if not keeping:
            continue
        for name, comparison in _staying(site, comparisons, wanted, observed):
            referrer, entries = comparison.key, keeping.get(name, {})
            target = ResourceKey(site.target, name)
            for change in written_changes(comparison, held_in(observed, referrer)):
                entry = entry_of(change.path, path)
                if entry is None or (kept := entries.get(entry)) is None:
                    continue
                reason = held_in(observed, target)[kept.field]
                unsent = replace(change, outcome=FieldOutcome.HELD, reason=reason)
                found.setdefault(referrer, []).append(
                    Hold(
                        referrer,
                        unsent,
                        HoldCause.KEPT_WITH_OTHER,
                        kept.field,
                        kept_with=KeptWith(target, (*path, entry), kept.vlan),
                    )
                )
    return found


def kept_with_others(
    comparisons: _Compared, wanted: Wanted, observed: Seen
) -> dict[ResourceKey, list[Hold]]:
    """The changes that a run leaves out while another resource is held, by resource."""
    kept = _kept_with_target(comparisons, wanted, observed)
    for key, holds in waiting_changes(comparisons, wanted, observed).items():
        kept.setdefault(key, []).extend(holds)
    return kept


def inputs_of(plan: Plan, desired: Documents, observed: Seen) -> ScheduleInputs:
    """What the steps of *plan* are made from, *desired* with its defaults."""
    defaulted = with_defaults(desired, observed_flats(observed))
    inputs = schedule_inputs(plan, defaulted)
    kept = kept_with_others(inputs.comparisons, inputs.wanted, observed)
    return inputs._replace(kept=kept)


def _own_steps(
    comparison: ResourceComparison,
    inputs: ScheduleInputs,
    observed: Seen,
    covered: Collection[FieldPath] = (),
) -> ResourceSteps:
    key = comparison.key
    kept = inputs.kept.get(key, ())
    return steps_for(
        comparison, inputs.wanted.get(key), observed.get(key), covered, kept
    )


def steps_alone(inputs: ScheduleInputs, observed: Seen) -> Found:
    """Each resource's steps, as if no other resource's write covered a change."""
    comparisons, wanted = inputs.comparisons, inputs.wanted
    found = {key: _own_steps(c, inputs, observed) for key, c in comparisons.items()}
    for key in wanted.keys() - comparisons.keys():
        same = ResourceComparison(key, Action.NONE, (), Life.RECORDED)
        if (own := _own_steps(same, inputs, observed)) != ResourceSteps():
            found[key] = own
    return found


def less_covered(found: Found, inputs: ScheduleInputs, observed: Seen) -> Found:
    """*found* without the changes that another resource's write covers."""
    comparisons, wanted = inputs.comparisons, inputs.wanted
    covered = _covered(found, comparisons, wanted, observed)
    return found | {
        key: _own_steps(comparisons[key], inputs, observed, paths)
        for key, paths in covered.items()
    }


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
    resent: Leaves,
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
