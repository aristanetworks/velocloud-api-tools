"""The order of a profile's module writes, so that each leaves a valid profile."""

from collections.abc import Sequence
from dataclasses import replace

from pydantic import ValidationError

from pyvelo.manage import operations as ops
from pyvelo.manage.flatten import FieldPath, Flat, render_path, within
from pyvelo.manage.hub_swap import in_two_writes, lost_in_use, without_backhaul
from pyvelo.manage.load import field_problems
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.operations import Refused
from pyvelo.manage.operations.roles import DisableBackhaul
from pyvelo.manage.overlay import resource_of
from pyvelo.manage.read import Observation, observed_flat
from pyvelo.manage.state import with_changes
from pyvelo.manage.steps import Call, ResourceSteps, Step, Write, holding

type _Problems = dict[FieldPath, str]


def _problems(flat: Flat) -> _Problems:
    found = without_backhaul(flat)
    try:
        _ = resource_of("Profile", flat.leaves)
    except ValidationError as error:
        found |= dict(field_problems(error, Profile))
    return found


def _still_used(observed: Observation, steps: ResourceSteps) -> _Problems:
    """Why each rule that the run leaves on a hub without backhaul must change first.

    Not for a policy the run cannot write: that is refused with the reason it cannot.
    """
    if holding("Profile", observed.held, "QOS") is not None:
        return {}
    before = after = observed_flat(observed)
    for write in _writes((*steps.build, *steps.remove)):
        after = with_changes(after, write.changes)
    disabled = {
        (call.operation.segment, call.operation.hub.name)
        for call in (*steps.build, *steps.remove)
        if isinstance(call, Call) and isinstance(call.operation, DisableBackhaul)
    }
    known = without_backhaul(before)
    added = {
        path: f"{why} in the VCO"
        for path, why in without_backhaul(after).items()
        if path not in known and not within(("segments", path[1], "vpn"), observed.held)
    }
    return added | lost_in_use(before, after, disabled)


def _between(observed: Observation, steps: Sequence[Step]) -> _Problems:
    """What the writes in *steps* make wrong with the profile until the last is sent."""
    writes = _writes(steps)
    if not writes:
        return {}
    flat = observed_flat(observed)
    known, found = _problems(flat), dict[FieldPath, str]()
    for write in writes[:-1]:
        flat = with_changes(flat, write.changes)
        found |= _problems(flat)
    return {path: why for path, why in found.items() if path not in known}


def _writes(steps: Sequence[Step]) -> list[Write]:
    return [step for step in steps if isinstance(step, Write)]


def _told(path: FieldPath, message: str) -> str:
    match path:
        case ("segments", _, "business_policy" | "default_rules" as rules, rule, *_):
            kind = rules.replace("_", " ").removesuffix(" rules")
            return f'{kind} rule "{rule}": {message}'
        case _:
            return f"{render_path(path)}: {message}"


def _writes_rules(step: Step) -> bool:
    return isinstance(step, Write) and step.source == "QOS"


def _rules_first(steps: ResourceSteps) -> ResourceSteps:
    """*steps* with the write of the business policy before all but renames."""
    rules = [
        replace(s, phase="build")
        for s in (*steps.build, *steps.remove)
        if isinstance(s, Write) and _writes_rules(s)
    ]
    build = [s for s in steps.build if not _writes_rules(s)]
    at = sum(isinstance(s, Call) and ops.is_rename(s.operation) for s in build)
    return replace(
        steps,
        build=(*build[:at], *rules, *build[at:]),
        remove=tuple(s for s in steps.remove if not _writes_rules(s)),
    )


def _around_rules(steps: ResourceSteps, observed: Observation) -> ResourceSteps | None:
    """*steps* with the device settings in two writes, the rules between them."""
    ordered = _rules_first(steps)
    writes = _writes((*ordered.build, *ordered.remove))
    rules = [write for write in writes if _writes_rules(write)]
    settings = next((w for w in writes if w.source == "deviceSettings"), None)
    if settings is None or not rules:
        return None
    split = in_two_writes(observed_flat(observed), writes, settings)
    if split is None:
        return None
    first, last = split
    build = [step for step in ordered.build if step not in rules]
    at = build.index(settings)
    return replace(ordered, build=(*build[:at], first, *rules, last, *build[at + 1 :]))


def in_valid_order(
    key: ResourceKey, steps: ResourceSteps, observed: Observation
) -> ResourceSteps:
    """*steps* of profile *key* in the first order that keeps each rule valid.

    The rules go first when they still use what another write drops, such as a hub, and
    between two device settings writes when they also need what it adds.
    """
    if used := _still_used(observed, steps):
        reason = "; ".join(_told(path, why) for path, why in used.items())
        return replace(steps, refused=(*steps.refused, Refused(key, reason)))
    if not (wrong := _between(observed, (*steps.build, *steps.remove))):
        return steps
    for other in (_rules_first(steps), split := _around_rules(steps, observed)):
        if other is not None and not _between(observed, (*other.build, *other.remove)):
            return other
    if split is not None:
        wrong = _between(observed, (*split.build, *split.remove))
    told = "; ".join(_told(path, why) for path, why in wrong.items())
    reason = (
        f"{told}; the rules cannot move from the old one to the new in the"
        " run that drops it: keep the old one too, apply, then drop it"
    )
    return replace(steps, refused=(*steps.refused, Refused(key, reason)))
