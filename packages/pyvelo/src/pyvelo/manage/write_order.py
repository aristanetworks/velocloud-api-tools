"""The order of a profile's module writes, so that each leaves a valid profile."""

from collections.abc import Sequence
from dataclasses import replace

from pydantic import ValidationError

from pyvelo.manage import operations as ops
from pyvelo.manage.flatten import FieldPath, Flat, render_path
from pyvelo.manage.load import field_problems
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.operations import Refused
from pyvelo.manage.overlay import resource_of
from pyvelo.manage.read import Observation, observed_flat
from pyvelo.manage.state import with_changes
from pyvelo.manage.steps import Call, ResourceSteps, Step, Write

type _Problems = dict[FieldPath, str]


def _problems(flat: Flat) -> _Problems:
    try:
        _ = resource_of("Profile", flat.leaves)
    except ValidationError as error:
        return dict(field_problems(error))
    return {}


def _between(observed: Observation, steps: Sequence[Step]) -> _Problems:
    """What the writes in *steps* make wrong with the profile until the last is sent."""
    writes = [step for step in steps if isinstance(step, Write)][:-1]
    if not writes:
        return {}
    flat = observed_flat(observed)
    known, found = _problems(flat), dict[FieldPath, str]()
    for write in writes:
        flat = with_changes(flat, write.changes)
        found |= _problems(flat)
    return {path: why for path, why in found.items() if path not in known}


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


def in_valid_order(
    key: ResourceKey, steps: ResourceSteps, observed: Observation
) -> ResourceSteps:
    """*steps* of profile *key*, the rules first when only that order is valid.

    The rules go first when they still use what another write drops, such as a hub.
    """
    if not (wrong := _between(observed, (*steps.build, *steps.remove))):
        return steps
    swapped = _rules_first(steps)
    if not _between(observed, (*swapped.build, *swapped.remove)):
        return swapped
    told = "; ".join(_told(path, why) for path, why in wrong.items())
    reason = (
        f"{told}; the rules cannot move from the old one to the new in the"
        " run that drops it: keep the old one too, apply, then drop it"
    )
    return replace(steps, refused=(*steps.refused, Refused(key, reason)))
