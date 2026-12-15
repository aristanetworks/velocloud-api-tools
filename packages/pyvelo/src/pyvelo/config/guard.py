"""The guard on new resources changed outside the run.

guarded = a new resource whose reading differs from its last verified reading;
blocked = a guarded resource, or one whose files reference a guarded one.
"""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass

from pyvelo.config.compare import same_value
from pyvelo.config.flatten import FieldPath, Flat, starts_with
from pyvelo.config.load import Documents
from pyvelo.config.markers import references
from pyvelo.config.model import ResourceKey
from pyvelo.config.plan import resource_order
from pyvelo.config.state import Building, Sending, State
from pyvelo.core.json import ABSENT, Json


@dataclass(frozen=True)
class Guarded:
    """A blocked resource: the paths changed outside the run, or the one it needs."""

    key: ResourceKey
    paths: tuple[FieldPath, ...]
    needs: ResourceKey | None = None


def _intended(
    path: FieldPath, observed: Mapping[FieldPath, Json], sending: Sending | None
) -> bool:
    if sending is None or not any(starts_with(path, f) for f in sending.fields):
        return False
    return same_value(observed.get(path, ABSENT), sending.leaves.get(path, ABSENT))


def _changed(
    building: Building, observed: Mapping[FieldPath, Json]
) -> tuple[FieldPath, ...]:
    reading = building.reading
    return tuple(
        sorted(
            path
            for path in reading.keys() | observed.keys()
            if not same_value(reading.get(path, ABSENT), observed.get(path, ABSENT))
            and not _intended(path, observed, building.sending)
        )
    )


def guarded(
    state: State, observed: Mapping[ResourceKey, Flat], new: Collection[ResourceKey]
) -> tuple[Guarded, ...]:
    """Each *new* resource whose observed leaves differ from its building reading."""
    found: list[Guarded] = []
    for key in sorted(new, key=resource_order):
        building = state.building.get(key)
        if building is None:
            continue
        flat = observed.get(key)
        if paths := _changed(building, {} if flat is None else flat.leaves):
            found.append(Guarded(key, paths))
    return tuple(found)


def blocked(guards: Sequence[Guarded], desired: Documents) -> tuple[Guarded, ...]:
    """*guards*, plus each resource whose files reference one, transitively."""
    found = {guard.key: guard for guard in guards}
    refs = {key: references(resource) for key, resource in desired.resources()}
    grew = True
    while grew:
        grew = False
        for key in sorted(refs.keys() - found.keys(), key=resource_order):
            needed = sorted(refs[key] & found.keys(), key=resource_order)
            if needed:
                first = found[needed[0]]
                found[key] = Guarded(key, (), first.needs or first.key)
                grew = True
    return tuple(found[key] for key in sorted(found, key=resource_order))
