"""The guard on new resources changed outside the run.

guarded = a new resource whose reading differs from its last verified reading;
blocked = a guarded resource, or one whose files reference a guarded one;
confirmed = an in-flight write whose fields read as it intended.
"""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass

from pyvelo.config.compare import same_value
from pyvelo.config.flatten import FieldPath, Flat, starts_with, within
from pyvelo.config.load import Documents
from pyvelo.config.markers import keys_of_sites, references, via_name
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
    renamed_to: str | None = None
    """The name the VCO now gives the object, when it was renamed outside the run."""


def _intended(
    path: FieldPath, observed: Mapping[FieldPath, Json], sending: Sending | None
) -> bool:
    if sending is None or not within(path, sending.fields):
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


def _confirmed(
    building: Building | None, observed: Flat | None, path: FieldPath
) -> bool:
    sending = None if building is None else building.sending
    if sending is None or observed is None:
        return False
    fields = sending.fields
    return within(path, fields) and all(
        _intended(p, observed.leaves, sending)
        for p in (*sending.leaves, *observed.leaves)
        if within(p, fields)
    )


def refreshed(
    state: State,
    observed: Mapping[ResourceKey, Flat],
    desired: Documents,
    new: Collection[ResourceKey],
) -> dict[ResourceKey, Building]:
    """New referrers' building readings, refreshed where a confirmed write cascades."""
    found: dict[ResourceKey, Building] = {}
    for site in (s for s in keys_of_sites() if s.marker.cascade):
        for key in sorted(new, key=resource_order):
            building = found.get(key) or state.building.get(key)
            name = via_name(desired.get(key), site.path, site.marker)
            if key.kind != site.referrer or building is None or name is None:
                continue
            target = ResourceKey(site.target, name)
            if not _confirmed(
                state.building.get(target), observed.get(target), site.marker.path
            ):
                continue
            flat = observed.get(key)
            now = {} if flat is None else flat.leaves
            path = site.path
            reading = {
                p: v for p, v in building.reading.items() if not starts_with(p, path)
            }
            reading |= {p: v for p, v in now.items() if starts_with(p, path)}
            found[key] = Building(reading, building.sending)
    return found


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
