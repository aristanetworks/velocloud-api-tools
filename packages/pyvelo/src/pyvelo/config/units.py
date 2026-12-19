"""Units a resource states whole, either inherited from its profile or taken over.

unit = one key of a `TakesOver` map, stated in that map or in the inherited one.
moved unit = a unit the VCO holds on the other side from where the last apply and
    the files leave it, made by a take-over or a give-back in the VCO.
"""

import functools
from collections.abc import Iterable, Iterator, Mapping
from typing import NamedTuple

from pydantic import BaseModel

from pyvelo.config.compare import FieldChange, FieldOutcome
from pyvelo.config.flatten import FieldPath, is_model, marked, starts_with
from pyvelo.config.model import RESOURCES
from pyvelo.config.ownership import Kind, TakesOver
from pyvelo.core.json import ABSENT


class Unit(NamedTuple):
    """One unit, by its path in the inherited map and in the map taking it over."""

    inherited: FieldPath
    overridden: FieldPath

    def covers(self, path: FieldPath) -> bool:
        """Whether *path* is or lies under either side of the unit."""
        return starts_with(path, self.inherited) or starts_with(path, self.overridden)


def _maps(model: type[BaseModel], path: FieldPath) -> Iterator[Unit]:
    for name, info in model.model_fields.items():
        core, marks = marked(info.annotation, info.metadata)
        for mark in marks:
            if isinstance(mark, TakesOver):
                yield Unit(mark.inherited, (*path, name))
        if is_model(core):
            yield from _maps(core, (*path, name))


@functools.cache
def _unit_maps(kind: Kind) -> tuple[Unit, ...]:
    return tuple(_maps(RESOURCES[kind], ()))


def unit_of(kind: Kind, path: FieldPath) -> Unit | None:
    """The unit *path* names or lies in, if it lies under a key of a unit map."""
    for maps in _unit_maps(kind):
        for side in maps:
            if len(path) > len(side) and starts_with(path, side):
                key = path[len(side)]
                return Unit((*maps.inherited, key), (*maps.overridden, key))
    return None


def _moved_to(changes: Iterable[FieldChange], unit: Unit) -> bool | None:
    """True when the VCO took *unit* over, False when it gave it back, else None."""
    inherited = [c for c in changes if starts_with(c.path, unit.inherited)]
    overridden = [c for c in changes if starts_with(c.path, unit.overridden)]
    both = (*inherited, *overridden)
    if not inherited or not overridden:
        return None
    if any(c.outcome is not FieldOutcome.DRIFT for c in both):
        return None
    if _moved(gained=overridden, lost=inherited):
        return True
    return False if _moved(gained=inherited, lost=overridden) else None


def _moved(*, gained: Iterable[FieldChange], lost: Iterable[FieldChange]) -> bool:
    return all(c.previous is ABSENT for c in gained) and all(
        c.observed is ABSENT for c in lost
    )


def moved_units(kind: Kind, changes: Iterable[FieldChange]) -> Mapping[Unit, bool]:
    """Each unit the VCO moved, to whether the VCO now takes it over."""
    changes = tuple(changes)
    units = {u for c in changes if (u := unit_of(kind, c.path)) is not None}
    found = {unit: _moved_to(changes, unit) for unit in units}
    return {unit: over for unit, over in found.items() if over is not None}
