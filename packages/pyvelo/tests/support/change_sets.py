from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.plan import Plan
from pyvelo.config.read import Observation, observed_flats
from pyvelo.config.renames import Moved, rekeyed, renamed_flat, renamed_observation
from pyvelo.config.schedule import Schedule, schedule
from pyvelo.config.state import State
from schedule_helpers import HUB_AND_SPOKES, load, observed, planned_from

CHANGES: Final = Path(__file__).parents[1] / "config" / "changes"


@dataclass(frozen=True)
class ChangeSet:
    name: str
    files: frozenset[str]


SETS: Final = (
    ChangeSet(
        "u2-1-adds",
        frozenset(
            {
                "profiles/ut1-spoke.yaml",
                "edges/ut1-spoke-1.yaml",
                "edges/ut1-spoke-2.yaml",
                "edges/ut1-hub-1.yaml",
            }
        ),
    ),
    ChangeSet("u2-2-bgp-delete", frozenset({"edges/ut1-hub-1.yaml"})),
    ChangeSet("u3-new-spoke", frozenset({"edges/ut1-spoke-3.yaml"})),
    ChangeSet(
        "u4-1-groups",
        frozenset(
            {
                "objects/address-groups/ut1-guest-blocked.yaml",
                "objects/address-groups/ut1-dc-servers.yaml",
                "profiles/ut1-spoke.yaml",
            }
        ),
    ),
    ChangeSet(
        "u4-2-group-rename",
        frozenset(
            {
                "objects/address-groups/ut1-dc-servers.yaml",
                "objects/address-groups/ut1-dc.yaml",
                "profiles/ut1-spoke.yaml",
            }
        ),
    ),
    ChangeSet(
        "u4-3-group-delete",
        frozenset(
            {
                "objects/address-groups/ut1-guest-blocked.yaml",
                "profiles/ut1-spoke.yaml",
            }
        ),
    ),
    ChangeSet("retire-spoke-3", frozenset({"target.yaml", "edges/ut1-spoke-3.yaml"})),
)


def sets_in_order() -> list[tuple[str, Path]]:
    return [(s.name, CHANGES / s.name) for s in SETS]


def before_of(name: str) -> Path:
    order = [s.name for s in SETS]
    index = order.index(name)
    return HUB_AND_SPOKES if index == 0 else CHANGES / order[index - 1]


def applied_state(docs: Documents) -> State:
    flats = observed_flats(observed(docs))
    ids = {key: number for number, key in enumerate(flats, 1)}
    return State(None, ids, frozenset(), flats, {})


def _moved(after: Documents, state: State) -> Moved:
    moved: dict[ResourceKey, ResourceKey] = {}
    for key, resource in after.resources():
        if resource.renamed_from is not None:
            old = ResourceKey(key.kind, resource.renamed_from)
            assert old in state.ids, f"{old.label} was never applied"
            moved[old] = key
    return moved


def _inputs(
    before: Documents, after: Documents, state: State | None
) -> tuple[Mapping[ResourceKey, Observation], Plan]:
    moved = {} if state is None else _moved(after, state)
    read = observed(before)
    seen = rekeyed({k: renamed_observation(o, moved) for k, o in read.items()}, moved)
    previous = rekeyed(
        {k: renamed_flat(f, k.kind, moved) for k, f in observed_flats(read).items()},
        moved,
    )
    return seen, planned_from(after, previous, seen, tuple(seen))


def change_plan(
    before: Documents, after: Documents, state: State | None = None
) -> Plan:
    return _inputs(before, after, state)[1]


def change_schedule(
    before: Documents, after: Documents, state: State | None = None
) -> Schedule:
    seen, found = _inputs(before, after, state)
    return schedule(found, after, seen)


def change_documents(name: str) -> tuple[Documents, Documents]:
    return load(before_of(name)), load(CHANGES / name)
