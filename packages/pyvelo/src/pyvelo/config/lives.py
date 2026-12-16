"""Each resource's life in one run, worked out once from the store, files and VCO.

located = where a resource's object is: under its name, renamed, replaced, missing.
"""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Final

from pyvelo.config.guard import Guarded, blocked, guarded, refreshed
from pyvelo.config.identity import Found, Missing, Renamed, Replaced, locate
from pyvelo.config.lifecycle import (
    REFUSALS,
    Facts,
    Guard,
    Life,
    Line,
    Read,
    life_of,
    possible,
)
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.plan import resource_order
from pyvelo.config.read import Seen, observed_flat
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.state import Building, State

_NAME: Final = ("name",)


type Located = Found | Renamed | Replaced | Missing | None


def read_of(located: Located) -> Read:
    """How *located* says the resource's object was read."""
    match located:
        case Found():
            return Read.READ
        case Renamed():
            return Read.RENAMED
        case Replaced():
            return Read.REPLACED
        case Missing() | None:
            return Read.NOT_READ


def _refusal(life: Life, key: ResourceKey, located: Located, recorded: int) -> str:
    found = located.found if isinstance(located, Replaced) else None
    return REFUSALS[life].format(label=key.label, recorded=recorded, found=found)


@dataclass(frozen=True)
class Lives:
    """Every resource's life in one run, the guard's findings, readings and refusals."""

    by_key: Mapping[ResourceKey, Life]
    blocked: tuple[Guarded, ...]
    fresh: Mapping[ResourceKey, Building]
    refused: tuple[str, ...] = ()

    def keys(self, *of: Life) -> frozenset[ResourceKey]:
        """The resources whose life is one of *of*."""
        return frozenset(key for key, life in self.by_key.items() if life in of)


def facts_of(  # noqa: PLR0913 (one resource's inputs)
    key: ResourceKey,
    state: State,
    documents: Documents,
    located: Located,
    *,
    guard: Guard = Guard.NONE,
    waits: bool = False,
) -> Facts:
    """*key*'s inputs from the store, the files, where its object is and the guard."""
    line = Line.PENDING if key in state.pending else Line.NONE
    return Facts(
        stated=documents.get(key) is not None,
        read=read_of(located),
        line=Line.ID if key in state.ids else line,
        recorded=key in state.previous,
        guard=guard,
        waits=waits,
    )


def _renamed(
    guards: Sequence[Guarded],
    located: Mapping[ResourceKey, Located],
    unrecorded: Collection[ResourceKey],
) -> tuple[Guarded, ...]:
    by_key = {g.key: g for g in guards}
    for key in sorted(unrecorded, key=resource_order):
        if isinstance(found := located.get(key), Renamed):
            guard = by_key.get(key, Guarded(key, (_NAME,)))
            by_key[key] = replace(guard, renamed_to=found.new)
    return tuple(by_key[key] for key in sorted(by_key, key=resource_order))


def lives(state: State, documents: Documents, seen: Seen, snapshot: Snapshot) -> Lives:
    """Each resource's life, after the claim and the forget; impossible inputs raise."""
    observed = {key: observed_flat(o) for key, o in seen.items()}
    unrecorded = state.created_not_applied
    fresh = refreshed(state, observed, documents, unrecorded)
    after = replace(state, building={**state.building, **fresh})
    stated = {key for key, _ in documents.resources()}
    keys = (
        stated | seen.keys() | state.ids.keys() | state.pending | state.previous.keys()
    )
    located = {key: locate(key, snapshot, state.ids) for key in keys}
    guards = _renamed(guarded(after, observed, unrecorded), located, unrecorded)
    held = blocked(guards, documents)
    verdicts = {key: Guard.PASSES for key in unrecorded if key in after.building}
    verdicts |= {g.key: Guard.DIFFERS for g in held if g.needs is None}
    waiting = {g.key for g in held if g.needs is not None}
    by_key: dict[ResourceKey, Life] = {}
    refused: list[str] = []
    for key in sorted(keys, key=resource_order):
        facts = facts_of(
            key,
            state,
            documents,
            located[key],
            guard=verdicts.get(key, Guard.NONE),
            waits=key in waiting,
        )
        life = by_key[key] = possible(life_of(facts), key)
        if life in REFUSALS:
            refused.append(_refusal(life, key, located[key], state.ids[key]))
    return Lives(by_key, held, fresh, tuple(refused))
