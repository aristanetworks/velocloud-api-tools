"""Each resource's life in one run, worked out once from the store, files and VCO.

located = where a resource's object is: under its name, renamed, replaced, missing.
"""

from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace

from pyvelo.manage.compare import RefusalKind
from pyvelo.manage.guard import Guarded, blocked, guarded, refreshed
from pyvelo.manage.identity import (
    Found,
    Located,
    Missing,
    Renamed,
    Replaced,
    locate_all,
)
from pyvelo.manage.life import Life
from pyvelo.manage.lifecycle import (
    REFUSING,
    Facts,
    Guard,
    Line,
    Read,
    Refusal,
    life_of,
    possible,
)
from pyvelo.manage.load import Documents, StatedRename
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import NAME
from pyvelo.manage.plan import resource_order
from pyvelo.manage.read import Seen, observed_flats
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.state import Building, State


def _read_of(located: Located) -> Read:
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


@dataclass(frozen=True)
class NameTaken:
    """A resource the files state under a name a recorded object shows in the VCO."""

    key: ResourceKey
    holder: ResourceKey
    """The recorded resource whose object the VCO shows under *key*'s name."""
    number: int
    """The VCO ID on the holder's ID line."""
    outside: bool
    """Whether the VCO rename was made outside the run, not by the files' rename."""

    def render(self) -> str:
        """The refusal as the run prints it."""
        if not self.outside:
            return f"refused: {self.key.label}: {RefusalKind.NOT_OURS}"
        return (
            f"{self.key.label}: the VCO shows {self.holder.label} (ID {self.number})"
            f" under this name; undo its rename in the VCO, or rename {self.key.name}"
            " in the files"
        )


def _names_taken(
    documents: Documents,
    located: Mapping[ResourceKey, Located],
    ids: Mapping[ResourceKey, int],
) -> Iterator[NameTaken]:
    holders = {
        ResourceKey(key.kind, found.new): key
        for key, found in located.items()
        if isinstance(found, Renamed)
    }
    renames = set(documents.renames())
    for key in sorted((k for k, _ in documents.resources()), key=resource_order):
        if key not in ids and (holder := holders.get(key)) is not None:
            outside = StatedRename(holder, key) not in renames
            yield NameTaken(key, holder, ids[holder], outside)


@dataclass(frozen=True)
class Lives:
    """Every resource's life in one run, the guard's findings, readings and refusals."""

    by_key: Mapping[ResourceKey, Life]
    compared: Mapping[ResourceKey, Life]
    """Each life as the plan compares it: with no guard verdict and no wait."""
    guarded: tuple[Guarded, ...]
    """Resources being built and changed outside the run, and those waiting on them."""
    fresh: Mapping[ResourceKey, Building]
    refused: tuple[Refusal | NameTaken, ...]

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
        read=_read_of(located),
        line=Line.ID if key in state.ids else line,
        recorded=key in state.previous,
        unfinished=key in state.unfinished,
        guard=guard,
        waits=waits,
    )


def _renamed(
    guards: Sequence[Guarded],
    located: Mapping[ResourceKey, Located],
    unfinished: Collection[ResourceKey],
) -> tuple[Guarded, ...]:
    by_key = {g.key: g for g in guards}
    for key in unfinished:
        if isinstance(found := located.get(key), Renamed):
            guard = by_key.get(key, Guarded(key, (NAME,)))
            by_key[key] = replace(guard, renamed_to=found.new)
    return tuple(by_key[key] for key in sorted(by_key, key=resource_order))


def lives(state: State, documents: Documents, seen: Seen, snapshot: Snapshot) -> Lives:
    """Each resource's life, after the claim and the forget; impossible inputs raise."""
    observed = observed_flats(seen)
    fresh = refreshed(state, observed, documents, state.unfinished)
    after = replace(state, building={**state.building, **fresh})
    stated = {key for key, _ in documents.resources()}
    keys = (
        stated | seen.keys() | state.ids.keys() | state.pending | state.previous.keys()
    )
    located = locate_all(keys, snapshot, state.ids)
    guards = _renamed(
        guarded(after, observed, state.unfinished), located, state.unfinished
    )
    held = blocked(guards, documents)
    verdicts = {key: Guard.PASSES for key in state.unfinished if key in after.building}
    verdicts |= {g.key: Guard.DIFFERS for g in held if g.needs is None}
    waiting = {g.key for g in held if g.needs is not None}
    by_key: dict[ResourceKey, Life] = {}
    compared: dict[ResourceKey, Life] = {}
    refused: list[Refusal | NameTaken] = [*_names_taken(documents, located, state.ids)]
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
        plain = replace(facts, guard=Guard.NONE, waits=False)
        compared[key] = possible(life_of(plain), key)
        if life in REFUSING:
            found = located[key]
            number = found.found if isinstance(found, Replaced) else None
            refused.append(Refusal(key, life, state.ids[key], number))
    return Lives(by_key, compared, held, fresh, tuple(refused))
