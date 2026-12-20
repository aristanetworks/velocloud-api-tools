"""Stable partial ordering of a single stored list."""

from bisect import bisect_left
from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
from itertools import pairwise
from typing import Literal

from pyvelo.config.compiler.claims import (
    Claim,
    Contains,
    ExactMembers,
    Excludes,
    First,
    Last,
    Order,
    Precedes,
)
from pyvelo.config.compiler.compose import position_matches, position_members
from pyvelo.config.compiler.keys import Member


@dataclass(frozen=True, slots=True)
class Move:
    """A change outside the stable longest common subsequence."""

    member: Member
    kind: Literal["insert", "remove", "move"]


@dataclass(frozen=True, slots=True)
class Ordered:
    """Resulting local order and minimal edit diagnostics."""

    keys: tuple[Member, ...]
    moves: tuple[Move, ...]


@dataclass(frozen=True, slots=True)
class OrderConflict:
    """A placement needs correction before a list can be proposed."""

    reason: Literal["cycle", "missing_anchor", "ambiguous", "membership", "scope"]


def _ordered(old: tuple[Member, ...], new: tuple[Member, ...]) -> Ordered:
    index = {key: i for i, key in enumerate(old)}
    tails: list[int] = []
    previous: dict[Member, Member] = {}
    for key in new:
        if key not in index:
            continue
        rank = index[key]
        place = bisect_left(tails, rank)
        if place:
            previous[key] = old[tails[place - 1]]
        tails[place : place + 1] = [rank]
    stable: set[Member] = set()
    if tails:
        last: Member | None = old[tails[-1]]
        while last is not None:
            stable.add(last)
            last = previous.get(last)
    retained = set(new)
    return Ordered(
        new,
        (
            *(Move(key, "remove") for key in old if key not in retained),
            *(
                Move(key, "move" if key in index else "insert")
                for key in new
                if key not in stable
            ),
        ),
    )


type _Edges = dict[Member, set[Member]]


def _edges(
    keys: set[Member], existing: tuple[Member, ...], positions: tuple[Order, ...]
) -> _Edges:
    predecessors: _Edges = {key: set() for key in keys}
    moved: set[Member] = set()
    old = set(existing)
    for constraint in positions:
        match constraint:
            case First(key):
                moved.add(key)
                for other in keys - {key}:
                    predecessors[other].add(key)
            case Last(key):
                moved.add(key)
                predecessors[key].update(keys - {key})
            case Precedes(left, right):
                predecessors[right].add(left)
                if constraint.move_after is not True and (right in old or left in old):
                    moved.add(left)
                if constraint.move_after is not False:
                    moved.add(right)
    fixed = keys - moved
    for left, right in pairwise(k for k in existing if k in fixed):
        predecessors[right].add(left)
    return predecessors


def _ranks(
    existing: tuple[Member, ...], edges: _Edges, anchors: _Edges
) -> dict[Member, int]:
    sequence = tuple(TopologicalSorter(edges).static_order())
    ranks = {key: i * 2 for i, key in enumerate(existing)}
    for key in sequence:
        if key not in ranks:
            ranks[key] = max((ranks[p] | 1 for p in anchors[key]), default=-1)
    latest: dict[Member, int] = {}
    for key in reversed(sequence):
        for parent in anchors[key]:
            if ranks[parent] == -1:
                upper = latest.get(key, ranks[key])
                limit = upper if upper % 2 else upper - 1
                latest[parent] = min(limit, latest.get(parent, limit))
    ranks.update(latest)
    return ranks


def _sort(
    existing: tuple[Member, ...], edges: _Edges, anchors: _Edges, *, refine: bool = True
) -> Ordered | OrderConflict:
    try:
        ranks = _ranks(existing, edges, anchors)
    except CycleError:
        return OrderConflict("cycle")
    sorter = TopologicalSorter(edges)
    sorter.prepare()
    ready: set[Member] = set()
    keys: list[Member] = []
    while sorter.is_active():
        ready.update(sorter.get_ready())
        key = min(ready, key=ranks.__getitem__)
        if any(ranks[k] == ranks[key] and k != key for k in ready):
            return OrderConflict("ambiguous")
        keys.append(key)
        ready.remove(key)
        sorter.done(key)
    if refine:
        old = set(existing)
        final = tuple(k for k in keys if k in old)
        if final != tuple(k for k in existing if k in edges):
            refined = _sort(final, edges, anchors, refine=False)
            if isinstance(refined, OrderConflict):
                return refined
            return _ordered(existing, refined.keys)
    return _ordered(existing, tuple(keys))


def order(
    existing: tuple[Member, ...], constraints: tuple[Claim, ...]
) -> Ordered | OrderConflict:
    """Keep untouched survivors in order and place insertions beside their anchors."""
    if len({(c.address.owner, c.address.path) for c in constraints}) > 1:
        return OrderConflict("scope")
    predicates = tuple(c.predicate for c in constraints)
    include = {
        p.member
        for p in predicates
        if isinstance(p, Contains) and isinstance(p.member, Member)
    }
    remove = {
        p.member
        for p in predicates
        if isinstance(p, Excludes) and isinstance(p.member, Member)
    }
    exact = {p.members for p in predicates if isinstance(p, ExactMembers)}
    positions = tuple(p for p in predicates if isinstance(p, (First, Last, Precedes)))
    if len(set(existing)) != len(existing) or len(exact) > 1 or include & remove:
        return OrderConflict("membership")
    if exact:
        members = exact.pop()
        keys = tuple(k for k in members if isinstance(k, Member))
        index = {k: i for i, k in enumerate(keys)}
        if (
            len(index) != len(members)
            or not include <= index.keys()
            or remove & index.keys()
            or not all(position_matches(p, index) for p in positions)
        ):
            return OrderConflict("membership")
        return _ordered(existing, keys)
    return _partial(existing, (set(existing) | include) - remove, positions)


def _partial(
    existing: tuple[Member, ...], survivors: set[Member], positions: tuple[Order, ...]
) -> Ordered | OrderConflict:
    mentioned = {m for p in positions for m in position_members(p)}
    if mentioned - survivors:
        return OrderConflict("missing_anchor")
    if len(survivors) > 1 and survivors - set(existing) - mentioned:
        return OrderConflict("ambiguous")
    edges = _edges(survivors, existing, positions)
    anchors: _Edges = {key: set() for key in survivors}
    fixed = set(existing) & survivors
    for position in positions:
        if isinstance(position, Precedes):
            anchors[position.after].add(position.before)
        else:
            fixed.add(position.member)
    if survivors.intersection(existing) and _unanchored(anchors, fixed):
        return OrderConflict("ambiguous")
    return _sort(existing, edges, anchors)


def _unanchored(edges: _Edges, fixed: set[Member]) -> bool:
    links = {m: set(parents) for m, parents in edges.items()}
    for key, parents in edges.items():
        for parent in parents:
            links[parent].add(key)
    ready = list(fixed)
    while ready:
        ready.extend(links.pop(ready.pop(), ()))
    return bool(links)
