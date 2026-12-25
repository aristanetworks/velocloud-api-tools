"""The two device settings writes of a run that moves rules from one VPN hub to another.

The first lists the old and new hubs; the second, after the rules, removes the old.
"""

from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import replace
from typing import NamedTuple

from pyvelo.core.json import ABSENT, Json, is_dict
from pyvelo.manage.changes import names_in
from pyvelo.manage.compare import FieldChange
from pyvelo.manage.flatten import FieldPath, Flat
from pyvelo.manage.state import with_changes
from pyvelo.manage.steps import HubSwap, Write


class _Use(NamedTuple):
    segment: str
    rule: FieldPath
    hub: str


def _uses(flat: Flat) -> Iterator[_Use]:
    """Each hub that a rule of *flat*, a profile, backhauls through."""
    for path, value in flat.leaves.items():
        match path:
            case ("segments", segment, "business_policy", _) if is_dict(value):
                action = value.get("action")
                hubs = action.get("backhaul_hubs") if is_dict(action) else None
            case ("segments", segment, "default_rules", _, "backhaul_hubs"):
                hubs = value
            case _:
                continue
        yield from (_Use(segment, path[:4], hub) for hub in names_in(hubs))


def _listed(leaves: Mapping[FieldPath, Json], segment: str, name: str) -> list[str]:
    return names_in(leaves.get(("segments", segment, "vpn", name)))


def without_backhaul(flat: Flat) -> dict[FieldPath, str]:
    """Why each rule of *flat* that uses a hub outside the backhaul list is wrong."""
    return {
        (*use.rule, "backhaul_hubs", use.hub): f"{use.hub} is not a backhaul hub"
        for use in _uses(flat)
        if use.hub not in _listed(flat.leaves, use.segment, "backhaul")
    }


def lost_in_use(
    before: Flat, after: Flat, disabled: Collection[tuple[str, str]]
) -> dict[FieldPath, str]:
    """Why each rule of *after* that uses a hub the run takes away is wrong.

    *disabled* holds each hub, after its segment, whose backhaul role a call takes.
    """

    def leaves(use: _Use, name: str) -> bool:
        return use.hub in _listed(before.leaves, use.segment, name) and (
            use.hub not in _listed(after.leaves, use.segment, name)
        )

    found = dict[FieldPath, str]()
    for use in _uses(after):
        if leaves(use, "hubs"):
            why = f"it still uses VPN hub {use.hub}, which the run drops"
        elif leaves(use, "backhaul") or (use.segment, use.hub) in disabled:
            why = (
                f"it still backhauls through VPN hub {use.hub}, which the run takes"
                " backhaul from"
            )
        else:
            continue
        found[*use.rule, "backhaul_hubs", use.hub] = f"{why}; change that rule first"
    return found


def in_two_writes(
    observed: Flat, writes: Sequence[Write], settings: Write
) -> tuple[Write, Write] | None:
    """*settings* as a write that keeps the hubs that rules move off, and the removal.

    *writes* are all of the profile's, from *observed*. None when no rule moves off a
    hub that *settings* takes from a list. A VPN turned off goes with the removal.
    """
    after = observed
    for write in writes:
        after = with_changes(after, write.changes)
    leaving = {(use.segment, use.hub) for use in {*_uses(observed)} - {*_uses(after)}}
    first, last = list[FieldChange](), list[FieldChange]()
    gone = dict[str, set[str]](hubs=set(), backhaul=set())
    off = {
        change.path[1]
        for change in settings.changes
        if change.path[2:] == ("vpn", "hubs") and change.desired is ABSENT
    }
    for change in settings.changes:
        match change.path:
            case ("segments", segment, "vpn", name):
                wanted = names_in(change.desired)
                kept = [
                    hub
                    for hub in names_in(change.observed)
                    if (segment, hub) in leaving and hub not in wanted
                ]
                if name in gone:
                    gone[name].update(kept)
                if segment in off:
                    last.append(change)
                    continue
            case _:
                kept, wanted = [], []
        if not kept:
            first.append(change)
            continue
        both: list[Json] = [*wanted, *kept]
        if both != change.observed:
            first.append(replace(change, desired=both))
        last.append(change)
    if not (first and last):
        return None
    hubs = tuple(sorted(gone["hubs"]))
    backhaul = tuple(sorted(gone["backhaul"] - gone["hubs"]))
    return (
        replace(settings, changes=tuple(first), swap=HubSwap("keeps", hubs, backhaul)),
        replace(
            settings,
            changes=tuple(last),
            swap=HubSwap("removes", hubs, backhaul),
            resent={},
        ),
    )
