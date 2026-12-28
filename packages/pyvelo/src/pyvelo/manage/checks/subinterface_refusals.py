"""Subinterfaces that a write would delete, or take from a rule that steers to one.

The VCO does both without a word, and stores a rule that steers to none.
Usable: enabled, on an enabled routed port.
"""

from collections.abc import Iterable, Iterator
from typing import NamedTuple

from pyvelo.core.json import dig, whole
from pyvelo.manage.bindings.helpers import (
    as_object,
    module_data,
    named_row,
    rows_at,
    stored_models,
)
from pyvelo.manage.bindings.hub_use import policy_rows
from pyvelo.manage.bindings.policy_action_get import ROUTE_ACTIONS
from pyvelo.manage.checks.after_run import Leaves, PortRow, ProfileAfter
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model.common import names_of
from pyvelo.manage.model.profile import SWITCHED_MODES
from pyvelo.manage.snapshot import ProfileWire


class _Use(NamedTuple):
    """A rule and the subinterface it steers to."""

    rule: str
    port: str
    number: int


def _port_rows(wire: ProfileWire | None, port: str | None = None) -> Iterator[PortRow]:
    """Each stored routed row of *port*, or of every port."""
    if wire is None:
        return
    for family, block in stored_models(wire).items():
        rows = rows_at(block, "routedInterfaces")
        named = rows if port is None else [named_row(rows, port)]
        for row in named:
            if row is None or not isinstance(name := row.get("name"), str):
                continue
            subs = {
                number: sub
                for sub in rows_at(row, "subinterfaces")
                if (number := whole(sub.get("subinterfaceId"))) is not None
            }
            yield PortRow(
                family,
                name,
                row.get("disabled") is not True,
                tuple(sorted(subs)),
                frozenset(
                    number
                    for number, sub in subs.items()
                    if sub.get("subinterfaceType") == "SUB_INTERFACE"
                    and sub.get("disabled") is not True
                ),
            )


def _uses(leaves: Leaves) -> dict[FieldPath, _Use]:
    """Each rule's use of a subinterface in *leaves*, by the path of its steering.

    A leaf is a whole business policy rule, but one setting of a default rule.
    """
    found: dict[FieldPath, _Use] = {}
    for path, value in leaves.items():
        match path:
            case ("segments", _, "business_policy", rule):
                at = (*path, "action", "steering")
                steering = as_object(dig(value, "action", "steering"))
                port, number = steering.get("port"), steering.get("subinterface")
            case ("segments", _, "default_rules", rule, "steering", "subinterface"):
                at = path[:-1]
                port, number = leaves.get((*at, "port")), value
            case _:
                continue
        if isinstance(port, str) and (number := whole(number)) is not None:
            found[*at, "subinterface"] = _Use(rule, port, number)
    return found


def _stored_uses(wire: ProfileWire) -> Iterator[_Use]:
    """Each use of a subinterface by a stored rule, readable or not."""
    for segment in rows_at(module_data(wire, "QOS"), "segments"):
        for rule in policy_rows(segment):
            action = as_object(rule.get("action"))
            for route in (as_object(action.get(key)) for key in ROUTE_ACTIONS):
                port = route.get("interface")
                number = whole(route.get("subinterfaceId"))
                if isinstance(port, str) and number is not None:
                    yield _Use(str(rule.get("name")), port, number)


def _missing(use: _Use, profile: ProfileAfter) -> str | None:
    """Why *use* finds no subinterface in *profile* after the run, if it does not."""
    rows = list(_port_rows(profile.wire, use.port))
    usable = {n for row in rows if profile.mode(row) == "routed" for n in row.usable}
    if use.number in usable:
        return None
    if any(use.number in row.usable for row in rows):
        return (
            f"{use.port} is not an enabled routed port of the profile, so its"
            f" subinterface {use.number} is not usable"
        )
    known = names_of(map(str, sorted(usable)))
    return (
        f"{use.port} has no enabled subinterface {use.number}; add it in the VCO"
        f" first, or name one of: {known}"
    )


def _taken(use: _Use, profile: ProfileAfter) -> Iterator[tuple[FieldPath, str]]:
    """Each family whose port change takes the subinterface of *use* out of use."""
    for row in _port_rows(profile.wire, use.port):
        if not row.enabled or use.number not in row.usable:
            continue
        if (mode := profile.mode(row)) == "routed":
            continue
        yield (
            ("models",) if mode is None else row.path,
            (
                f"this takes subinterface {use.number} of {use.port} out of use;"
                f' business policy rule "{use.rule}" steers to it'
            ),
        )


def made_switched(profile: ProfileAfter) -> Iterator[PortRow]:
    """Each stored routed port that the run makes switched on *profile*."""
    for row in _port_rows(profile.wire):
        if profile.mode(row) in SWITCHED_MODES:
            yield row


def deleted_by_switching(holder: str, numbers: Iterable[int]) -> str:
    """Why a port cannot be made switched: *holder* has the subinterfaces *numbers*."""
    return (
        f"a switched port has no subinterfaces, and {holder}"
        f" {names_of(map(str, numbers))}; delete them in the VCO first"
    )


def _deleted(profile: ProfileAfter) -> Iterator[tuple[FieldPath, str]]:
    """Each port made switched that has subinterfaces; not those of a removed family."""
    for row in made_switched(profile):
        if row.stored:
            yield row.path, deleted_by_switching(f"{row.port} has", row.stored)


def subinterface_problems(profile: ProfileAfter) -> Iterator[tuple[FieldPath, str]]:
    """Each subinterface the run deletes, or leaves a rule steering to in vain."""
    yield from _deleted(profile)
    kept: list[_Use] = []
    if profile.rules_held:
        kept += [] if profile.wire is None else _stored_uses(profile.wire)
    else:
        had = _uses(profile.before)
        for path, use in _uses(profile.after).items():
            why = None if had.get(path) == use else _missing(use, profile)
            if why is None:
                kept.append(use)
            else:
                yield path, why
    for use in dict.fromkeys(kept):
        yield from _taken(use, profile)
