"""Subinterfaces that a write would delete, or take from a rule that steers to one.

The VCO does both without a word, and stores a rule that steers to none.
Usable: enabled, on an enabled routed port.
"""

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import NamedTuple

from pyvelo.core.json import Json, dig, whole
from pyvelo.manage.bindings.helpers import (
    as_object,
    module_data,
    named_row,
    rows_at,
    stored_models,
)
from pyvelo.manage.bindings.hub_use import policy_rows
from pyvelo.manage.bindings.interfaces_put import SWITCHED
from pyvelo.manage.bindings.policy_action_get import ROUTE_ACTIONS
from pyvelo.manage.bindings.switched_rows import is_access_row
from pyvelo.manage.flatten import FieldPath, starts_with
from pyvelo.manage.model.common import names_of
from pyvelo.manage.model.profile import SWITCHED_MODES
from pyvelo.manage.snapshot import ProfileWire
from pyvelo.wire.families import ports

type _Leaves = Mapping[FieldPath, Json]


class _Use(NamedTuple):
    """A rule and the subinterface it steers to."""

    rule: str
    port: str
    number: int


class PortRow(NamedTuple):
    """A port that the profile stores as routed in *family*, and its subinterfaces."""

    family: str
    port: str
    enabled: bool
    stored: tuple[int, ...]
    usable: frozenset[int]

    @property
    def path(self) -> FieldPath:
        """The path of the port's setting in the profile."""
        return ("models", self.family, "interfaces", self.port)


@dataclass(frozen=True)
class ProfileWrite:
    """A profile's settings in the VCO, before and after a run writes its changes."""

    wire: ProfileWire | None
    """The profile as stored; None for one the run creates."""
    before: _Leaves
    after: _Leaves
    ports_held: bool
    """Whether the run leaves the ports as stored."""
    rules_held: bool
    """Whether the run leaves the business policy as stored."""

    def mode(self, row: PortRow) -> Json:
        """The mode of *row*'s port after the run, or None if the run removes it."""
        if not self._changes_ports(row.family):
            return "routed" if row.enabled else "disabled"
        return self._written_mode(row.family, row.port)

    def is_switched(self, family: str, port: str) -> bool:
        """Whether *port* of *family* is stored as switched after the run.

        Disabling a port keeps how it is stored.
        """
        written = self._changes_ports(family)
        if written and (mode := self._written_mode(family, port)) != "disabled":
            return mode in SWITCHED_MODES
        if self.wire is None:
            return any(p.name == port and p.mode == "SWITCHED" for p in ports(family))
        block = stored_models(self.wire).get(family)
        return named_row(rows_at(block, *SWITCHED), port) is not None

    def is_access(self, family: str, port: str) -> bool:
        """Whether *port* of *family* is an enabled access port after the run."""
        if self._changes_ports(family):
            return self._written_mode(family, port) == "access"
        block = {} if self.wire is None else stored_models(self.wire).get(family)
        return is_access_row(named_row(rows_at(block, *SWITCHED), port))

    def _written_mode(self, family: str, port: str) -> Json:
        """The mode the run's settings give *port*, or None without the port."""
        leaf = self.after.get(("models", family, "interfaces", port))
        return as_object(leaf).get("mode")

    def _changes_ports(self, family: str) -> bool:
        """Whether the ports of *family* are read and written, not left as stored."""
        leaves = () if self.ports_held else (*self.before, *self.after)
        return any(starts_with(path, ("models", family)) for path in leaves)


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


def _uses(leaves: _Leaves) -> dict[FieldPath, _Use]:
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


def _missing(use: _Use, write: ProfileWrite) -> str | None:
    """Why *use* finds no subinterface after *write*, if it does not."""
    rows = list(_port_rows(write.wire, use.port))
    usable = {n for row in rows if write.mode(row) == "routed" for n in row.usable}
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


def _taken(use: _Use, write: ProfileWrite) -> Iterator[tuple[FieldPath, str]]:
    """Each family whose port change takes the subinterface of *use* out of use."""
    for row in _port_rows(write.wire, use.port):
        if not row.enabled or use.number not in row.usable:
            continue
        if (mode := write.mode(row)) == "routed":
            continue
        yield (
            ("models",) if mode is None else row.path,
            (
                f"this takes subinterface {use.number} of {use.port} out of use;"
                f' business policy rule "{use.rule}" steers to it'
            ),
        )


def made_switched(write: ProfileWrite) -> Iterator[PortRow]:
    """Each stored routed port that *write* makes switched."""
    for row in _port_rows(write.wire):
        if write.mode(row) in SWITCHED_MODES:
            yield row


def deleted_by_switching(holder: str, numbers: Iterable[int]) -> str:
    """Why a port cannot be made switched: *holder* has the subinterfaces *numbers*."""
    return (
        f"a switched port has no subinterfaces, and {holder}"
        f" {names_of(map(str, numbers))}; delete them in the VCO first"
    )


def _deleted(write: ProfileWrite) -> Iterator[tuple[FieldPath, str]]:
    """Each port made switched that has subinterfaces; not those of a removed family."""
    for row in made_switched(write):
        if row.stored:
            yield row.path, deleted_by_switching(f"{row.port} has", row.stored)


def subinterface_problems(write: ProfileWrite) -> Iterator[tuple[FieldPath, str]]:
    """Each subinterface that *write* deletes, or leaves a rule steering to in vain."""
    yield from _deleted(write)
    kept: list[_Use] = []
    if write.rules_held:
        kept += [] if write.wire is None else _stored_uses(write.wire)
    else:
        had = _uses(write.before)
        for path, use in _uses(write.after).items():
            why = None if had.get(path) == use else _missing(use, write)
            if why is None:
                kept.append(use)
            else:
                yield path, why
    for use in dict.fromkeys(kept):
        yield from _taken(use, write)
