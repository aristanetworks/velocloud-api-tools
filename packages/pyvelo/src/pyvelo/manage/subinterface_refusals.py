"""Business policy rules that a write would leave steering to no subinterface.

The VCO stores such a rule, and takes a used subinterface away, without a word.
Usable: enabled, on an enabled routed port that the write does not rebuild.
"""

from collections.abc import Iterator, Mapping
from typing import Final, NamedTuple

from pyvelo.core.json import whole
from pyvelo.manage.bindings.helpers import (
    as_object,
    module_data,
    named_row,
    rows_at,
    segment_name,
    stored_models,
)
from pyvelo.manage.bindings.policy_action_get import ROUTE_ACTIONS
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model.common import names_of
from pyvelo.manage.model.policy import DefaultRuleAction
from pyvelo.manage.model.profile import ModelSettings, Profile, Routed
from pyvelo.manage.snapshot import ProfileWire
from pyvelo.wire.routed_rows import ROLES, PortRole

type _Models = Mapping[str, ModelSettings]
type _Actions = Mapping[FieldPath, DefaultRuleAction]

_NO_MODELS: Final[_Models] = {}


class _Use(NamedTuple):
    """A rule and the subinterface it steers to."""

    rule: str
    port: str
    number: int


class _PortRow(NamedTuple):
    """A port that the profile stores as routed in *family*, and its subinterfaces."""

    family: str
    role: PortRole | None
    enabled: bool
    numbers: frozenset[int]


def _use(rule: str, action: DefaultRuleAction) -> _Use | None:
    port, number = action.steering.port, action.steering.subinterface
    return None if port is None or number is None else _Use(rule, port, number)


def _port_rows(wire: ProfileWire, port: str) -> Iterator[_PortRow]:
    for family, block in stored_models(wire).items():
        row = named_row(rows_at(block, "routedInterfaces"), port)
        if row is None:
            continue
        yield _PortRow(
            family,
            ROLES.get(row.get("wanOverlay")),
            row.get("disabled") is not True,
            frozenset(
                number
                for sub in rows_at(row, "subinterfaces")
                if sub.get("subinterfaceType") == "SUB_INTERFACE"
                and sub.get("disabled") is not True
                and (number := whole(sub.get("subinterfaceId"))) is not None
            ),
        )


def _usable(row: _PortRow, port: str, before: _Models, after: _Models) -> bool:
    """Whether *row*'s subinterfaces are usable once *after* is written."""
    if row.family not in before and row.family not in after:
        return row.enabled
    settings = after.get(row.family)
    interface = settings.interfaces.get(port) if settings else None
    return isinstance(interface, Routed) and row.role in {None, interface.role}


def _unwritten_uses(
    wire: ProfileWire, profile: Profile, *, rules_held: bool
) -> Iterator[_Use]:
    """Each use by a stored rule that the write leaves as it is and *profile* omits."""
    for entry in rows_at(module_data(wire, "QOS"), "segments"):
        segment = profile.segments.get(segment_name(entry))
        rows = rows_at(entry, "rules") if rules_held else []
        if rules_held or segment is None or segment.default_rules is None:
            rows += rows_at(entry, "defaults")
        for rule in rows:
            action = as_object(rule.get("action"))
            for route in (as_object(action.get(key)) for key in ROUTE_ACTIONS):
                port, number = (
                    route.get("interface"),
                    whole(route.get("subinterfaceId")),
                )
                if isinstance(port, str) and number is not None:
                    yield _Use(str(rule.get("name")), port, number)


def _lost(
    use: _Use, wire: ProfileWire, before: _Models, after: _Models
) -> Iterator[tuple[FieldPath, str]]:
    """Each family whose port change takes the subinterface of *use* out of use."""
    for row in _port_rows(wire, use.port):
        if not row.enabled or use.number not in row.numbers:
            continue
        if not _usable(row, use.port, before, after):
            at = ("models", row.family)
            yield (
                (*at, "interfaces", use.port) if row.family in after else ("models",),
                (
                    f"this takes subinterface {use.number} of {use.port} out of use;"
                    f' business policy rule "{use.rule}" steers to it'
                ),
            )


def _missing(
    use: _Use, wire: ProfileWire | None, before: _Models, after: _Models
) -> str | None:
    """Why a rule that is new or changed cannot make *use*, if it cannot."""
    rows = [] if wire is None else list(_port_rows(wire, use.port))
    usable = {
        number
        for row in rows
        if _usable(row, use.port, before, after)
        for number in row.numbers
    }
    if use.number in usable:
        return None
    if any(use.number in row.numbers for row in rows):
        return (
            f"the profile's {use.port} is disabled, switched or changes role, so its"
            f" subinterface {use.number} is not usable"
        )
    known = names_of([str(number) for number in sorted(usable)])
    return (
        f"{use.port} has no enabled subinterface {use.number}; add it in the VCO"
        f" first, or name one of: {known}"
    )


def subinterface_problems(  # noqa: PLR0913 (the profile, as read and as written)
    profile: Profile,
    before: Profile | None,
    wire: ProfileWire | None,
    *,
    actions: _Actions,
    actions_before: _Actions,
    ports_held: bool,
    rules_held: bool,
) -> Iterator[tuple[FieldPath, str]]:
    """Each subinterface that a rule steers to and could not use after the write.

    *ports_held* and *rules_held*: the ports, or the rules, are not written.
    """
    was = before.models if before and not ports_held else _NO_MODELS
    now = _NO_MODELS if ports_held else profile.models
    uses: list[_Use] = []
    for path, action in actions.items():
        if rules_held or (use := _use(str(path[3]), action)) is None:
            continue
        uses.append(use)
        if action != actions_before.get(path) and (
            why := _missing(use, wire, was, now)
        ):
            yield (*path, "steering", "subinterface"), why
            _ = uses.pop()
    if wire is not None and not ports_held:
        uses += _unwritten_uses(wire, profile, rules_held=rules_held)
        for use in dict.fromkeys(uses):
            yield from _lost(use, wire, was, now)
