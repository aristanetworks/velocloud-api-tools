"""Routed ports whose state was recorded before every setting of a port was.

recorded early = recorded with a `role`, which ports stated before their mode was wan
or lan; it may lack `advertise` and the settings that came with it, so the state cannot
tell who changed those.
"""

from collections.abc import Collection
from typing import Final, TypeGuard

from pyvelo.core.json import ABSENT, Json, Value, is_dict
from pyvelo.manage.bindings.interface_rows import PortSettings
from pyvelo.manage.compare import (
    OUTSIDE,
    ROLL_BACK_OR_RESTORE,
    FieldChange,
    FieldOutcome,
    RefusalKind,
    ResourceComparison,
)
from pyvelo.manage.flatten import FieldPath, Flat, Leaves, render_path, within
from pyvelo.manage.model import Resource
from pyvelo.manage.model.edge_overrides import PORT_OVERRIDES
from pyvelo.manage.overlay import resource_of
from pyvelo.manage.ownership import Kind
from pyvelo.manage.plan import Plan
from pyvelo.manage.safety import ScheduleRefused

_PORT_SETTINGS: Final = PortSettings.__required_keys__
_UNSETTLED: Final = OUTSIDE | {FieldOutcome.APPLY}
_EARLY: Final = "recorded before pyvelo recorded every setting of a routed port"
_APPLY_ONCE: Final = (
    f"{_EARLY}; make its file state what the VCO holds and apply once first"
)
_RETIRED: Final = (
    f"{_EARLY}, so pyvelo cannot tell whether it changed in the VCO;"
    f" {ROLL_BACK_OR_RESTORE}"
)


def _is_early(port: Value) -> TypeGuard[dict[str, Json]]:
    return is_dict(port) and "role" in port


def _is_override_role(path: FieldPath) -> bool:
    return path[:2] == PORT_OVERRIDES and path[3:] == ("role",)


def _without_early_ports(leaves: Leaves) -> Leaves:
    """*leaves* with each port recorded early as a disabled one."""
    ports = {path for path, value in leaves.items() if _is_early(value)}
    overrides = {path[:-1] for path in leaves if _is_override_role(path)}
    kept = {p: v for p, v in leaves.items() if not within(p, ports | overrides)}
    disabled: dict[FieldPath, Json] = {
        **{port: {"mode": "disabled"} for port in ports},
        **{(*port, "mode"): "disabled" for port in overrides},
    }
    return kept | disabled


def recorded_resource(kind: Kind, flat: Flat) -> Resource:
    """The resource recorded as *flat*, for its references: not for its port settings.

    A port recorded early, which names no resource, reads as disabled.
    """
    return resource_of(kind, _without_early_ports(flat.leaves))


def _early_port(
    change: FieldChange, overrides: Collection[FieldPath]
) -> FieldPath | None:
    """The port recorded early, of *overrides* or a profile's, that *change* is on."""
    match change.path:
        case ("models", _, "interfaces", _) if _is_early(change.previous):
            return change.path
        case ("overrides", "interfaces", _, setting) if change.path[:-1] in overrides:
            unrecorded = setting in _PORT_SETTINGS and change.previous is ABSENT
            early = unrecorded or (setting == "mode" and change.previous == "routed")
            return change.path[:-1] if early else None
        case _:
            return None


def early_problems(comparison: ResourceComparison) -> dict[FieldPath, str]:
    """Why each port recorded early whose settings do not agree cannot be written.

    They agree when the files state what the VCO holds; the run then records them.
    """
    changes = comparison.changes
    overrides = {c.path[:-1] for c in changes if _is_override_role(c.path)}
    ports = (_early_port(c, overrides) for c in changes if c.outcome in _UNSETTLED)
    return {
        port: f"{comparison.key.label} {render_path(port)}: {_APPLY_ONCE}"
        for port in ports
        if port is not None
    }


def _problems(comparison: ResourceComparison) -> tuple[str, ...]:
    problems = tuple(early_problems(comparison).values())
    if problems and comparison.refusal is RefusalKind.RETIRED_CHANGED:
        return (f"{comparison.key.label}: {_RETIRED}",)
    if problems and comparison.refusal is RefusalKind.HELD_DELETE:
        return (f"{comparison.key.label}: {comparison.refusal}",)
    return problems


def check_recorded(plan: Plan) -> None:
    """Refuse *plan*, with `ScheduleRefused`, for each port `early_problems` finds.

    A retired resource is refused in one line, whatever the number of its ports.
    """
    if found := tuple(p for c in plan.resources for p in _problems(c)):
        raise ScheduleRefused("refused", found)
