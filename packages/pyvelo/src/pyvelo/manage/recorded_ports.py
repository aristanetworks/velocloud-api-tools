"""Routed ports whose state was recorded before every setting of a port was.

recorded early = recorded as routed, but without `advertise` and the settings that
came with it, so the state cannot tell who changed those.
"""

from typing import Final, TypeGuard

from pyvelo.core.json import ABSENT, Json, Value, is_dict
from pyvelo.manage.bindings.interface_rows import PortSettings
from pyvelo.manage.compare import (
    OUTSIDE,
    FieldChange,
    FieldOutcome,
    ResourceComparison,
)
from pyvelo.manage.flatten import FieldPath, Flat, Leaves, render_path
from pyvelo.manage.model import Resource
from pyvelo.manage.overlay import resource_of
from pyvelo.manage.ownership import Kind
from pyvelo.manage.plan import Plan
from pyvelo.manage.safety import ScheduleRefused

_SETTINGS: Final = PortSettings.__required_keys__
_UNSETTLED: Final = OUTSIDE | {FieldOutcome.APPLY}
_APPLY_ONCE: Final = (
    "recorded before pyvelo recorded every setting of a routed port; make its file"
    " state what the VCO holds and apply once first"
)


def _is_early(port: Value) -> TypeGuard[dict[str, Json]]:
    return is_dict(port) and port.get("mode") == "routed" and "advertise" not in port


def _with_advertise(leaves: Leaves) -> Leaves:
    whole = dict(leaves)
    for path, value in leaves.items():
        match path:
            case ("models", _, "interfaces", _) if _is_early(value):
                whole[path] = {**value, "advertise": False}
            case ("overrides", "interfaces", _, "mode") if value == "routed":
                _ = whole.setdefault((*path[:-1], "advertise"), False)
            case _:
                pass
    return whole


def recorded_resource(kind: Kind, flat: Flat) -> Resource:
    """The resource recorded as *flat*, for its references: not for its port settings.

    A port recorded early reads as not advertised.
    """
    return resource_of(kind, _with_advertise(flat.leaves))


def _early_port(change: FieldChange) -> FieldPath | None:
    match change.path:
        case ("models", _, "interfaces", _) if _is_early(change.previous):
            return change.path
        case ("overrides", "interfaces", _, setting) if (
            setting in _SETTINGS and change.previous is ABSENT
        ):
            return change.path[:-1]
        case _:
            return None


def early_problems(comparison: ResourceComparison) -> dict[FieldPath, str]:
    """Why each port recorded early whose settings do not agree cannot be written.

    They agree when the files state what the VCO holds; the run then records them.
    """
    new = {
        c.path[:-1]
        for c in comparison.changes
        if c.path[-1:] == ("role",) and c.previous is ABSENT
    }
    ports = (_early_port(c) for c in comparison.changes if c.outcome in _UNSETTLED)
    return {
        port: f"{comparison.key.label} {render_path(port)}: {_APPLY_ONCE}"
        for port in ports
        if port is not None and port not in new
    }


def check_recorded(plan: Plan) -> None:
    """Refuse *plan*, with `ScheduleRefused`, for each port `early_problems` finds."""
    if found := tuple(p for c in plan.resources for p in early_problems(c).values()):
        raise ScheduleRefused("refused", found)
