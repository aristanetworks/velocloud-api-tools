import copy
import itertools
from typing import Any, Final

import pytest
from lab_stages import edited, profile_at, readable, rule_step
from put_context import desired_at
from pyvelo.manage.bindings.policy_action_get import Place, read_action
from pyvelo.manage.bindings.policy_action_put import write_action
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.policy import Scope
from pyvelo.manage.snapshot import ProfileWire
from wire_approx import differences

STAGE: Final = "30-default-rules-saved"
STEPS: Final = (
    "00-baseline",
    "01-direct",
    "02-backhaul",
    "03-multipath",
    "04-steer-public-wired-preferred",
    "05-steer-preferred-ec",
    "06-steer-mandatory",
    "07-steer-available-and-bc-rt-ec",
    "08-steer-interface",
    "09-scope-edge",
)
HUB_ENTRY: Final = {
    "edgeId": 7590,
    "edgeLogicalId": "492a67e5-ba42-5b39-b989-7307e2761e1f",
    "logicalId": "6af6f14a-a252-5673-a8df-674443f70b9c",
    "name": "ut1-hub-1",
    "type": "edgeHub",
}


def stepped(step: str) -> ProfileWire:
    def change(modules: Any) -> None:
        modules["QOS"]["data"] = rule_step(step)

    return edited(profile_at(STAGE)[0], change)


def place(wire: ProfileWire, *, conditional: bool | None = None) -> Place:
    settings: Any = wire.modules["deviceSettings"]["data"]
    stated = settings["segments"][0]["vpn"]["conditionalBackhaul"]
    return Place(wire, GLOBAL_SEGMENT, stated if conditional is None else conditional)


def segment(wire: ProfileWire) -> Any:
    data: Any = wire.modules["QOS"]["data"]
    return data["segments"][0]


def critical_app(wire: ProfileWire) -> Any:
    return next(r for r in segment(wire)["rules"] if r["name"] == "critical-app")[
        "action"
    ]


def written(action: Any, source: Any, where: Place, scope: Scope | None = None) -> Any:
    names = profile_at(STAGE)[1]
    stated_scope, parts = readable(read_action("rule", source, names, where))
    found = copy.deepcopy(action)
    write_action(found, scope or stated_scope, parts, where, desired_at(STAGE))
    return found


@pytest.mark.parametrize(
    ("before", "after"), list(itertools.pairwise(STEPS)), ids=STEPS[1:]
)
def test_action_writer_reproduces_each_rule_step(before: str, after: str) -> None:
    old, new = stepped(before), stepped(after)
    expected = critical_app(new)
    assert differences(expected, written(critical_app(old), expected, place(old))) == []


def test_backhaul_route_lists_hub_service_entries() -> None:
    old, new = stepped("01-direct"), stepped("02-backhaul")
    found = written(critical_app(old), critical_app(new), place(old))
    assert found["edge2CloudRouteAction"]["routeCfg"] == {
        "backhaulEdges": [HUB_ENTRY],
        "backhaulEdgesAutoSelection": False,
        "bypassGateway": False,
        "type": "edge",
    }


def test_conditional_backhaul_flag_follows_the_segment() -> None:
    wire = stepped("00-baseline")
    action = critical_app(wire)

    def flag(*, conditional: bool, scope: Scope) -> object:
        where = place(wire, conditional=conditional)
        return written(action, action, where, scope)["allowConditionalBh"]

    assert flag(conditional=True, scope="any") is True
    assert flag(conditional=False, scope="any") is False
    assert flag(conditional=True, scope="edge") is False


def test_unchanged_parts_leave_the_action_unchanged() -> None:
    wire = profile_at(STAGE)[0]
    rows = [*segment(wire)["rules"], *segment(wire)["defaults"]]
    changed = [
        row["name"]
        for row in rows
        if written(row["action"], row["action"], place(wire)) != row["action"]
    ]
    assert rows
    assert changed == []
