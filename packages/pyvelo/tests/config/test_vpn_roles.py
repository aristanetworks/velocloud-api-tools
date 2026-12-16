import dataclasses
from collections.abc import Callable, Mapping
from typing import Any, Final

import pytest
from lab_stages import edited, snapshot
from pyvelo.config import operations as ops
from pyvelo.config.bindings.base import Names
from pyvelo.config.bindings.vpn_get import HUB_REF, hub_objects
from pyvelo.config.bindings.vpn_ops import RoleOperation, role_done
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.operations_roles import DisableBackhaul, EnableBackhaul, EnableHub
from pyvelo.config.read import observed_flat, read_snapshot
from pyvelo.config.schedule import schedule
from pyvelo.config.schedule_io import plan_from
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.steps import Call
from schedule_documents import DOCS, HUB_1, SPOKE

KEY: Final = (GLOBAL_SEGMENT, HUB_1.name)
ENABLE_HUB: Final = EnableHub(SPOKE, HUB_1, GLOBAL_SEGMENT)
ENABLE_BACKHAUL: Final = EnableBackhaul(SPOKE, HUB_1, GLOBAL_SEGMENT)
DISABLE_BACKHAUL: Final = DisableBackhaul(SPOKE, HUB_1, GLOBAL_SEGMENT)
NO_OBJECT: Final[dict[tuple[str, str], bool]] = {}
OBJECT: Final = {KEY: False}
WITH_BACKHAUL: Final = {KEY: True}


def spoke_objects(found: Snapshot) -> dict[tuple[str, str], bool]:
    return hub_objects(found.profiles[SPOKE.name], Names.of(found))


def spoke_edited(found: Snapshot, change: Callable[[Any], None]) -> Snapshot:
    wire = edited(found.profiles[SPOKE.name], change)
    return dataclasses.replace(found, profiles={**found.profiles, SPOKE.name: wire})


def vpn_off(found: Snapshot) -> Snapshot:
    def off(modules: Any) -> None:
        modules["deviceSettings"]["data"]["segments"][0]["vpn"]["enabled"] = False

    return spoke_edited(found, off)


def role_calls(found: Snapshot) -> list[ops.Operation]:
    seen = read_snapshot(found)
    recorded = {k: observed_flat(o) for k, o in seen.items() if k != SPOKE}
    steps = schedule(plan_from(DOCS, recorded, seen, (SPOKE,)), DOCS, seen).steps
    return [
        s.operation
        for s in steps
        if isinstance(s, Call) and isinstance(s.operation, EnableHub | EnableBackhaul)
    ]


@pytest.mark.parametrize(
    ("stage", "expected"),
    [
        ("07-spoke-profile-created", NO_OBJECT),
        ("08-hub-designated", OBJECT),
        ("09-backhaul", WITH_BACKHAUL),
    ],
)
def test_hub_objects_reads_the_listing_profiles_hub_object(
    stage: str, expected: Mapping[tuple[str, str], bool]
) -> None:
    assert spoke_objects(snapshot(stage)) == expected


def test_a_ref_row_without_its_service_is_no_hub_object() -> None:
    found = snapshot("08-hub-designated")
    settings: Any = found.profiles[SPOKE.name].modules["deviceSettings"]
    service = settings["refs"][HUB_REF]["logicalId"]
    services = tuple(s for s in found.services if s.get("logicalId") != service)
    assert len(services) == len(found.services) - 1
    assert spoke_objects(dataclasses.replace(found, services=services)) == {}


def test_a_hub_row_without_a_logical_id_is_not_a_hub_object() -> None:
    def unnamed(modules: Any) -> None:
        del modules["deviceSettings"]["refs"][HUB_REF]["logicalId"]

    assert spoke_objects(spoke_edited(snapshot("08-hub-designated"), unnamed)) == {}


def test_a_hub_whose_edgehub_object_exists_is_not_enabled_again() -> None:
    assert role_calls(vpn_off(snapshot("08-hub-designated"))) == [ENABLE_BACKHAUL]


def test_a_hub_whose_edgehub_object_has_the_backhaul_role_is_not_given_it_again() -> (
    None
):
    assert role_calls(vpn_off(snapshot("09-backhaul"))) == []


def test_a_hub_with_no_edgehub_object_is_enabled() -> None:
    assert role_calls(snapshot("07-spoke-profile-created")) == [
        ENABLE_HUB,
        ENABLE_BACKHAUL,
    ]


@pytest.mark.parametrize(
    ("op", "objects", "done"),
    [
        (ENABLE_HUB, NO_OBJECT, False),
        (ENABLE_HUB, OBJECT, True),
        (ENABLE_HUB, WITH_BACKHAUL, True),
        (ENABLE_BACKHAUL, NO_OBJECT, False),
        (ENABLE_BACKHAUL, OBJECT, False),
        (ENABLE_BACKHAUL, WITH_BACKHAUL, True),
        (DISABLE_BACKHAUL, NO_OBJECT, True),
        (DISABLE_BACKHAUL, OBJECT, True),
        (DISABLE_BACKHAUL, WITH_BACKHAUL, False),
    ],
)
def test_role_done(
    op: RoleOperation,
    objects: Mapping[tuple[str, str], bool],
    done: bool,  # noqa: FBT001 (parametrized flag)
) -> None:
    assert role_done(op, objects) is done
