from typing import Final

import pytest
from capture_export import EDGE_NAME, PROFILE_NAME, RENAMED, UI_EDIT_STAGES
from json_strings import object_at
from lab_stages import LAB, snapshot, stage_json
from pyvelo.config.compare import (
    Action,
    FieldChange,
    FieldOutcome,
    ResourceComparison,
    compare_resource,
)
from pyvelo.config.identity import followed
from pyvelo.config.life import Life
from pyvelo.config.model import ResourceKey
from pyvelo.config.read import Observation, observed_flat, read_snapshot
from pyvelo.config.snapshot import vco_id
from pyvelo.core.json import Json

FIXTURE: Final = LAB / "runs" / "ui-edits"
BEFORE, ADDRESS_EDITED, PROFILE_RENAMED = UI_EDIT_STAGES.values()
EDGE: Final = ResourceKey("Edge", EDGE_NAME)
PROFILE: Final = ResourceKey("Profile", PROFILE_NAME)
FIRST: Final = snapshot(BEFORE, FIXTURE)
IDS: Final = {
    EDGE: vco_id(FIRST.edges[EDGE.name].record),
    PROFILE: vco_id(FIRST.profiles[PROFILE.name].record),
}


def read(stage: str) -> dict[ResourceKey, Observation]:
    return read_snapshot(followed(snapshot(stage, FIXTURE), IDS))


def drift(
    key: ResourceKey, before: Observation, after: Observation, life: Life
) -> ResourceComparison:
    recorded = observed_flat(before)
    return compare_resource(
        key,
        recorded,
        recorded,
        observed_flat(after),
        engine_created=True,
        life=life,
        held=after.held,
    )


def edge_modules(stage: str) -> dict[str, Json]:
    return object_at(stage_json(stage, FIXTURE), "edges", EDGE.name, "modules")


def device_data(stage: str) -> dict[str, Json]:
    return object_at(edge_modules(stage), "deviceSettings", "data")


def test_the_ui_edge_save_writes_filler_beside_the_address() -> None:
    before, after = device_data(BEFORE), device_data(ADDRESS_EDITED)
    changed = {k for k in before.keys() | after.keys() if before.get(k) != after.get(k)}
    assert changed == {"autoSimSwitchover", "ha", "lan", "segments"}
    assert object_at(before, "lan")["visibility"] == {"mode": "MAC", "override": False}
    assert "visibility" not in object_at(after, "lan")
    assert set(edge_modules(ADDRESS_EDITED)) - set(edge_modules(BEFORE)) == {
        "analyticsSettings"
    }


def test_a_ui_vlan_address_edit_reads_as_that_address_alone() -> None:
    before, after = read(BEFORE), read(ADDRESS_EDITED)
    assert before.keys() == after.keys() == {EDGE, PROFILE}
    assert [o.held for o in (*before.values(), *after.values())] == [{}] * 4
    assert drift(EDGE, before[EDGE], after[EDGE], Life.RECORDED) == ResourceComparison(
        EDGE,
        Action.DRIFT,
        (
            FieldChange(
                ("vlans", "corp", "address"),
                FieldOutcome.DRIFT,
                "10.121.10.1/24",
                "10.121.10.1/24",
                "10.121.10.5/24",
            ),
        ),
        Life.RECORDED,
    )
    assert drift(PROFILE, before[PROFILE], after[PROFILE], Life.RECORDED).changes == ()


def test_a_ui_profile_rename_reads_as_the_name_alone() -> None:
    before, after = read(ADDRESS_EDITED), read(PROFILE_RENAMED)
    assert [after[key].held for key in (EDGE, PROFILE)] == [{}, {}]
    edge = drift(EDGE, before[EDGE], after[EDGE], Life.RECORDED)
    assert {change.path for change in edge.changes} <= {("profile",)}
    assert drift(
        PROFILE, before[PROFILE], after[PROFILE], Life.RENAMED
    ) == ResourceComparison(
        PROFILE,
        Action.DRIFT,
        (
            FieldChange(
                ("name",),
                FieldOutcome.DRIFT,
                PROFILE.name,
                PROFILE.name,
                PROFILE.name + RENAMED,
            ),
        ),
        Life.RENAMED,
    )


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="renamed objects are not yet read under the recorded name",
)
def test_an_edge_on_a_ui_renamed_profile_reads_no_drift() -> None:
    before, after = read(ADDRESS_EDITED), read(PROFILE_RENAMED)
    assert drift(EDGE, before[EDGE], after[EDGE], Life.RECORDED).changes == ()
