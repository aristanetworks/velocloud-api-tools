import copy
from typing import Any, Final, cast

import pytest
from pydantic import ValidationError
from pyvelo.client.models.configuration.device_settings.segment import DeviceSegment
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.document import Context
from pyvelo.engine.paths import FieldStep
from pyvelo.engine.places import Scope
from ui_bases import ui_profile, ui_segment_entry

PROFILE_DS: Final = Context(scope=Scope("profile", "deviceSettings"))
GLOBAL_SEGMENT: Final = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}
ORC: Final = {
    "enabled": False,
    "networkPrefixV4Enabled": False,
    "networkPrefixV6Enabled": False,
    "community": None,
    "ASPathAction": "CARRY_OWN_AS_ONLY",
}
ISOLATION: Final = {"enabled": False, "profileLogicalId": None, "isolateDynamic": True}


def _stored(key: str) -> dict[str, Any]:
    entries = ui_profile()["deviceSettings"]["segments"]
    return {
        "segments": [
            {"segment": e["segment"], key: e[key]} for e in entries if key in e
        ]
    }


def test_base_orc_round_trips() -> None:
    entry = ui_segment_entry("deviceSettings", GLOBAL_SEGMENT)
    assert entry["orc"] == ORC
    parsed = DeviceSegment.model_validate(entry)
    dumped = parsed.model_dump(mode="json", exclude_unset=True)
    assert dumped["orc"] == ORC


def test_base_profile_isolation_round_trips() -> None:
    entry = ui_segment_entry("deviceSettings", GLOBAL_SEGMENT)
    detail = entry["vpn"]["edgeToEdgeDetail"]
    assert detail["profileIsolation"] == ISOLATION
    parsed = DeviceSegment.model_validate(entry)
    dumped = parsed.model_dump(mode="json", exclude_unset=True)
    assert dumped["vpn"]["edgeToEdgeDetail"]["profileIsolation"] == ISOLATION


def test_changing_orc_enabled_plans_that_edit() -> None:
    stored = _stored("orc")
    document = copy.deepcopy(stored)
    document["segments"][0]["orc"]["enabled"] = True
    planned = plan_row("deviceSettings", stored, document, PROFILE_DS)
    assert [edit.path.steps[-2:] for edit in planned.edits] == [
        (FieldStep("orc"), FieldStep("enabled"))
    ]
    payload = cast("dict[str, Any]", planned.payload)
    assert payload["segments"][0]["orc"]["enabled"] is True


def test_changing_profile_isolation_plans_that_edit() -> None:
    stored = _stored("vpn")
    document = copy.deepcopy(stored)
    for entry in document["segments"]:
        detail = entry["vpn"]["edgeToEdgeDetail"]
        if "profileIsolation" in detail:
            detail["profileIsolation"]["enabled"] = True
            break
    planned = plan_row("deviceSettings", stored, document, PROFILE_DS)
    assert any(
        FieldStep("profileIsolation") in edit.path.steps for edit in planned.edits
    )


def test_unknown_as_path_action_is_refused() -> None:
    entry = ui_segment_entry("deviceSettings", GLOBAL_SEGMENT)
    entry["orc"] = {**ORC, "ASPathAction": "PREPEND"}
    with pytest.raises(ValidationError):
        DeviceSegment.model_validate(entry)


def test_default_as_path_action_round_trips() -> None:
    orc = {**ORC, "ASPathAction": "DEFAULT"}
    entry = ui_segment_entry("deviceSettings", GLOBAL_SEGMENT)
    entry["orc"] = orc
    parsed = DeviceSegment.model_validate(entry)
    assert parsed.model_dump(mode="json", exclude_unset=True)["orc"] == orc
