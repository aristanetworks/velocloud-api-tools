import dataclasses
from typing import Any

from lab_stages import profile_at, readable
from put_context import desired_at
from put_frames import PUT_FRAMES, frame_violations
from pyvelo.core.json import Json
from pyvelo.manage.bindings.interfaces_get import INTERFACES
from pyvelo.manage.bindings.interfaces_put import put_models
from pyvelo.manage.bindings.rules_get import ADDRESS_GROUP_REF
from pyvelo.manage.model.profile import ModelSettings, Routed
from pyvelo.manage.snapshot import ProfileWire

FRAME = PUT_FRAMES["Profile", "business_policy"]


def with_qos(wire: ProfileWire, **keys: Json) -> ProfileWire:
    module = {k: v for k, v in wire.modules["QOS"].items() if k != "refs"} | keys
    return dataclasses.replace(wire, modules={**wire.modules, "QOS": module})


def test_frame_sees_absent_refs_made_null() -> None:
    wire = with_qos(profile_at("16-rules")[0])
    assert frame_violations(FRAME, wire, with_qos(wire, refs=None)) == [
        "QOS: refs absent, null or empty changed"
    ]


def test_frame_sees_null_refs_made_empty() -> None:
    wire = with_qos(profile_at("16-rules")[0], refs=None)
    assert frame_violations(FRAME, wire, with_qos(wire, refs={})) == [
        "QOS: refs absent, null or empty changed"
    ]


def test_frame_sees_refs_written_where_there_were_none_holding_no_rows() -> None:
    wire = with_qos(profile_at("16-rules")[0])
    assert frame_violations(
        FRAME, wire, with_qos(wire, refs={ADDRESS_GROUP_REF: None})
    ) == [f"QOS: ref {ADDRESS_GROUP_REF} holds no rows"]


def test_frame_accepts_a_ref_row_written_where_there_were_no_refs() -> None:
    wire = with_qos(profile_at("16-rules")[0])
    row: Json = {"logicalId": "group-1", "ref": ADDRESS_GROUP_REF}
    assert (
        frame_violations(FRAME, wire, with_qos(wire, refs={ADDRESS_GROUP_REF: row}))
        == []
    )


def test_frame_sees_a_module_key_outside_data_and_refs() -> None:
    wire = profile_at("16-rules")[0]
    module = wire.modules["QOS"] | {"version": "changed"}
    written = dataclasses.replace(wire, modules={**wire.modules, "QOS": module})
    assert frame_violations(FRAME, wire, written) == ["QOS: keys outside data and refs"]


def test_frame_sees_an_unmapped_key_changed_on_a_written_port_row() -> None:
    stage = "02-hub-profile-created"
    wire, names = profile_at(stage, "ut1-hub")
    value = readable(INTERFACES.get(wire, names))
    static = Routed(mode="routed", role="wan", addressing="static", advertise=False)
    assert value["edge6X0"].interfaces["GE3"] != static
    value["edge6X0"] = ModelSettings(
        interfaces={**value["edge6X0"].interfaces, "GE3": static}
    )
    written = put_models(wire, value, desired_at(stage))
    frame = PUT_FRAMES["Profile", "models"]
    assert frame_violations(frame, wire, written) == []
    data: Any = written.modules["deviceSettings"]["data"]
    rows = data["models"]["edge6X0"]["routedInterfaces"]
    row = next(r for r in rows if r["name"] == "GE3")
    row["l2"]["MTU"] += 1
    assert frame_violations(frame, wire, written) == [
        "deviceSettings: unmapped keys of ('edge6X0', 'routedInterfaces', 'GE3', 'wan')"
    ]
