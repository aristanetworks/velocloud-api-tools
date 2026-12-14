import dataclasses

from lab_stages import profile_at
from put_frames import PUT_FRAMES, frame_violations
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json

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


def test_frame_sees_a_module_key_outside_data_and_refs() -> None:
    wire = profile_at("16-rules")[0]
    module = wire.modules["QOS"] | {"version": "changed"}
    written = dataclasses.replace(wire, modules={**wire.modules, "QOS": module})
    assert frame_violations(FRAME, wire, written) == ["QOS: keys outside data and refs"]
