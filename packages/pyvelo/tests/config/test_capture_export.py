import json
from pathlib import Path
from typing import Final

from capture_export import export
from json_strings import object_at, strings
from lab_stages import stage_json
from pyvelo.core.json import Json

PROFILE_ID: Final = "11111111-1111-4111-8111-111111111111"
EDGE_ID: Final = "22222222-2222-4222-8222-222222222222"
ENTERPRISE_ID: Final = "33333333-3333-4333-8333-333333333333"
NAMES: Final = {"raw-edge": "edge-a", "raw-profile": "profile-a"}


def modules(data: Json, *others: str) -> list[Json]:
    found: list[Json] = [{"name": n, "data": {}} for n in ("firewall", *others)]
    own: Json = {
        "name": "deviceSettings",
        "enterpriseLogicalId": ENTERPRISE_ID,
        "data": data,
    }
    return [*found, own]


def profile(name: str) -> dict[str, Json]:
    return {
        "id": 7,
        "name": name,
        "logicalId": PROFILE_ID,
        "enterpriseLogicalId": ENTERPRISE_ID,
        "configurationType": "SEGMENT_BASED",
        "modules": modules({"psk": "shared", "profile": PROFILE_ID}, "QOS"),
    }


def write(path: Path, value: Json) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    _ = path.write_text(json.dumps(value))


def capture(root: Path) -> Path:
    stage = root / "capture" / "read"
    write(stage / "inventory.json", {"objectGroups": [], "securityVnfs": []})
    write(stage / "profiles" / "raw-profile.json", profile("raw-profile"))
    write(stage / "profiles" / "spare.json", profile("spare"))
    edge: dict[str, Json] = {
        "id": 8,
        "name": "raw-edge",
        "logicalId": EDGE_ID,
        "serialNumber": "VC0000",
        "modelNumber": "edge6X0",
    }
    own: dict[str, Json] = {
        "name": "Edge Specific Profile",
        "modules": modules({"edge": EDGE_ID}),
    }
    write(
        stage / "edges" / "raw-edge.json",
        {"edge": edge, "stack": [own, profile("raw-profile")]},
    )
    return stage.parent


def test_an_export_keeps_only_invented_names_and_ids(tmp_path: Path) -> None:
    out = tmp_path / "fixture"
    export(capture(tmp_path), {"read": "01-read"}, NAMES, out)
    found = stage_json("01-read", out)
    files = out.rglob("*.json")
    texts = {s for path in files for s in strings(json.loads(path.read_text()))}
    assert not texts & {PROFILE_ID, EDGE_ID, ENTERPRISE_ID, "raw-edge", "raw-profile"}
    assert set(object_at(found, "profiles")) == {"profile-a"}
    edge = object_at(found, "edges", "edge-a")
    assert edge["profile"] == "profile-a"
    record = object_at(edge, "record")
    assert record == {
        "id": 8,
        "name": "edge-a",
        "logicalId": record["logicalId"],
        "modelNumber": "edge6X0",
        "licenses": [],
    }
    assert record["logicalId"] not in {None, EDGE_ID}
    owned = object_at(found, "profiles", "profile-a")
    assert set(object_at(owned, "modules")) == {"QOS", "deviceSettings", "firewall"}
    row = object_at(owned, "modules", "deviceSettings")
    assert row["enterpriseLogicalId"] is None
    assert row["data"] == {
        "psk": "<redacted>",
        "profile": object_at(owned, "record")["logicalId"],
    }
