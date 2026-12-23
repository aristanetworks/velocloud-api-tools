import json
from pathlib import Path
from typing import Final

from capture_export import EDGE_NAME, PROFILE_NAME, RENAMED, export
from json_strings import object_at, strings
from lab_stages import stage_json
from pyvelo.core.json import Json

PROFILE_ID: Final = "11111111-1111-4111-8111-111111111111"
EDGE_ID: Final = "22222222-2222-4222-8222-222222222222"
ENTERPRISE_ID: Final = "33333333-3333-4333-8333-333333333333"
STAGES: Final = {"1-read": "1", "2-renamed": "2"}


def modules(data: Json, *others: str) -> list[Json]:
    found: list[Json] = [{"name": n, "data": {}} for n in ("firewall", *others)]
    own: Json = {
        "name": "deviceSettings",
        "enterpriseLogicalId": ENTERPRISE_ID,
        "data": data,
    }
    return [*found, own]


def profile(name: str, number: int = 7) -> dict[str, Json]:
    return {
        "id": number,
        "name": name,
        "logicalId": PROFILE_ID,
        "enterpriseLogicalId": ENTERPRISE_ID,
        "configurationType": "SEGMENT_BASED",
        "modules": modules({"psk": "shared", "profile": PROFILE_ID}, "QOS"),
    }


def write(path: Path, value: Json) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    _ = path.write_text(json.dumps(value))


def capture(root: Path, folder: str, profile_name: str) -> Path:
    stage = root / "capture" / folder
    write(stage / "inventory.json", {"objectGroups": [], "securityVnfs": []})
    write(stage / "profiles" / f"{profile_name}.json", profile(profile_name))
    write(stage / "profiles" / "spare.json", profile("spare", 9))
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
        {"edge": edge, "stack": [own, profile(profile_name)]},
    )
    return stage.parent


def test_an_export_keeps_only_invented_names_and_ids(tmp_path: Path) -> None:
    out = tmp_path / "fixture"
    _ = capture(tmp_path, "1-read", "raw-profile")
    export(capture(tmp_path, "2-renamed", "raw-other"), STAGES, out)
    found = stage_json("1", out)
    files = out.rglob("*.json")
    texts = {s for path in files for s in strings(json.loads(path.read_text()))}
    raw = {PROFILE_ID, EDGE_ID, ENTERPRISE_ID, "raw-edge", "raw-profile", "raw-other"}
    assert not texts & raw
    assert set(object_at(stage_json("2", out), "profiles")) == {PROFILE_NAME + RENAMED}
    assert set(object_at(found, "profiles")) == {PROFILE_NAME}
    edge = object_at(found, "edges", EDGE_NAME)
    assert edge["profile"] == PROFILE_NAME
    record = object_at(edge, "record")
    assert record == {
        "id": 8,
        "name": EDGE_NAME,
        "logicalId": record["logicalId"],
        "modelNumber": "edge6X0",
        "licenses": [],
    }
    assert record["logicalId"] not in {None, EDGE_ID}
    owned = object_at(found, "profiles", PROFILE_NAME)
    assert set(object_at(owned, "modules")) == {"QOS", "deviceSettings", "firewall"}
    row = object_at(owned, "modules", "deviceSettings")
    assert row["enterpriseLogicalId"] is None
    assert row["data"] == {
        "psk": "<redacted>",
        "profile": object_at(owned, "record")["logicalId"],
    }
